"""Authentication principals, constant-time HS256 JWT verifier, opt-in local header verifier, and RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NoReturn, Protocol, runtime_checkable

from memvm.core.canonical import normalize_utc
from memvm.core.errors import ForbiddenError, UnauthorizedError
from memvm.core.models import IDENTIFIER_RE
from memvm.storage.protocol import Clock, SystemClock

VALID_ROLES: frozenset[str] = frozenset(
    {
        "publisher",
        "reviewer",
        "host",
        "auditor",
        "event_producer",
    }
)

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_JWT_TOKEN_LENGTH = 16_384


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity bound to one tenant and an immutable role set."""

    tenant_id: str
    subject: str
    roles: frozenset[str]
    producer: str | None = None


@runtime_checkable
class AuthVerifier(Protocol):
    """Protocol for authenticating HTTP request headers into a Principal."""

    def authenticate(self, headers: Mapping[str, str]) -> Principal:
        """Verify request headers and return the authenticated Principal or raise UnauthorizedError."""
        ...


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not _B64URL_RE.fullmatch(segment):
        raise UnauthorizedError("INVALID_TOKEN", "Malformed JWT base64url segment")
    remainder = len(segment) % 4
    if remainder == 1:
        raise UnauthorizedError("INVALID_TOKEN", "Malformed JWT base64url segment length")
    padded = segment if remainder == 0 else segment + ("=" * (4 - remainder))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise UnauthorizedError("INVALID_TOKEN", "Malformed JWT base64url encoding") from exc
    if _b64url_encode(decoded) != segment:
        raise UnauthorizedError("INVALID_TOKEN", "Non-canonical JWT base64url encoding")
    return decoded


def _reject_json_constant(constant: str) -> NoReturn:
    raise ValueError(f"Non-finite JSON constant not allowed: {constant}")


def _parse_json_object(raw: bytes, segment_name: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise UnauthorizedError("INVALID_TOKEN", f"Malformed JWT {segment_name}") from exc
    if not isinstance(obj, dict):
        raise UnauthorizedError("INVALID_TOKEN", f"JWT {segment_name} must be a JSON object")
    return obj


def _lookup_header(headers: Mapping[str, str], target_name: str) -> str | None:
    target_lower = target_name.lower()
    matched: list[str] = []
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == target_lower:
            if not isinstance(value, str) or _has_control_chars(value):
                raise UnauthorizedError(
                    "INVALID_AUTH_HEADER", f"Malformed {target_name} header"
                )
            matched.append(value)
    if len(matched) > 1:
        raise UnauthorizedError(
            "INVALID_AUTH_HEADER", f"Duplicate {target_name} header"
        )
    return matched[0] if matched else None


def _validate_identifier_claim(value: Any, claim_name: str) -> str:
    if type(value) is not str or not IDENTIFIER_RE.fullmatch(value):
        raise UnauthorizedError(
            "INVALID_TOKEN",
            f"JWT claim {claim_name!r} must be a valid non-empty identifier",
        )
    return value


def _validate_numeric_date(value: Any, claim_name: str) -> int | float:
    if type(value) is int:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    raise UnauthorizedError(
        "INVALID_TOKEN",
        f"JWT claim {claim_name!r} must be a finite numeric timestamp",
    )


def _now_microseconds(now_dt: datetime) -> int:
    delta = now_dt - _EPOCH_UTC
    return (
        delta.days * 86_400_000_000
        + delta.seconds * 1_000_000
        + delta.microseconds
    )


def _is_now_strictly_before(now_dt: datetime, claim_ts: float) -> bool:
    if type(claim_ts) is int:
        return _now_microseconds(now_dt) < claim_ts * 1_000_000
    return now_dt.timestamp() < claim_ts


def _coerce_secret(secret: str | bytes) -> bytes:
    if isinstance(secret, bytes):
        raw = secret
    elif isinstance(secret, str):
        raw = secret.encode("utf-8")
    else:
        raise TypeError("HMAC JWT secret must be str or bytes")
    if not raw:
        raise ValueError("HMAC JWT secret must be non-empty")
    return raw


def _coerce_numeric_date(value: float | datetime, name: str) -> int | float:
    if type(value) is bool:
        raise ValueError(f"{name} must be a finite number or timezone-aware datetime, not bool")
    if isinstance(value, datetime):
        utc = normalize_utc(value)
        delta = utc - _EPOCH_UTC
        if delta.microseconds == 0:
            return delta.days * 86_400 + delta.seconds
        return utc.timestamp()
    if type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"{name} must be finite")
        return value
    raise ValueError(f"{name} must be a finite number or timezone-aware datetime")


def mint_hmac_jwt(
    secret: str | bytes,
    *,
    tenant_id: str,
    subject: str,
    roles: Iterable[str],
    exp: float | datetime,
    issuer: str = "memvm",
    audience: str | list[str] = "memvm-api",
    producer: str | None = None,
    iat: float | datetime | None = None,
    nbf: float | datetime | None = None,
    extra_claims: Mapping[str, Any] | None = None,
    extra_headers: Mapping[str, Any] | None = None,
) -> str:
    """Mint a compact HS256-signed JWT using Python stdlib only."""
    secret_bytes = _coerce_secret(secret)
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("issuer must be a non-empty string")
    if isinstance(audience, str):
        if not audience:
            raise ValueError("audience must be a non-empty string")
    elif isinstance(audience, list):
        if not audience or not all(isinstance(a, str) and a for a in audience):
            raise ValueError("audience list must contain non-empty strings")
    else:
        raise TypeError("audience must be a non-empty string or list of non-empty strings")
    if isinstance(roles, (str, bytes)):
        raise TypeError("roles must be an iterable of role strings, not str/bytes")

    header: dict[str, Any] = {"alg": "HS256", "typ": "JWT"}
    if extra_headers is not None:
        header.update(extra_headers)

    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "tenant_id": tenant_id,
        "roles": list(roles),
        "exp": _coerce_numeric_date(exp, "exp"),
    }
    if producer is not None:
        payload["producer"] = producer
    if iat is not None:
        payload["iat"] = _coerce_numeric_date(iat, "iat")
    if nbf is not None:
        payload["nbf"] = _coerce_numeric_date(nbf, "nbf")
    if extra_claims is not None:
        payload.update(extra_claims)

    header_bytes = json.dumps(
        header, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    payload_bytes = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    header_b64 = _b64url_encode(header_bytes)
    payload_b64 = _b64url_encode(payload_bytes)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_bytes = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig_bytes)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _safe_compare_utf8(expected: str, actual: object) -> bool:
    """Constant-time compare expected string against untrusted value as UTF-8 bytes."""
    if type(actual) is not str:
        return False
    try:
        expected_bytes = expected.encode("utf-8")
        actual_bytes = actual.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(expected_bytes, actual_bytes)


class HMACJWTVerifier:
    """Default Bearer HS256 JWT verifier enforcing RFC 7519 strict expiry and claim checks."""

    def __init__(
        self,
        secret: str | bytes,
        issuer: str,
        audience: str,
        clock: Clock | None = None,
    ) -> None:
        self._secret = _coerce_secret(secret)
        if not isinstance(issuer, str) or not issuer:
            raise ValueError("issuer must be a non-empty string")
        if not isinstance(audience, str) or not audience:
            raise ValueError("audience must be a non-empty string")
        self.issuer = issuer
        self.audience = audience
        self.clock: Clock = SystemClock() if clock is None else clock

    def __repr__(self) -> str:
        return f"HMACJWTVerifier(issuer={self.issuer!r}, audience={self.audience!r})"

    def authenticate(self, headers: Mapping[str, str]) -> Principal:
        """Extract Bearer JWT from Authorization header (case-insensitive) and verify it."""
        auth_header = _lookup_header(headers, "Authorization")
        if auth_header is None:
            raise UnauthorizedError("MISSING_AUTHORIZATION", "Missing Authorization header")
        if len(auth_header) > _MAX_JWT_TOKEN_LENGTH + 64:
            raise UnauthorizedError("INVALID_TOKEN", "JWT token exceeds maximum allowed length")
        parts = auth_header.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise UnauthorizedError(
                "INVALID_AUTH_HEADER",
                "Authorization header must use 'Bearer <token>' format",
            )
        return self.verify_token(parts[1])

    def verify_token(self, token: str) -> Principal:
        """Verify an HS256 JWT string in constant time and return its Principal."""
        if not isinstance(token, str) or not token or _has_control_chars(token):
            raise UnauthorizedError("INVALID_TOKEN", "Malformed JWT token")
        if len(token) > _MAX_JWT_TOKEN_LENGTH:
            raise UnauthorizedError("INVALID_TOKEN", "JWT token exceeds maximum allowed length")

        segments = token.split(".")
        if len(segments) != 3 or any(not seg for seg in segments):
            raise UnauthorizedError("INVALID_TOKEN", "JWT must contain exactly 3 dot-separated segments")

        header_b64, payload_b64, sig_b64 = segments

        header = _parse_json_object(_b64url_decode(header_b64), "header")
        alg = header.get("alg")
        if type(alg) is not str or alg != "HS256":
            raise UnauthorizedError("INVALID_ALGORITHM", "JWT algorithm must be HS256")
        if "typ" in header:
            typ = header["typ"]
            if type(typ) is not str or typ.upper() != "JWT":
                raise UnauthorizedError("INVALID_TOKEN", "JWT header 'typ' must be 'JWT'")

        # Ensure payload segment is valid ASCII base64url before computing HMAC.
        payload_bytes = _b64url_decode(payload_b64)

        # Constant-time signature verification on UTF-8 bytes (never raw non-ASCII str).
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig_b64 = _b64url_encode(
            hmac.new(self._secret, signing_input, hashlib.sha256).digest()
        )
        if not _safe_compare_utf8(expected_sig_b64, sig_b64):
            raise UnauthorizedError("INVALID_SIGNATURE", "JWT signature verification failed")

        payload = _parse_json_object(payload_bytes, "payload")

        # Issuer validation
        if not _safe_compare_utf8(self.issuer, payload.get("iss")):
            raise UnauthorizedError("INVALID_ISSUER", "JWT issuer does not match expected issuer")

        # Audience validation (single str or list of str per RFC 7519 §4.1.3)
        aud = payload.get("aud")
        if type(aud) is str:
            aud_ok = _safe_compare_utf8(self.audience, aud)
        elif isinstance(aud, list) and all(type(item) is str for item in aud):
            aud_ok = any(_safe_compare_utf8(self.audience, item) for item in aud)
        else:
            aud_ok = False
        if not aud_ok:
            raise UnauthorizedError(
                "INVALID_AUDIENCE", "JWT audience does not match expected audience"
            )

        # Expiration validation (strict now < exp per RFC 7519 §4.1.4)
        exp = _validate_numeric_date(payload.get("exp"), "exp")
        now_dt = normalize_utc(self.clock.now())
        if not _is_now_strictly_before(now_dt, exp):
            raise UnauthorizedError("TOKEN_EXPIRED", "JWT token has expired")

        # Optional nbf / iat validation
        if "nbf" in payload and payload["nbf"] is not None:
            nbf = _validate_numeric_date(payload["nbf"], "nbf")
            if _is_now_strictly_before(now_dt, nbf):
                raise UnauthorizedError("TOKEN_NOT_YET_VALID", "JWT token is not yet valid")
        if "iat" in payload and payload["iat"] is not None:
            _validate_numeric_date(payload["iat"], "iat")

        # Subject, tenant_id, roles, optional producer
        subject = _validate_identifier_claim(payload.get("sub"), "sub")
        tenant_id = _validate_identifier_claim(payload.get("tenant_id"), "tenant_id")

        raw_roles = payload.get("roles")
        if not isinstance(raw_roles, list):
            raise UnauthorizedError("INVALID_TOKEN", "JWT claim 'roles' must be a list of strings")
        validated_roles: list[str] = []
        for role in raw_roles:
            if type(role) is not str or not IDENTIFIER_RE.fullmatch(role):
                raise UnauthorizedError(
                    "INVALID_TOKEN", "JWT claim 'roles' must contain valid non-empty strings"
                )
            validated_roles.append(role)

        raw_producer = payload.get("producer")
        if raw_producer is None:
            producer: str | None = None
        else:
            producer = _validate_identifier_claim(raw_producer, "producer")

        return Principal(
            tenant_id=tenant_id,
            subject=subject,
            roles=frozenset(validated_roles),
            producer=producer,
        )


class LocalHeaderVerifier:
    """Explicit opt-in local/test header verifier (disabled by default in production).

    Reads case-insensitive headers ``X-Auth-Tenant``, ``X-Auth-Subject``,
    ``X-Auth-Roles`` (comma-separated), and optional ``X-Auth-Producer``.
    """

    def authenticate(self, headers: Mapping[str, str]) -> Principal:
        """Authenticate local development headers into a Principal or raise UnauthorizedError."""
        raw_tenant = _lookup_header(headers, "X-Auth-Tenant")
        raw_subject = _lookup_header(headers, "X-Auth-Subject")
        raw_roles = _lookup_header(headers, "X-Auth-Roles")
        raw_producer = _lookup_header(headers, "X-Auth-Producer")

        if raw_tenant is None or raw_subject is None or raw_roles is None:
            raise UnauthorizedError(
                "MISSING_AUTH_HEADERS",
                "Missing required X-Auth-Tenant, X-Auth-Subject, or X-Auth-Roles header",
            )

        tenant_id = raw_tenant.strip()
        subject = raw_subject.strip()
        if not IDENTIFIER_RE.fullmatch(tenant_id):
            raise UnauthorizedError(
                "INVALID_AUTH_HEADER", "X-Auth-Tenant must be a valid non-empty identifier"
            )
        if not IDENTIFIER_RE.fullmatch(subject):
            raise UnauthorizedError(
                "INVALID_AUTH_HEADER", "X-Auth-Subject must be a valid non-empty identifier"
            )

        roles_stripped = raw_roles.strip()
        if not roles_stripped:
            raise UnauthorizedError(
                "INVALID_AUTH_HEADER", "X-Auth-Roles must contain at least one role"
            )
        parsed_roles: list[str] = []
        for part in roles_stripped.split(","):
            role = part.strip()
            if not role or not IDENTIFIER_RE.fullmatch(role):
                raise UnauthorizedError(
                    "INVALID_AUTH_HEADER", "X-Auth-Roles contains an invalid role identifier"
                )
            parsed_roles.append(role)

        if raw_producer is None or raw_producer == "":
            producer: str | None = None
        else:
            candidate_producer = raw_producer.strip()
            if not candidate_producer or not IDENTIFIER_RE.fullmatch(candidate_producer):
                raise UnauthorizedError(
                    "INVALID_AUTH_HEADER",
                    "X-Auth-Producer must be a valid non-empty identifier when provided",
                )
            producer = candidate_producer

        return Principal(
            tenant_id=tenant_id,
            subject=subject,
            roles=frozenset(parsed_roles),
            producer=producer,
        )


def require_role(principal: Principal, allowed: Iterable[str]) -> None:
    """Enforce RBAC role membership, raising HTTP 403 INSUFFICIENT_ROLE if disjoint."""
    if isinstance(allowed, (str, bytes)):
        raise TypeError("allowed must be a collection of role names, not str/bytes")
    allowed_set = frozenset(allowed)
    if principal.roles.isdisjoint(allowed_set):
        raise ForbiddenError(
            "INSUFFICIENT_ROLE",
            "Authenticated principal lacks required role for this operation",
            security_event=False,
        )


__all__ = [
    "VALID_ROLES",
    "AuthVerifier",
    "HMACJWTVerifier",
    "LocalHeaderVerifier",
    "Principal",
    "mint_hmac_jwt",
    "require_role",
]
