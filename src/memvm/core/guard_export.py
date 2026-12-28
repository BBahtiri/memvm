"""Versioned, digest-verified, optionally HMAC-SHA256-signed ConstraintPackage export for Epoch."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from memvm.core.canonical import format_utc, normalize_utc, sha256_digest
from memvm.core.errors import ConflictError, NotFoundError, ValidationError
from memvm.core.models import INT64_MAX, ConstraintPackage, RuleAction, RuleState
from memvm.storage.protocol import Clock, StorageRepository


def _compute_package_digest(payload: dict[str, Any]) -> str:
    """Compute canonical unkeyed SHA-256 digest over ConstraintPackage fields excluding digest & signature."""
    body = {k: v for k, v in payload.items() if k not in ("package_digest", "signature")}
    return sha256_digest(body)


def _compute_hmac_hex(signing_key: str, package_digest: str) -> str:
    return hmac.new(
        signing_key.encode("utf-8"),
        package_digest.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def export_constraint_package(
    repo: StorageRepository,
    clock: Clock,
    tenant_id: str,
    rule_id: str,
    version: int,
    signing_key: str | None = None,
    key_id: str = "default",
) -> ConstraintPackage:
    """Export a reviewed, fresh, ACTIVE rule version as a TIGHTEN_ONLY ConstraintPackage."""
    if type(version) is not int or version < 1 or version > INT64_MAX:
        raise ValidationError(
            "INVALID_VERSION",
            "version must be a strict positive signed 64-bit integer",
        )
    if signing_key is not None:
        if not isinstance(signing_key, str) or not signing_key:
            raise ValidationError(
                "INVALID_SIGNING_KEY", "signing_key must be a non-empty string when provided"
            )
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValidationError(
                "INVALID_KEY_ID", "key_id must be a non-empty string when signing"
            )

    now = normalize_utc(clock.now())

    rule = repo.get_rule_version(tenant_id, rule_id, version)
    if rule is None:
        raise NotFoundError(
            "RULE_NOT_FOUND",
            f"Rule {rule_id!r} version {version} not found",
        )
    if rule.state != RuleState.ACTIVE:
        raise ConflictError(
            "RULE_NOT_EXPORTABLE",
            f"Rule {rule_id!r} version {version} is {rule.state.value}; only ACTIVE rules may be exported",
        )
    if rule.action != RuleAction.SUGGEST_REVIEW:
        raise ConflictError(
            "RULE_NOT_EXPORTABLE",
            "Only SUGGEST_REVIEW rules may be exported as TIGHTEN_ONLY constraints",
        )

    snap = repo.get_active_rule_snapshot(tenant_id, rule_id)
    if snap is None or snap.rule.version != version:
        raise ConflictError(
            "RULE_NOT_EXPORTABLE",
            f"Rule {rule_id!r} version {version} is no longer ACTIVE",
        )

    if snap.rule.source_revision != snap.current_revision:
        raise ConflictError(
            "STALE_SOURCE",
            f"Source revision {snap.rule.source_revision} is superseded by revision {snap.current_revision}",
        )
    if snap.ancestor_stale:
        raise ConflictError(
            "STALE_SOURCE",
            f"An ancestor of rule {snap.rule.rule_id!r} v{snap.rule.version} is no longer ACTIVE or its source revision is superseded",
        )
    effective_valid_until = (
        snap.effective_valid_until
        if snap.effective_valid_until is not None
        else snap.source_revision.valid_until
    )
    if effective_valid_until <= now:
        raise ConflictError(
            "STALE_SOURCE",
            f"Effective validity for rule {snap.rule.rule_id!r} v{snap.rule.version} expired at {format_utc(effective_valid_until)}",
        )

    transitions = repo.list_rule_transitions(tenant_id, rule_id, version)
    promoting = [tx for tx in transitions if tx.to_state == RuleState.ACTIVE]
    if not promoting:
        raise ConflictError(
            "RULE_NOT_EXPORTABLE",
            f"Rule {rule_id!r} version {version} has no ACTIVE promotion transition record",
        )
    promotion_tx = promoting[-1]

    package_fields: dict[str, Any] = {
        "package_version": "1",
        "tenant_id": tenant_id,
        "rule_id": snap.rule.rule_id,
        "rule_version": snap.rule.version,
        "source_id": snap.rule.source_id,
        "source_revision": snap.rule.source_revision,
        "source_digest": snap.source_revision.payload_digest,
        "valid_until": effective_valid_until,
        "tool": snap.rule.tool,
        "currency": snap.rule.currency,
        "operator": snap.rule.operator,
        "threshold_minor": snap.source_revision.threshold_minor,
        "scope_path": snap.rule.scope_path,
        "tool_schema_digest": snap.rule.applicability.tool_schema_digest,
        "preconditions": list(snap.rule.applicability.preconditions),
        "mode": "TIGHTEN_ONLY",
        "review_id": promotion_tx.review_id,
        "reviewer_id": promotion_tx.reviewer_id,
        "exported_at": now,
    }
    package_digest = _compute_package_digest(package_fields)

    signature: dict[str, str] | None = None
    if signing_key is not None:
        signature = {
            "alg": "HS256",
            "key_id": key_id,
            "value": _compute_hmac_hex(signing_key, package_digest),
        }

    return ConstraintPackage(
        **package_fields,
        package_digest=package_digest,
        signature=signature,
    )


def _safe_compare_digest(expected: str, actual: object) -> bool:
    """Constant-time compare expected ASCII/UTF-8 string against an untrusted value as UTF-8 bytes."""
    if not isinstance(actual, str):
        return False
    try:
        expected_bytes = expected.encode("utf-8")
        actual_bytes = actual.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(expected_bytes, actual_bytes)


def verify_constraint_package(
    pkg: ConstraintPackage,
    signing_key: str | None = None,
) -> bool:
    """Verify canonical package_digest and (when signing_key is supplied) HMAC-SHA256 signature."""
    if not isinstance(pkg, ConstraintPackage):
        return False
    if pkg.package_version != "1" or pkg.mode != "TIGHTEN_ONLY":
        return False
    if not isinstance(pkg.package_digest, str):
        return False

    try:
        expected_digest = _compute_package_digest(pkg.model_dump(mode="python"))
    except (TypeError, ValueError):
        return False

    if not _safe_compare_digest(expected_digest, pkg.package_digest):
        return False

    if signing_key is not None:
        if not isinstance(signing_key, str) or not signing_key:
            return False
        sig = pkg.signature
        if not isinstance(sig, dict) or set(sig.keys()) != {"alg", "key_id", "value"}:
            return False
        if sig.get("alg") != "HS256":
            return False
        sig_key_id = sig.get("key_id")
        sig_value = sig.get("value")
        if not isinstance(sig_key_id, str) or not sig_key_id.strip():
            return False
        if not isinstance(sig_value, str) or not sig_value:
            return False
        try:
            expected_sig = _compute_hmac_hex(signing_key, expected_digest)
        except UnicodeEncodeError:
            return False
        return _safe_compare_digest(expected_sig, sig_value)

    return True


__all__ = ["export_constraint_package", "verify_constraint_package"]
