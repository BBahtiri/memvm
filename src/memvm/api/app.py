"""FastAPI application factory, /v1 auth & X-Tenant-Id ASGI middleware, and rollback-safe error auditing."""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Receive, Scope, Send

from memvm.api.routes_v1 import (
    ApiContext,
    build_operational_router,
    build_v1_router,
)
from memvm.auth.principal import AuthVerifier, Principal
from memvm.core.compiler import RuleCompiler
from memvm.core.errors import MemVMError
from memvm.core.evaluator import RuleEvaluator
from memvm.core.events import EventService
from memvm.core.lifecycle import LifecycleService
from memvm.core.models import SecurityRejectionRecord
from memvm.evaluation.pawl import PawlWatchdog
from memvm.observability.metrics import MetricsRegistry, emit_structured_log
from memvm.storage.protocol import (
    Clock,
    StorageRepository,
    SystemClock,
    bound_identifier,
)

_RULE_COMPILE_PATH_RE = re.compile(r"^/v1/rules/[^/]+/versions/[^/]+/?\Z")
_SAFE_LOC_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}\Z")
_RULE_SECURITY_MSG_KEYWORDS: tuple[str, ...] = (
    "must not contain code",
    "scripts, or shell commands",
    "must not contain shell metacharacters",
    "must not contain urls or executable uri schemes",
    "must not contain filesystem paths",
    "must not contain control characters",
)
_HTTP_STATUS_CODES: dict[int, str] = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    409: "CONFLICT",
    415: "UNSUPPORTED_MEDIA_TYPE",
    422: "VALIDATION_ERROR",
}


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_rule_compile_request(method: str, path: str) -> bool:
    return method.upper() == "PUT" and _RULE_COMPILE_PATH_RE.fullmatch(path) is not None


def _sanitize_error_location(loc: Sequence[Any], err_type: str) -> str:
    """Format a Pydantic error location without echoing attacker-supplied extra field names."""
    parts: list[str] = []
    last_idx = len(loc) - 1
    for idx, seg in enumerate(loc):
        if err_type == "extra_forbidden" and idx == last_idx and len(loc) >= 2:
            parts.append("<extra>")
        elif isinstance(seg, int):
            parts.append(str(seg))
        else:
            seg_str = str(seg)
            if _SAFE_LOC_SEGMENT_RE.fullmatch(seg_str):
                parts.append(seg_str)
            else:
                parts.append("<field>")
    return ".".join(parts) if parts else "request"


def _sanitize_error_message(err_type: str, raw_msg: str) -> str:
    """Return a clean validation error message guaranteed not to echo raw submitted values."""
    if err_type == "json_invalid":
        return "Malformed JSON request body"
    if "Invalid isoformat string" in raw_msg:
        return "Invalid RFC3339 timestamp format"
    # Strip any trailing quoted input snippet if a stdlib ValueError leaked one
    return raw_msg.split("\n", 1)[0][:200]


def _is_security_rule_validation_error(errors: Sequence[dict[str, Any]]) -> bool:
    """Detect extra/executable/unknown-operator/disallowed-action probes on PUT /v1/rules/..."""
    for err in errors:
        err_type = str(err.get("type", ""))
        loc = err.get("loc", ())
        loc_strs = [str(item) for item in loc] if isinstance(loc, (list, tuple)) else []
        msg_lower = str(err.get("msg", "")).lower()

        if err_type == "extra_forbidden":
            return True
        if err_type != "missing" and loc_strs and loc_strs[-1] in ("operator", "action"):
            return True
        if err_type == "value_error" and any(
            kw in msg_lower for kw in _RULE_SECURITY_MSG_KEYWORDS
        ):
            return True
    return False


class _V1AuthMiddleware:
    """Pure ASGI middleware authenticating /v1/* requests and enforcing X-Tenant-Id before body parsing."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        auth_verifier: AuthVerifier,
        repo: StorageRepository,
        clock: Clock,
    ) -> None:
        self.app = app
        self.auth_verifier = auth_verifier
        self.repo = repo
        self.clock = clock

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if path != "/v1" and not path.startswith("/v1/"):
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        try:
            principal = self.auth_verifier.authenticate(headers)

            # Enforce optional X-Tenant-Id header binding against authenticated principal.tenant_id
            tenant_headers = headers.getlist("x-tenant-id")
            if tenant_headers:
                mismatch = (
                    len(tenant_headers) != 1
                    or _has_control_chars(tenant_headers[0])
                    or tenant_headers[0].strip() != principal.tenant_id
                )
                if mismatch:
                    self.repo.record_security_rejection(
                        SecurityRejectionRecord(
                            rejection_id=bound_identifier(f"rej-{uuid.uuid4().hex}", 128),
                            auth_tenant_id=bound_identifier(principal.tenant_id, 128),
                            auth_subject=bound_identifier(principal.subject, 128),
                            reason_code="TENANT_MISMATCH",
                            endpoint=bound_identifier(path, 256),
                            occurred_at=self.clock.now(),
                            sanitized_context={"header": "X-Tenant-Id", "mismatch": True},
                        )
                    )
                    resp = JSONResponse(
                        status_code=403,
                        content={
                            "error": {
                                "code": "TENANT_MISMATCH",
                                "message": "Tenant header does not match authenticated identity",
                            }
                        },
                    )
                    await resp(scope, receive, send)
                    return
        except MemVMError as exc:
            resp = JSONResponse(status_code=exc.status_code, content=exc.to_envelope())
            await resp(scope, receive, send)
            return
        except Exception as exc:  # noqa: BLE001 - guarantee uniform JSON error envelope
            emit_structured_log(
                "api.auth_middleware_error",
                method=str(scope.get("method", "")),
                path=bound_identifier(path, 256),
                error_type=type(exc).__name__,
            )
            resp = JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "Internal server error",
                    }
                },
            )
            await resp(scope, receive, send)
            return

        scope.setdefault("state", {})["principal"] = principal
        await self.app(scope, receive, send)


def create_app(
    repo: StorageRepository,
    auth_verifier: AuthVerifier,
    clock: Clock | None = None,
    metrics: MetricsRegistry | None = None,
    guard_signing_key: str | None = None,
    entropy_threshold: float = 1.5,
    enforce_pawl_retirement_gate: bool = False,
) -> FastAPI:
    """Create the configured MemVM FastAPI application exposing all 19 Spec §6.1 routes."""
    resolved_clock: Clock = SystemClock() if clock is None else clock
    resolved_metrics: MetricsRegistry = MetricsRegistry() if metrics is None else metrics

    ctx = ApiContext(
        repo=repo,
        auth_verifier=auth_verifier,
        clock=resolved_clock,
        metrics=resolved_metrics,
        compiler=RuleCompiler(repo=repo, clock=resolved_clock),
        lifecycle=LifecycleService(
            repo=repo,
            clock=resolved_clock,
            enforce_pawl_retirement_gate=enforce_pawl_retirement_gate,
        ),
        evaluator=RuleEvaluator(
            repo=repo,
            clock=resolved_clock,
            entropy_threshold=entropy_threshold,
        ),
        event_service=EventService(repo=repo, clock=resolved_clock),
        pawl_watchdog=PawlWatchdog(repo=repo, clock=resolved_clock),
        guard_signing_key=guard_signing_key,
    )

    from memvm import __version__

    app = FastAPI(
        title="MemVM API",
        version=__version__,
        description=(
            "Executable, drift-aware, and anytime-valid experience compiler and "
            "advisory rule engine."
        ),
    )
    app.openapi_version = "3.1.1"
    app.state.ctx = ctx

    app.add_middleware(
        _V1AuthMiddleware,
        auth_verifier=auth_verifier,
        repo=repo,
        clock=resolved_clock,
    )

    @app.exception_handler(MemVMError)
    async def _handle_memvm_error(request: Request, exc: MemVMError) -> JSONResponse:
        # Ruling 5 single-audit contract: only persist here when exc.security_event is True
        # (storage/EventService/PawlWatchdog already committed their own audit rows with security_event=False).
        if exc.security_event:
            principal: Principal | None = getattr(request.state, "principal", None)
            if principal is not None:
                repo.record_security_rejection(
                    SecurityRejectionRecord(
                        rejection_id=bound_identifier(f"rej-{uuid.uuid4().hex}", 128),
                        auth_tenant_id=bound_identifier(principal.tenant_id, 128),
                        auth_subject=bound_identifier(principal.subject, 128),
                        reason_code=bound_identifier(exc.code, 128),
                        endpoint=bound_identifier(request.url.path, 256),
                        occurred_at=resolved_clock.now(),
                        sanitized_context={
                            "method": request.method,
                            "reason_code": bound_identifier(exc.code, 128),
                        },
                    )
                )
        return JSONResponse(status_code=exc.status_code, content=exc.to_envelope())

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        raw_errors = list(exc.errors())
        is_rule_compile = _is_rule_compile_request(request.method, request.url.path)
        code = "INVALID_RULE_INPUT" if is_rule_compile else "VALIDATION_ERROR"

        safe_locations: list[str] = []
        error_types: list[str] = []
        summaries: list[str] = []
        for err in raw_errors:
            err_type = str(err.get("type", "validation_error"))
            loc = err.get("loc", ())
            safe_loc = _sanitize_error_location(
                loc if isinstance(loc, (list, tuple)) else (), err_type
            )
            safe_msg = _sanitize_error_message(err_type, str(err.get("msg", err_type)))
            safe_locations.append(safe_loc)
            error_types.append(err_type)
            if len(summaries) < 5:
                summaries.append(f"{safe_loc}: {safe_msg}")

        safe_message = (
            "Validation failed: " + "; ".join(summaries)
            if summaries
            else "Request validation failed"
        )

        if is_rule_compile and _is_security_rule_validation_error(raw_errors):
            principal: Principal | None = getattr(request.state, "principal", None)
            if principal is not None:
                repo.record_security_rejection(
                    SecurityRejectionRecord(
                        rejection_id=bound_identifier(f"rej-{uuid.uuid4().hex}", 128),
                        auth_tenant_id=bound_identifier(principal.tenant_id, 128),
                        auth_subject=bound_identifier(principal.subject, 128),
                        reason_code="INVALID_RULE_INPUT",
                        endpoint=bound_identifier(request.url.path, 256),
                        occurred_at=resolved_clock.now(),
                        sanitized_context={
                            "error_locations": safe_locations[:8],
                            "error_types": sorted(set(error_types))[:8],
                        },
                    )
                )

        return JSONResponse(
            status_code=422,
            content={"error": {"code": code, "message": safe_message}},
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = _HTTP_STATUS_CODES.get(exc.status_code, f"HTTP_{exc.status_code}")
        detail = exc.detail if isinstance(exc.detail, str) and exc.detail else code
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": code, "message": detail}},
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        emit_structured_log(
            "api.unhandled_error",
            method=request.method,
            path=bound_identifier(request.url.path, 256),
            error_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "INTERNAL_ERROR", "message": "Internal server error"}},
        )

    app.include_router(build_v1_router(ctx))
    app.include_router(build_operational_router(ctx))

    return app


__all__ = ["create_app"]
