"""Typed domain exceptions and stable HTTP error envelopes for MemVM."""

from __future__ import annotations


class MemVMError(Exception):
    """Base typed domain exception carrying a stable error code and HTTP status."""

    default_status_code: int = 500

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 500,
        security_event: bool = False,
    ) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        self.security_event = security_event
        super().__init__(f"{code}: {message}")

    def to_envelope(self) -> dict[str, dict[str, str]]:
        """Serialize into MemVM's uniform HTTP error envelope."""
        return {"error": {"code": self.code, "message": self.message}}


class _FixedStatusError(MemVMError):
    """Internal base for concrete fixed-HTTP-status domain exceptions."""

    default_status_code: int = 500

    def __init__(
        self,
        code: str,
        message: str | None = None,
        security_event: bool = False,
    ) -> None:
        super().__init__(
            code=code,
            message=code if message is None else message,
            status_code=self.default_status_code,
            security_event=security_event,
        )


class ValidationError(_FixedStatusError):
    """HTTP 422 domain validation error."""

    default_status_code = 422


class ConflictError(_FixedStatusError):
    """HTTP 409 state, digest, revision, or idempotency conflict."""

    default_status_code = 409


class ForbiddenError(_FixedStatusError):
    """HTTP 403 authorization, tenant isolation, or separation-of-duties denial."""

    default_status_code = 403


class NotFoundError(_FixedStatusError):
    """HTTP 404 resource lookup miss within the caller's tenant."""

    default_status_code = 404


class UnauthorizedError(_FixedStatusError):
    """HTTP 401 authentication failure."""

    default_status_code = 401


__all__ = [
    "ConflictError",
    "ForbiddenError",
    "MemVMError",
    "NotFoundError",
    "UnauthorizedError",
    "ValidationError",
]
