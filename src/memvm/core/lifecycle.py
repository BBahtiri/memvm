"""Dual-control rule lifecycle governance and atomic source-clause publication service."""

from __future__ import annotations

from memvm.core.canonical import sha256_digest
from memvm.core.errors import ValidationError
from memvm.core.models import (
    IDENTIFIER_RE,
    INT64_MAX,
    RuleVersionRecord,
    SourcePublishRequest,
    TransitionRecord,
    TransitionRequest,
)
from memvm.core.scope import validate_monotonic_inheritance
from memvm.storage.protocol import (
    ALLOWED_TRANSITIONS,
    Clock,
    PublishSourceResult,
    StorageRepository,
)


class LifecycleService:
    """Coordinates atomic source publication/drift cascades and dual-control rule transitions."""

    def __init__(
        self,
        repo: StorageRepository,
        clock: Clock,
        enforce_pawl_retirement_gate: bool = False,
    ) -> None:
        self.repo = repo
        self.clock = clock
        self.enforce_pawl_retirement_gate = enforce_pawl_retirement_gate

    def publish_source(
        self,
        tenant_id: str,
        source_id: str,
        req: SourcePublishRequest,
        actor: str,
    ) -> PublishSourceResult:
        """Atomically publish a new source clause revision and quarantine superseded rules/children."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValidationError("INVALID_TENANT_ID", "tenant_id must be a non-empty string")
        if not isinstance(source_id, str) or not IDENTIFIER_RE.fullmatch(source_id):
            raise ValidationError("INVALID_SOURCE_ID", "source_id must be a valid safe identifier")
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("INVALID_ACTOR", "actor must be a non-empty string")

        payload_digest = sha256_digest(req)
        return self.repo.publish_source_atomic(
            tenant_id=tenant_id,
            source_id=source_id,
            req=req,
            payload_digest=payload_digest,
            actor=actor,
            now=self.clock.now(),
        )

    def transition_rule(
        self,
        tenant_id: str,
        rule_id: str,
        version: int,
        transition_id: str,
        req: TransitionRequest,
        reviewer_id: str,
        *,
        enforce_pawl_retirement_gate: bool | None = None,
    ) -> tuple[RuleVersionRecord, TransitionRecord, bool]:
        """Atomically apply a dual-control lifecycle transition inside a single locked transaction."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValidationError("INVALID_TENANT_ID", "tenant_id must be a non-empty string")
        if not isinstance(rule_id, str) or not IDENTIFIER_RE.fullmatch(rule_id):
            raise ValidationError("INVALID_RULE_ID", "rule_id must be a valid safe identifier")
        if type(version) is not int or version < 1 or version > INT64_MAX:
            raise ValidationError(
                "INVALID_VERSION",
                "version must be a strict positive signed 64-bit integer",
            )
        if not isinstance(transition_id, str) or not IDENTIFIER_RE.fullmatch(transition_id):
            raise ValidationError(
                "INVALID_TRANSITION_ID",
                "transition_id must be a valid safe identifier",
            )
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise ValidationError("INVALID_REVIEWER_ID", "reviewer_id must be a non-empty string")

        request_digest = sha256_digest(req)
        enforce_gate = (
            self.enforce_pawl_retirement_gate
            if enforce_pawl_retirement_gate is None
            else enforce_pawl_retirement_gate
        )
        return self.repo.apply_transition_atomic(
            tenant_id=tenant_id,
            rule_id=rule_id,
            version=version,
            transition_id=transition_id,
            req=req,
            request_digest=request_digest,
            reviewer_id=reviewer_id,
            now=self.clock.now(),
            validate_inheritance=validate_monotonic_inheritance,
            enforce_pawl_retirement_gate=enforce_gate,
        )


__all__ = ["ALLOWED_TRANSITIONS", "LifecycleService"]
