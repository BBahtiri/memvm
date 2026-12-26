"""Restricted declarative RuleInput compiler delegating atomically to StorageRepository."""

from __future__ import annotations

from memvm.core.errors import ValidationError
from memvm.core.models import IDENTIFIER_RE, INT64_MAX, RuleInput, RuleVersionRecord
from memvm.core.scope import validate_monotonic_inheritance, validate_scope_binding
from memvm.storage.protocol import Clock, StorageRepository


class RuleCompiler:
    """Compiles restricted RuleInput payloads into immutable SHADOW rule versions atomically."""

    def __init__(self, repo: StorageRepository, clock: Clock) -> None:
        self.repo = repo
        self.clock = clock

    def compile_rule(
        self,
        tenant_id: str,
        rule_id: str,
        version: int,
        rule_input: RuleInput,
        actor: str,
    ) -> tuple[RuleVersionRecord, bool]:
        """Validate scope binding and atomically compile a SHADOW rule version.

        Returns ``(record, created)`` where ``created`` is ``False`` on idempotent replay.
        """
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValidationError("INVALID_TENANT_ID", "tenant_id must be a non-empty string")
        if not isinstance(rule_id, str) or not IDENTIFIER_RE.fullmatch(rule_id):
            raise ValidationError("INVALID_RULE_ID", "rule_id must be a valid safe identifier")
        if type(version) is not int or version < 1 or version > INT64_MAX:
            raise ValidationError(
                "INVALID_VERSION",
                "version must be a strict positive signed 64-bit integer",
            )
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("INVALID_ACTOR", "actor must be a non-empty string")

        validate_scope_binding(rule_input.scope_path, rule_input.tool, tenant_id)

        return self.repo.compile_rule_atomic(
            tenant_id=tenant_id,
            rule_id=rule_id,
            version=version,
            rule_input=rule_input,
            actor=actor,
            now=self.clock.now(),
            validate_inheritance=validate_monotonic_inheritance,
        )


__all__ = ["RuleCompiler"]
