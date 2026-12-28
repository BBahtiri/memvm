"""Strictly read-only single-snapshot rule evaluator, typed precondition checker & selective drift probes."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import Enum
from typing import Any

from memvm.core.canonical import normalize_utc, typed_value_key
from memvm.core.errors import ValidationError
from memvm.core.models import (
    EvaluationDecision,
    EvaluationReason,
    EvaluationRequest,
    EvaluationResponse,
    Operator,
    RuleState,
)
from memvm.core.scope import is_scope_prefix, scope_specificity, validate_scope_binding
from memvm.storage.protocol import (
    ActiveRuleSnapshot,
    Clock,
    ScopedRoutingCandidate,
    StorageRepository,
)


def check_preconditions(
    preconditions: Sequence[Any],
    observation: Mapping[str, Any],
) -> bool:
    """Evaluate applicability preconditions with strict typed equality (``True != 1``).

    - ``EQ``, ``NEQ``, ``IN``, ``NOT_IN`` compare via ``typed_value_key`` so booleans
      and integers never alias.
    - ``GTE``, ``GT``, ``LTE``, ``LT`` require strict ``int`` operands (rejecting ``bool``).
    - Missing observation fields or unsupported operators fail closed (return ``False``).
    """
    for clause in preconditions:
        field = clause.field
        if field not in observation:
            return False

        obs_val = observation[field]
        raw_op = clause.operator
        op = raw_op.value if isinstance(raw_op, Enum) else str(raw_op)

        if op in ("EQ", "NEQ", "IN", "NOT_IN"):
            try:
                obs_key = typed_value_key(obs_val)
            except (TypeError, ValueError):
                return False

            if op == "EQ":
                try:
                    target_key = typed_value_key(clause.value)
                except (TypeError, ValueError):
                    return False
                if obs_key != target_key:
                    return False
            elif op == "NEQ":
                try:
                    target_key = typed_value_key(clause.value)
                except (TypeError, ValueError):
                    return False
                if obs_key == target_key:
                    return False
            elif op == "IN":
                if not isinstance(clause.value, (list, tuple, set, frozenset)):
                    return False
                try:
                    allowed = {typed_value_key(item) for item in clause.value}
                except (TypeError, ValueError):
                    return False
                if obs_key not in allowed:
                    return False
            else:  # NOT_IN
                if not isinstance(clause.value, (list, tuple, set, frozenset)):
                    return False
                try:
                    disallowed = {typed_value_key(item) for item in clause.value}
                except (TypeError, ValueError):
                    return False
                if obs_key in disallowed:
                    return False
        elif op in ("GTE", "GT", "LTE", "LT"):
            if type(obs_val) is not int or type(clause.value) is not int:
                return False
            if op == "GTE" and not (obs_val >= clause.value):
                return False
            if op == "GT" and not (obs_val > clause.value):
                return False
            if op == "LTE" and not (obs_val <= clause.value):
                return False
            if op == "LT" and not (obs_val < clause.value):
                return False
        else:
            return False

    return True


def _compare_amount(operator: Operator, amount_minor: int, threshold_minor: int) -> bool:
    """Evaluate strict integer comparison for a compiled rule's operator."""
    if type(amount_minor) is not int or type(threshold_minor) is not int:
        return False
    op = Operator(operator)
    if op == Operator.GTE:
        return amount_minor >= threshold_minor
    if op == Operator.GT:
        return amount_minor > threshold_minor
    if op == Operator.LTE:
        return amount_minor <= threshold_minor
    if op == Operator.LT:
        return amount_minor < threshold_minor
    if op == Operator.EQ:
        return amount_minor == threshold_minor
    return False  # pragma: no cover - exhaustive over Operator enum


class RuleEvaluator:
    """Strictly read-only, cache-free single-snapshot advisory rule evaluator."""

    def __init__(
        self,
        repo: StorageRepository,
        clock: Clock,
        entropy_threshold: float = 1.5,
    ) -> None:
        if isinstance(entropy_threshold, bool) or not isinstance(
            entropy_threshold, (int, float)
        ) or not math.isfinite(entropy_threshold) or entropy_threshold < 0:
            raise ValidationError(
                "INVALID_ENTROPY_THRESHOLD",
                "entropy_threshold must be a finite non-negative number",
            )
        self.repo = repo
        self.clock = clock
        self.entropy_threshold = float(entropy_threshold)

    @staticmethod
    def _effective_valid_until(snap: ActiveRuleSnapshot | ScopedRoutingCandidate) -> datetime:
        return (
            snap.effective_valid_until
            if snap.effective_valid_until is not None
            else snap.source_revision.valid_until
        )

    def _response_for_snapshot(
        self,
        snap: ActiveRuleSnapshot | ScopedRoutingCandidate,
        *,
        decision: EvaluationDecision,
        reason: EvaluationReason,
        drift_probe_triggered: bool,
        evaluated_at: datetime,
    ) -> EvaluationResponse:
        return EvaluationResponse(
            decision=decision,
            reason=reason,
            rule_id=snap.rule.rule_id,
            rule_version=snap.rule.version,
            source_id=snap.rule.source_id,
            source_revision=snap.rule.source_revision,
            source_valid_until=self._effective_valid_until(snap),
            threshold_minor=snap.source_revision.threshold_minor,
            scope_path=snap.rule.scope_path,
            drift_probe_triggered=drift_probe_triggered,
            evaluated_at=evaluated_at,
        )

    def _evaluate_resolved_snapshot(
        self,
        snap: ActiveRuleSnapshot | ScopedRoutingCandidate,
        req: EvaluationRequest,
        *,
        now: datetime,
        entropy_triggered: bool,
        check_preconds: bool,
    ) -> EvaluationResponse:
        # Step 4: Freshness check across self + explicit inheritance chain (Zero Stale Advice)
        effective_valid_until = self._effective_valid_until(snap)
        if (
            snap.ancestor_stale
            or snap.rule.source_revision != snap.current_revision
            or now >= effective_valid_until
        ):
            return self._response_for_snapshot(
                snap,
                decision=EvaluationDecision.NO_ADVICE,
                reason=EvaluationReason.STALE,
                drift_probe_triggered=True,
                evaluated_at=now,
            )

        # Step 5: Tool schema digest check
        expected_digest = snap.rule.applicability.tool_schema_digest
        if expected_digest is not None and req.tool_schema_digest != expected_digest:
            return self._response_for_snapshot(
                snap,
                decision=EvaluationDecision.NO_ADVICE,
                reason=EvaluationReason.SCHEMA_MISMATCH,
                drift_probe_triggered=True,
                evaluated_at=now,
            )

        # Step 6: Direct mode preconditions check
        if check_preconds and not check_preconditions(
            snap.rule.applicability.preconditions, req.observation
        ):
            return self._response_for_snapshot(
                snap,
                decision=EvaluationDecision.NO_ADVICE,
                reason=EvaluationReason.PRECONDITION_UNMET,
                drift_probe_triggered=entropy_triggered,
                evaluated_at=now,
            )

        # Step 7: Strict integer comparison
        matched = _compare_amount(
            snap.rule.operator, req.amount_minor, snap.source_revision.threshold_minor
        )
        if matched:
            return self._response_for_snapshot(
                snap,
                decision=EvaluationDecision.SUGGEST_REVIEW,
                reason=EvaluationReason.MATCH,
                drift_probe_triggered=entropy_triggered,
                evaluated_at=now,
            )
        return self._response_for_snapshot(
            snap,
            decision=EvaluationDecision.NO_ADVICE,
            reason=EvaluationReason.BELOW,
            drift_probe_triggered=entropy_triggered,
            evaluated_at=now,
        )

    def evaluate(self, tenant_id: str, req: EvaluationRequest) -> EvaluationResponse:
        """Evaluate an advisory rule request strictly read-only in a single database snapshot."""
        return self.evaluate_with_metadata(tenant_id, req)[0]

    def evaluate_with_metadata(
        self, tenant_id: str, req: EvaluationRequest
    ) -> tuple[EvaluationResponse, datetime | None]:
        """Evaluate strictly read-only in a single DB snapshot, returning (response, source_created_at)."""
        # Step 1: Validate contiguous scope hierarchy, tenant binding & tool binding before DB reads
        validate_scope_binding(req.scope_path, req.tool, tenant_id)

        now = normalize_utc(self.clock.now())
        entropy_triggered = (
            req.belief_entropy is not None and req.belief_entropy > self.entropy_threshold
        )

        # Step 2: Direct mode (rule_id provided)
        if req.rule_id is not None:
            snap = self.repo.get_active_rule_snapshot(tenant_id, req.rule_id)
            if snap is None or snap.rule.tool != req.tool or snap.rule.currency != req.currency:
                return (
                    EvaluationResponse(
                        decision=EvaluationDecision.NO_ADVICE,
                        reason=EvaluationReason.NO_ACTIVE,
                        scope_path=req.scope_path,
                        drift_probe_triggered=entropy_triggered,
                        evaluated_at=now,
                    ),
                    None,
                )

            if not is_scope_prefix(snap.rule.scope_path, req.scope_path):
                return (
                    self._response_for_snapshot(
                        snap,
                        decision=EvaluationDecision.NO_ADVICE,
                        reason=EvaluationReason.SCOPE_MISMATCH,
                        drift_probe_triggered=entropy_triggered,
                        evaluated_at=now,
                    ),
                    snap.source_revision.created_at,
                )

            return (
                self._evaluate_resolved_snapshot(
                    snap,
                    req,
                    now=now,
                    entropy_triggered=entropy_triggered,
                    check_preconds=True,
                ),
                snap.source_revision.created_at,
            )

        # Step 3: Scoped mode (rule_id omitted)
        candidates = self.repo.list_routing_candidates_snapshot(tenant_id, req.tool, req.currency)
        matching = [
            cand
            for cand in candidates
            if (
                cand.rule.state == RuleState.ACTIVE
                or (cand.rule.state == RuleState.QUARANTINED and cand.rule.was_activated)
            )
            and is_scope_prefix(cand.rule.scope_path, req.scope_path)
        ]
        if not matching:
            return (
                EvaluationResponse(
                    decision=EvaluationDecision.NO_ADVICE,
                    reason=EvaluationReason.NO_ACTIVE,
                    scope_path=req.scope_path,
                    drift_probe_triggered=entropy_triggered,
                    evaluated_at=now,
                ),
                None,
            )

        max_spec = max(scope_specificity(cand.rule.scope_path) for cand in matching)
        at_max = [
            cand for cand in matching if scope_specificity(cand.rule.scope_path) == max_spec
        ]
        max_scope_path = at_max[0].rule.scope_path

        active_at_max = [cand for cand in at_max if cand.rule.state == RuleState.ACTIVE]
        quarantined_at_max = [
            cand
            for cand in at_max
            if cand.rule.state == RuleState.QUARANTINED and cand.rule.was_activated
        ]

        # Post-quarantine shadow retention: never fall back to a coarser parent
        if not active_at_max:
            if len(quarantined_at_max) == 1:
                return (
                    self._response_for_snapshot(
                        quarantined_at_max[0],
                        decision=EvaluationDecision.NO_ADVICE,
                        reason=EvaluationReason.STALE,
                        drift_probe_triggered=True,
                        evaluated_at=now,
                    ),
                    quarantined_at_max[0].source_revision.created_at,
                )
            return (
                EvaluationResponse(
                    decision=EvaluationDecision.NO_ADVICE,
                    reason=EvaluationReason.STALE,
                    scope_path=max_scope_path,
                    drift_probe_triggered=True,
                    evaluated_at=now,
                ),
                None,
            )

        applicable = [
            cand
            for cand in active_at_max
            if check_preconditions(cand.rule.applicability.preconditions, req.observation)
        ]
        if len(applicable) == 0:
            if len(active_at_max) == 1:
                return (
                    self._response_for_snapshot(
                        active_at_max[0],
                        decision=EvaluationDecision.NO_ADVICE,
                        reason=EvaluationReason.PRECONDITION_UNMET,
                        drift_probe_triggered=entropy_triggered,
                        evaluated_at=now,
                    ),
                    active_at_max[0].source_revision.created_at,
                )
            return (
                EvaluationResponse(
                    decision=EvaluationDecision.NO_ADVICE,
                    reason=EvaluationReason.PRECONDITION_UNMET,
                    scope_path=max_scope_path,
                    drift_probe_triggered=entropy_triggered,
                    evaluated_at=now,
                ),
                None,
            )

        if len(applicable) >= 2:
            return (
                EvaluationResponse(
                    decision=EvaluationDecision.NO_ADVICE,
                    reason=EvaluationReason.AMBIGUOUS_SCOPE,
                    scope_path=max_scope_path,
                    drift_probe_triggered=entropy_triggered,
                    evaluated_at=now,
                ),
                None,
            )

        return (
            self._evaluate_resolved_snapshot(
                applicable[0],
                req,
                now=now,
                entropy_triggered=entropy_triggered,
                check_preconds=False,
            ),
            applicable[0].source_revision.created_at,
        )


__all__ = ["RuleEvaluator", "check_preconditions"]
