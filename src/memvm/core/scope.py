"""Whole-segment hierarchical scope resolver, tenant/tool binding, and monotonic inheritance checks."""

from __future__ import annotations

import re

from memvm.core.errors import ForbiddenError, ValidationError
from memvm.core.models import Operator, RuleAction, RuleInput, RuleVersionRecord

_SCOPE_TIERS: tuple[str, str, str] = ("tool", "workflow", "tenant")
_SCOPE_TOOL_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*\Z")
_SCOPE_VALUE_RE = re.compile(r"^[a-zA-Z0-9._-]+\Z")


def parse_scope_segments(scope_path: str) -> tuple[tuple[str, str], ...]:
    """Parse a contiguous 4-tier scope path into whole-segment ``(tier, value)`` tuples.

    Hierarchy:
        ``base`` (rank 1)
        -> ``base/tool:<tool>`` (rank 2)
        -> ``base/tool:<tool>/workflow:<wf>`` (rank 3)
        -> ``base/tool:<tool>/workflow:<wf>/tenant:<tn>`` (rank 4)
    """
    if not isinstance(scope_path, str) or not scope_path:
        raise ValidationError("INVALID_SCOPE_PATH", "scope_path must be a non-empty string")

    parts = scope_path.split("/")
    if len(parts) > 4 or parts[0] != "base":
        raise ValidationError(
            "INVALID_SCOPE_PATH",
            "scope_path must follow contiguous hierarchy base[/tool:<t>[/workflow:<w>[/tenant:<tn>]]]",
        )

    segments: list[tuple[str, str]] = [("base", "base")]
    for idx, part in enumerate(parts[1:]):
        expected_tier = _SCOPE_TIERS[idx]
        tier, sep, value = part.partition(":")
        if sep != ":" or tier != expected_tier or not value:
            raise ValidationError(
                "INVALID_SCOPE_PATH",
                f"Expected contiguous '{expected_tier}:<value>' segment in scope_path",
            )
        if tier == "tool":
            if not _SCOPE_TOOL_RE.fullmatch(value):
                raise ValidationError(
                    "INVALID_SCOPE_PATH",
                    f"Invalid tool segment {value!r} in scope_path",
                )
        elif not _SCOPE_VALUE_RE.fullmatch(value):
            raise ValidationError(
                "INVALID_SCOPE_PATH",
                f"Invalid {tier} segment {value!r} in scope_path",
            )
        segments.append((tier, value))

    return tuple(segments)


def scope_specificity(scope_path: str) -> int:
    """Return the specificity rank (1..4) of a valid contiguous scope path."""
    return len(parse_scope_segments(scope_path))


def is_scope_prefix(prefix: str, target: str) -> bool:
    """Return True iff ``prefix`` is a whole-segment tuple prefix of ``target``."""
    prefix_segs = parse_scope_segments(prefix)
    target_segs = parse_scope_segments(target)
    return len(prefix_segs) <= len(target_segs) and target_segs[: len(prefix_segs)] == prefix_segs


def is_strict_prefix(prefix: str, target: str) -> bool:
    """Return True iff ``prefix`` is a strict proper whole-segment prefix of ``target``."""
    prefix_segs = parse_scope_segments(prefix)
    target_segs = parse_scope_segments(target)
    return len(prefix_segs) < len(target_segs) and target_segs[: len(prefix_segs)] == prefix_segs


def validate_scope_binding(scope_path: str, tool: str | None, tenant_id: str) -> None:
    """Validate contiguous scope syntax, authenticated tenant binding, and optional tool binding.

    Raises:
        ValidationError("INVALID_SCOPE_PATH"): malformed or non-contiguous ``scope_path``.
        ForbiddenError("TENANT_MISMATCH", security_event=True): foreign ``/tenant:<t>`` segment.
        ValidationError("SCOPE_TOOL_MISMATCH"): ``/tool:<t>`` disagrees with ``tool``.
    """
    segments = dict(parse_scope_segments(scope_path))

    scope_tenant = segments.get("tenant")
    if scope_tenant is not None and scope_tenant != tenant_id:
        raise ForbiddenError(
            "TENANT_MISMATCH",
            "scope_path tenant segment does not match authenticated tenant",
            security_event=True,
        )

    scope_tool = segments.get("tool")
    if tool is not None and scope_tool is not None and scope_tool != tool:
        raise ValidationError(
            "SCOPE_TOOL_MISMATCH",
            f"scope_path tool {scope_tool!r} does not match tool {tool!r}",
        )


def validate_monotonic_inheritance(
    child: RuleInput,
    child_threshold: int,
    parent: RuleVersionRecord,
    parent_threshold: int,
) -> None:
    """Enforce Spec Section 8.1 monotonic tightening between a child rule and its parent.

    Verifies:
    - ``parent.scope_path`` is a strict whole-segment prefix of ``child.scope_path``.
    - Identical ``tool``, ``currency``, ``operator``, and ``action == "SUGGEST_REVIEW"``.
    - Canonical typed precondition subset: ``child_preconds <= parent_preconds`` (``True != 1``).
    - Threshold tightening: ``GTE``/``GT`` => ``child <= parent``;
      ``LTE``/``LT`` => ``child >= parent``; ``EQ`` => ``child == parent``.
    """
    if type(child_threshold) is not int or type(parent_threshold) is not int:
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            "Thresholds must be strict integers",
        )

    if not is_strict_prefix(parent.scope_path, child.scope_path):
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            f"Parent scope {parent.scope_path!r} must be a strict prefix of child scope {child.scope_path!r}",
        )

    if child.tool != parent.tool:
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            f"Child tool {child.tool!r} must match parent tool {parent.tool!r}",
        )

    if child.currency != parent.currency:
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            f"Child currency {child.currency!r} must match parent currency {parent.currency!r}",
        )

    child_op = Operator(child.operator)
    parent_op = Operator(parent.operator)
    if child_op != parent_op:
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            f"Child operator {child_op.value!r} must match parent operator {parent_op.value!r}",
        )

    child_action = RuleAction(child.action)
    parent_action = RuleAction(parent.action)
    if child_action != RuleAction.SUGGEST_REVIEW or parent_action != RuleAction.SUGGEST_REVIEW:
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            "Inherited rules must use SUGGEST_REVIEW action",
        )

    child_canonical_preconds = {clause.canonical_key() for clause in child.preconditions}
    parent_canonical_preconds = {
        clause.canonical_key() for clause in parent.applicability.preconditions
    }
    if not (child_canonical_preconds <= parent_canonical_preconds):
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            "Child rule preconditions must be a subset of parent rule preconditions",
        )

    if child_op in (Operator.GTE, Operator.GT):
        if child_threshold > parent_threshold:
            raise ValidationError(
                "NON_MONOTONIC_INHERITANCE",
                f"Child threshold {child_threshold} relaxes parent threshold {parent_threshold} for {child_op.value}",
            )
    elif child_op in (Operator.LTE, Operator.LT):
        if child_threshold < parent_threshold:
            raise ValidationError(
                "NON_MONOTONIC_INHERITANCE",
                f"Child threshold {child_threshold} relaxes parent threshold {parent_threshold} for {child_op.value}",
            )
    elif child_op == Operator.EQ:
        if child_threshold != parent_threshold:
            raise ValidationError(
                "NON_MONOTONIC_INHERITANCE",
                f"Child threshold {child_threshold} must equal parent threshold {parent_threshold} for EQ",
            )
    else:  # pragma: no cover - exhaustive over Operator enum
        raise ValidationError(
            "NON_MONOTONIC_INHERITANCE",
            f"Unsupported operator {child_op!r}",
        )


__all__ = [
    "is_scope_prefix",
    "is_strict_prefix",
    "parse_scope_segments",
    "scope_specificity",
    "validate_monotonic_inheritance",
    "validate_scope_binding",
]
