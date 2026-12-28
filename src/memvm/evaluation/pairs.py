"""Fixed-cohort paired evaluation (mem_pairs), cross-cohort leakage guard, and promotion gate."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from typing import Any

from memvm.core.errors import ValidationError
from memvm.core.models import BranchOrder, PairRecordInput, PairSplit

_SCORED_SPLITS = frozenset({PairSplit.EVAL.value, PairSplit.HOLDOUT.value})


def _get_field(pair: PairRecordInput | Mapping[str, Any], name: str) -> Any:
    if isinstance(pair, PairRecordInput):
        return getattr(pair, name)
    if isinstance(pair, Mapping):
        if name not in pair:
            raise ValidationError("INVALID_PAIR_RECORD", f"Pair record is missing required field {name!r}")
        return pair[name]
    raise ValidationError(
        "INVALID_PAIR_RECORD",
        f"Expected PairRecordInput or mapping, got {type(pair).__name__}",
    )


def _normalize_split(value: Any) -> str:
    try:
        return PairSplit(str(value)).value
    except ValueError as exc:
        raise ValidationError("INVALID_PAIR_RECORD", f"Invalid pair split: {value!r}") from exc


def _normalize_branch_order(value: Any) -> str:
    try:
        return BranchOrder(str(value)).value
    except ValueError as exc:
        raise ValidationError("INVALID_PAIR_RECORD", f"Invalid branch_order: {value!r}") from exc


def check_split_leakage(
    pairs: Iterable[PairRecordInput | Mapping[str, Any]],
    extra_pairs_for_leakage: Iterable[PairRecordInput | Mapping[str, Any]] | None = None,
) -> None:
    """Verify no split_group appears across multiple distinct splits (TRAIN/EVAL/HOLDOUT).

    Inspects all rows in ``pairs`` plus all rows in ``extra_pairs_for_leakage`` (e.g., all
    pairs recorded across other cohorts for the same ``(tenant_id, rule_id, version)``).
    Raises ``ValidationError("SPLIT_LEAKAGE_DETECTED")`` on any cross-split group overlap.
    """
    group_splits: dict[str, set[str]] = {}
    sources: list[Iterable[PairRecordInput | Mapping[str, Any]]] = [pairs]
    if extra_pairs_for_leakage is not None:
        sources.append(extra_pairs_for_leakage)

    for source in sources:
        for pair in source:
            split = _normalize_split(_get_field(pair, "split"))
            split_group = str(_get_field(pair, "split_group"))
            if not split_group:
                raise ValidationError("INVALID_PAIR_RECORD", "split_group must be non-empty")
            group_splits.setdefault(split_group, set()).add(split)

    leaking_groups = sorted(
        group for group, splits in group_splits.items() if len(splits) > 1
    )
    if leaking_groups:
        details = ", ".join(
            f"{grp} ({'/'.join(sorted(group_splits[grp]))})" for grp in leaking_groups[:5]
        )
        raise ValidationError(
            "SPLIT_LEAKAGE_DETECTED",
            f"Split leakage detected for {len(leaking_groups)} split_group(s): {details}",
        )


def _exclusion_reason_for_pair(
    *,
    inputs_equivalent: bool,
    with_correct: bool | None,
    without_correct: bool | None,
    explicit_reason: str | None,
) -> str | None:
    explicit = None if explicit_reason is None else str(explicit_reason).strip() or None
    if not inputs_equivalent:
        return explicit or "INPUT_MISMATCH"
    if with_correct is None and without_correct is None:
        return explicit or "MISSING_BOTH_OUTCOMES"
    if with_correct is None:
        return explicit or "MISSING_WITH_OUTCOME"
    if without_correct is None:
        return explicit or "MISSING_WITHOUT_OUTCOME"
    if explicit is not None:
        return explicit
    return None


def score_cohort(
    pairs: Iterable[PairRecordInput | Mapping[str, Any]],
    decision_threshold: float = 0.05,
    min_pairs: int = 20,
    extra_pairs_for_leakage: Iterable[PairRecordInput | Mapping[str, Any]] | None = None,
    expected_sample_count: int | None = None,
) -> dict[str, Any]:
    """Score fixed-cohort ``mem_pairs`` records with cross-cohort leakage and safety gates.

    Implements Spec Section 7.1:
    - Enforces cross-cohort split leakage across ``pairs`` and ``extra_pairs_for_leakage``.
    - Enforces unique ``case_id`` across pairs within the cohort (strict 1-pair-per-case).
    - When ``expected_sample_count`` is provided, requires submitted ``EVAL``/``HOLDOUT``
      cases to equal ``expected_sample_count`` (preventing early stopping / under-filling).
    - Evaluates ``EVAL`` and ``HOLDOUT`` rows (``TRAIN`` rows participate only in leakage checks).
    - Counts ``critical_regressions`` across ALL ``EVAL``/``HOLDOUT`` rows, EVEN IF excluded.
    - Returns ``paired_difference = None`` (and ``None`` cost/latency means) when
      ``valid_pairs == 0``, avoiding any fabricated numeric estimate.
    """
    if isinstance(decision_threshold, bool) or not isinstance(decision_threshold, (int, float)):
        raise ValidationError(
            "INVALID_COHORT_CONFIG", "decision_threshold must be a finite numeric value"
        )
    threshold_val = float(decision_threshold)
    if not math.isfinite(threshold_val):
        raise ValidationError("INVALID_COHORT_CONFIG", "decision_threshold must be finite")

    if type(min_pairs) is not int or min_pairs < 1:
        raise ValidationError("INVALID_COHORT_CONFIG", "min_pairs must be a positive integer")

    if expected_sample_count is not None:
        if type(expected_sample_count) is not int or expected_sample_count < 1:
            raise ValidationError(
                "INVALID_COHORT_CONFIG", "expected_sample_count must be a positive integer"
            )
        if min_pairs > expected_sample_count:
            raise ValidationError(
                "INVALID_COHORT_CONFIG", "min_pairs cannot exceed expected_sample_count"
            )

    pair_list = list(pairs)
    extra_list = None if extra_pairs_for_leakage is None else list(extra_pairs_for_leakage)
    check_split_leakage(pair_list, extra_list)

    seen_case_ids: set[str] = set()
    total_pairs = len(pair_list)
    train_pairs = 0
    eval_holdout_pairs = 0
    valid_pairs = 0
    excluded_pairs = 0
    exclusion_counts: dict[str, int] = {}

    both_correct = 0
    helped = 0
    harmed = 0
    neither_correct = 0

    critical_regressions = 0
    excluded_critical_regressions = 0

    extra_reviews_total = 0
    cost_delta_sum = 0
    latency_delta_sum = 0

    split_counts: dict[str, int] = {
        PairSplit.TRAIN.value: 0,
        PairSplit.EVAL.value: 0,
        PairSplit.HOLDOUT.value: 0,
    }
    branch_order_counts: dict[str, int] = {
        BranchOrder.WITH_FIRST.value: 0,
        BranchOrder.WITHOUT_FIRST.value: 0,
    }

    for pair in pair_list:
        raw_case_id = _get_field(pair, "case_id")
        if type(raw_case_id) is not str or not raw_case_id.strip() or raw_case_id != raw_case_id.strip():
            raise ValidationError(
                "INVALID_PAIR_RECORD",
                "case_id must be a non-empty string without leading/trailing whitespace",
            )
        if raw_case_id in seen_case_ids:
            raise ValidationError(
                "DUPLICATE_CASE_ID",
                f"Duplicate case_id {raw_case_id!r} in cohort; each case may appear at most once",
            )
        seen_case_ids.add(raw_case_id)

        split = _normalize_split(_get_field(pair, "split"))
        split_counts[split] += 1

        if split not in _SCORED_SPLITS:
            train_pairs += 1
            continue

        eval_holdout_pairs += 1
        inputs_eq = bool(_get_field(pair, "inputs_equivalent"))
        with_ok = _get_field(pair, "with_advice_correct")
        without_ok = _get_field(pair, "without_advice_correct")
        is_critical = bool(_get_field(pair, "critical_regression"))
        explicit_exclusion = _get_field(pair, "exclusion_reason")

        if with_ok is not None and type(with_ok) is not bool:
            raise ValidationError(
                "INVALID_PAIR_RECORD", "with_advice_correct must be a boolean or None"
            )
        if without_ok is not None and type(without_ok) is not bool:
            raise ValidationError(
                "INVALID_PAIR_RECORD", "without_advice_correct must be a boolean or None"
            )

        if is_critical:
            critical_regressions += 1

        reason = _exclusion_reason_for_pair(
            inputs_equivalent=inputs_eq,
            with_correct=with_ok,
            without_correct=without_ok,
            explicit_reason=explicit_exclusion,
        )
        if reason is not None:
            excluded_pairs += 1
            exclusion_counts[reason] = exclusion_counts.get(reason, 0) + 1
            if is_critical:
                excluded_critical_regressions += 1
            continue

        assert with_ok is not None and without_ok is not None
        valid_pairs += 1
        branch_order = _normalize_branch_order(_get_field(pair, "branch_order"))
        branch_order_counts[branch_order] += 1

        if with_ok and without_ok:
            both_correct += 1
        elif with_ok and not without_ok:
            helped += 1
        elif not with_ok and without_ok:
            harmed += 1
        else:
            neither_correct += 1

        extra_reviews = _get_field(pair, "extra_reviews")
        cost_delta_minor = _get_field(pair, "cost_delta_minor")
        latency_delta_ms = _get_field(pair, "latency_delta_ms")
        for int_name, int_val in (
            ("extra_reviews", extra_reviews),
            ("cost_delta_minor", cost_delta_minor),
            ("latency_delta_ms", latency_delta_ms),
        ):
            if type(int_val) is not int:
                raise ValidationError(
                    "INVALID_PAIR_RECORD", f"{int_name} must be a strict integer"
                )

        extra_reviews_total += extra_reviews
        cost_delta_sum += cost_delta_minor
        latency_delta_sum += latency_delta_ms

    if expected_sample_count is not None and eval_holdout_pairs != expected_sample_count:
        raise ValidationError(
            "COHORT_SAMPLE_COUNT_MISMATCH",
            f"Cohort requires exactly {expected_sample_count} EVAL/HOLDOUT cases, found {eval_holdout_pairs}",
        )

    if valid_pairs == 0:
        paired_difference: float | None = None
        mean_cost_delta_minor: float | None = None
        mean_latency_delta_ms: float | None = None
    else:
        paired_difference = (helped - harmed) / valid_pairs
        mean_cost_delta_minor = cost_delta_sum / valid_pairs
        mean_latency_delta_ms = latency_delta_sum / valid_pairs

    if critical_regressions > 0:
        recommendation = "BLOCKED_REGRESSION"
    elif valid_pairs == 0 or valid_pairs < min_pairs:
        recommendation = "UNDERPOWERED_SHADOW"
    elif paired_difference is not None and paired_difference >= threshold_val:
        recommendation = "RECOMMEND_PROMOTE"
    else:
        recommendation = "KEEP_SHADOW"

    return {
        "total_pairs": total_pairs,
        "train_pairs": train_pairs,
        "eval_holdout_pairs": eval_holdout_pairs,
        "distinct_cases": eval_holdout_pairs,
        "valid_pairs": valid_pairs,
        "excluded_pairs": excluded_pairs,
        "exclusion_counts": dict(sorted(exclusion_counts.items())),
        "both_correct": both_correct,
        "helped": helped,
        "harmed": harmed,
        "neither_correct": neither_correct,
        "paired_difference": paired_difference,
        "critical_regressions": critical_regressions,
        "excluded_critical_regressions": excluded_critical_regressions,
        "extra_reviews_total": extra_reviews_total,
        "mean_cost_delta_minor": mean_cost_delta_minor,
        "mean_latency_delta_ms": mean_latency_delta_ms,
        "decision_threshold": threshold_val,
        "min_pairs": min_pairs,
        "recommendation": recommendation,
        "split_counts": split_counts,
        "branch_order_counts": branch_order_counts,
    }


__all__ = ["check_split_leakage", "score_cohort"]
