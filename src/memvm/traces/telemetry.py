"""Cost-vs-accuracy telemetry comparator separating compiled rules, raw-trace search, and unknown modes."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from memvm.core.models import RawTraceRecord, RetrievalMode


def _summarize_bucket(records: Sequence[RawTraceRecord]) -> dict[str, Any]:
    count = len(records)
    success_count = 0
    failure_count = 0
    total_cost_minor = 0
    total_latency_ms = 0

    for rec in records:
        if rec.independent_success is True:
            success_count += 1
        elif rec.independent_success is False:
            failure_count += 1
        total_cost_minor += rec.cost_minor
        total_latency_ms += rec.latency_ms

    scored_count = success_count + failure_count
    return {
        "count": count,
        "scored_count": scored_count,
        "success_count": success_count,
        "failure_count": failure_count,
        "accuracy": (success_count / scored_count) if scored_count > 0 else None,
        "total_cost_minor": total_cost_minor,
        "mean_cost_minor": (total_cost_minor / count) if count > 0 else None,
        "total_latency_ms": total_latency_ms,
        "mean_latency_ms": (total_latency_ms / count) if count > 0 else None,
    }


def compute_trace_telemetry(traces: Iterable[RawTraceRecord]) -> dict[str, Any]:
    """Compare compiled-rule vs. raw-trace-search accuracy, cost, and latency.

    Always keeps ``compiled_rule``, ``raw_trace_search``, and ``unknown`` buckets strictly
    separate so untyped or missing retrieval telemetry never silently inflates
    ``raw_trace_search``.
    """
    compiled_bucket: list[RawTraceRecord] = []
    raw_search_bucket: list[RawTraceRecord] = []
    unknown_bucket: list[RawTraceRecord] = []

    for rec in traces:
        mode = rec.retrieval_mode
        if mode == RetrievalMode.COMPILED_RULE:
            compiled_bucket.append(rec)
        elif mode == RetrievalMode.RAW_TRACE_SEARCH:
            raw_search_bucket.append(rec)
        else:
            unknown_bucket.append(rec)

    compiled = _summarize_bucket(compiled_bucket)
    raw_search = _summarize_bucket(raw_search_bucket)
    unknown = _summarize_bucket(unknown_bucket)

    accuracy_delta = (
        compiled["accuracy"] - raw_search["accuracy"]
        if compiled["accuracy"] is not None and raw_search["accuracy"] is not None
        else None
    )
    mean_cost_delta_minor = (
        compiled["mean_cost_minor"] - raw_search["mean_cost_minor"]
        if compiled["mean_cost_minor"] is not None and raw_search["mean_cost_minor"] is not None
        else None
    )
    mean_latency_delta_ms = (
        compiled["mean_latency_ms"] - raw_search["mean_latency_ms"]
        if compiled["mean_latency_ms"] is not None and raw_search["mean_latency_ms"] is not None
        else None
    )
    cost_savings_minor_per_trace = (
        raw_search["mean_cost_minor"] - compiled["mean_cost_minor"]
        if compiled["mean_cost_minor"] is not None and raw_search["mean_cost_minor"] is not None
        else None
    )
    latency_savings_ms_per_trace = (
        raw_search["mean_latency_ms"] - compiled["mean_latency_ms"]
        if compiled["mean_latency_ms"] is not None and raw_search["mean_latency_ms"] is not None
        else None
    )

    return {
        "total_traces": len(compiled_bucket) + len(raw_search_bucket) + len(unknown_bucket),
        "compiled_rule": compiled,
        "raw_trace_search": raw_search,
        "unknown": unknown,
        "comparison": {
            "accuracy_delta": accuracy_delta,
            "mean_cost_delta_minor": mean_cost_delta_minor,
            "mean_latency_delta_ms": mean_latency_delta_ms,
            "cost_savings_minor_per_trace": cost_savings_minor_per_trace,
            "latency_savings_ms_per_trace": latency_savings_ms_per_trace,
        },
    }


__all__ = ["compute_trace_telemetry"]
