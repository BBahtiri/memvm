"""Safe-label Prometheus metrics registry, sanitized structured JSON logging, and OTel span helpers."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from opentelemetry import trace

from memvm.core.canonical import format_utc
from memvm.core.events import DISALLOWED_DATA_KEYS

FORBIDDEN_METRIC_LABELS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "order_id",
        "operation_id",
    }
)

EVALUATION_DURATION_MS_BUCKETS: tuple[float, ...] = (
    1.0,
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    1000.0,
)

SOURCE_AGE_SECONDS_BUCKETS: tuple[float, ...] = (
    1.0,
    60.0,
    300.0,
    3600.0,
    86400.0,
    604800.0,
)

_METRIC_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*\Z")
_LABEL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*\Z")
_FORBIDDEN_SPAN_ATTR_KEYS: frozenset[str] = DISALLOWED_DATA_KEYS | FORBIDDEN_METRIC_LABELS
_STRUCTURED_LOGGER = logging.getLogger("memvm.structured")


def _validate_metric_name(name: str) -> str:
    if type(name) is not str or not _METRIC_NAME_RE.fullmatch(name):
        raise ValueError(f"Invalid Prometheus metric name: {name!r}")
    return name


def _validate_label_names(
    label_names: Sequence[str],
    *,
    forbid_le: bool = False,
) -> tuple[str, ...]:
    if isinstance(label_names, (str, bytes)):
        raise TypeError("label_names must be a sequence of label name strings, not str/bytes")
    validated: list[str] = []
    seen: set[str] = set()
    for raw_label in label_names:
        if type(raw_label) is not str or not _LABEL_NAME_RE.fullmatch(raw_label):
            raise ValueError(f"Invalid Prometheus label name: {raw_label!r}")
        normalized = raw_label.strip().lower()
        if normalized in FORBIDDEN_METRIC_LABELS:
            raise ValueError(
                f"Metric label {raw_label!r} is forbidden (high-cardinality identifier)"
            )
        if raw_label.startswith("__"):
            raise ValueError(f"Metric label {raw_label!r} uses reserved '__' prefix")
        if forbid_le and raw_label == "le":
            raise ValueError("Histogram label name 'le' is reserved for bucket upper bounds")
        if raw_label in seen:
            raise ValueError(f"Duplicate metric label name: {raw_label!r}")
        seen.add(raw_label)
        validated.append(raw_label)
    return tuple(validated)


def _validate_buckets(buckets: Sequence[float]) -> tuple[float, ...]:
    if isinstance(buckets, (str, bytes)) or not buckets:
        raise ValueError("Histogram buckets must be a non-empty sequence of strictly increasing floats")
    result: list[float] = []
    prev: float | None = None
    for raw in buckets:
        if type(raw) is bool or not isinstance(raw, (int, float)):
            raise ValueError(f"Histogram bucket bound must be numeric, got {type(raw).__name__}")
        val = float(raw)
        if not math.isfinite(val):
            raise ValueError("Histogram bucket bounds must be finite (omit +Inf; emitted automatically)")
        if prev is not None and val <= prev:
            raise ValueError("Histogram bucket bounds must be strictly increasing")
        prev = val
        result.append(val)
    return tuple(result)


def _escape_prom_help(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def _escape_prom_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_prom_number(value: float) -> str:
    if type(value) is int:
        return str(value)
    normalized = 0.0 if value == 0.0 else float(value)
    return repr(normalized)


def _format_prom_labels(pairs: Sequence[tuple[str, str]]) -> str:
    if not pairs:
        return ""
    for key, _val in pairs:
        if key.strip().lower() in FORBIDDEN_METRIC_LABELS:
            raise ValueError(f"Refusing to emit forbidden metric label: {key!r}")
    inner = ",".join(f'{k}="{_escape_prom_label_value(v)}"' for k, v in pairs)
    return f"{{{inner}}}"


@dataclass
class _CounterSeries:
    name: str
    label_names: tuple[str, ...]
    help_text: str
    values: dict[tuple[str, ...], int | float] = field(default_factory=dict)


@dataclass
class _HistogramState:
    bucket_counts: list[int]
    total_count: int = 0
    total_sum: float = 0.0


@dataclass
class _HistogramSeries:
    name: str
    label_names: tuple[str, ...]
    buckets: tuple[float, ...]
    help_text: str
    series: dict[tuple[str, ...], _HistogramState] = field(default_factory=dict)


class MetricsRegistry:
    """Thread-safe Prometheus metrics registry enforcing safe, low-cardinality label invariants."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._order: list[tuple[str, str]] = []
        self._counters: dict[str, _CounterSeries] = {}
        self._histograms: dict[str, _HistogramSeries] = {}

        # Pre-register all Spec §9.3 metrics
        self.register_counter(
            "memvm_evaluations_total",
            ("decision", "reason"),
            help_text="Total MemVM rule evaluations by decision and reason.",
        )
        self.register_histogram(
            "memvm_evaluation_duration_ms",
            EVALUATION_DURATION_MS_BUCKETS,
            (),
            help_text="MemVM rule evaluation latency in milliseconds.",
        )
        self.register_histogram(
            "memvm_source_age_seconds",
            SOURCE_AGE_SECONDS_BUCKETS,
            (),
            help_text="Age of evaluated source clause revision in seconds.",
        )
        self.register_counter(
            "memvm_shadow_regressions_total",
            (),
            help_text="Total shadow/cohort critical regressions detected.",
        )
        self.register_counter(
            "memvm_advisory_timeouts_total",
            (),
            help_text="Total advisory evaluation timeouts.",
        )
        self.register_counter(
            "memvm_worker_jobs_total",
            ("job_type", "status"),
            help_text="Total background worker jobs processed by job_type and status.",
        )

    def register_counter(
        self,
        name: str,
        label_names: Sequence[str] = (),
        *,
        help_text: str = "",
    ) -> None:
        """Register a counter metric, rejecting any label in FORBIDDEN_METRIC_LABELS."""
        metric_name = _validate_metric_name(name)
        labels = _validate_label_names(label_names, forbid_le=False)
        with self._lock:
            if metric_name in self._counters or metric_name in self._histograms:
                raise ValueError(f"Metric {metric_name!r} is already registered")
            series = _CounterSeries(
                name=metric_name,
                label_names=labels,
                help_text=str(help_text),
            )
            if not labels:
                series.values[()] = 0
            self._counters[metric_name] = series
            self._order.append(("counter", metric_name))

    def register_histogram(
        self,
        name: str,
        buckets: Sequence[float],
        label_names: Sequence[str] = (),
        *,
        help_text: str = "",
    ) -> None:
        """Register a histogram metric, rejecting any label in FORBIDDEN_METRIC_LABELS."""
        metric_name = _validate_metric_name(name)
        validated_buckets = _validate_buckets(buckets)
        labels = _validate_label_names(label_names, forbid_le=True)
        with self._lock:
            if metric_name in self._counters or metric_name in self._histograms:
                raise ValueError(f"Metric {metric_name!r} is already registered")
            series = _HistogramSeries(
                name=metric_name,
                label_names=labels,
                buckets=validated_buckets,
                help_text=str(help_text),
            )
            if not labels:
                series.series[()] = _HistogramState(bucket_counts=[0] * len(validated_buckets))
            self._histograms[metric_name] = series
            self._order.append(("histogram", metric_name))

    def _extract_label_values(
        self,
        expected_names: tuple[str, ...],
        labels: Mapping[str, str] | None,
    ) -> tuple[str, ...]:
        provided = {} if labels is None else dict(labels)
        for k in provided:
            if isinstance(k, str) and k.strip().lower() in FORBIDDEN_METRIC_LABELS:
                raise ValueError(f"Metric label {k!r} is forbidden")
        if set(provided.keys()) != set(expected_names):
            raise ValueError(
                f"Expected label keys {expected_names!r}, got {tuple(sorted(provided.keys()))!r}"
            )
        values: list[str] = []
        for key in expected_names:
            val = provided[key]
            if isinstance(val, Enum):
                val = val.value
            values.append(str(val))
        return tuple(values)

    def inc_counter(
        self,
        name: str,
        labels: Mapping[str, str] | None = None,
        amount: float = 1,
    ) -> None:
        """Increment a registered counter by a non-negative finite amount."""
        if type(amount) is bool or not isinstance(amount, (int, float)):
            raise ValueError("Counter increment must be numeric (not bool)")
        if isinstance(amount, float) and not math.isfinite(amount):
            raise ValueError("Counter increment must be finite")
        if amount < 0:
            raise ValueError("Counter increment must be non-negative")
        with self._lock:
            counter = self._counters.get(name)
            if counter is None:
                raise ValueError(f"Unknown counter metric: {name!r}")
            key = self._extract_label_values(counter.label_names, labels)
            current = counter.values.get(key, 0)
            counter.values[key] = current + amount

    def observe_histogram(
        self,
        name: str,
        value: float,
        labels: Mapping[str, str] | None = None,
    ) -> None:
        """Record a finite observation in a registered histogram."""
        if type(value) is bool or not isinstance(value, (int, float)):
            raise ValueError("Histogram observation must be numeric (not bool)")
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("Histogram observation must be finite")
        with self._lock:
            hist = self._histograms.get(name)
            if hist is None:
                raise ValueError(f"Unknown histogram metric: {name!r}")
            key = self._extract_label_values(hist.label_names, labels)
            state = hist.series.get(key)
            if state is None:
                state = _HistogramState(bucket_counts=[0] * len(hist.buckets))
                hist.series[key] = state
            for idx, upper in enumerate(hist.buckets):
                if numeric <= upper:
                    state.bucket_counts[idx] += 1
            state.total_count += 1
            state.total_sum += numeric

    # ------------------------------------------------------------------
    # Spec §9.3 typed helper methods
    # ------------------------------------------------------------------

    def inc_evaluation(self, decision: str, reason: str, amount: int = 1) -> None:
        """Increment ``memvm_evaluations_total{decision,reason}``."""
        self.inc_counter(
            "memvm_evaluations_total",
            {"decision": str(decision), "reason": str(reason)},
            amount=amount,
        )

    def observe_evaluation_ms(self, duration_ms: float) -> None:
        """Observe evaluation latency in milliseconds on ``memvm_evaluation_duration_ms``."""
        if type(duration_ms) is bool or not isinstance(duration_ms, (int, float)):
            raise ValueError("duration_ms must be numeric (not bool)")
        val = float(duration_ms)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError("duration_ms must be a non-negative finite number")
        self.observe_histogram("memvm_evaluation_duration_ms", val)

    def observe_source_age_seconds(self, age_seconds: float) -> None:
        """Observe source clause age in seconds on ``memvm_source_age_seconds``."""
        if type(age_seconds) is bool or not isinstance(age_seconds, (int, float)):
            raise ValueError("age_seconds must be numeric (not bool)")
        val = float(age_seconds)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError("age_seconds must be a non-negative finite number")
        self.observe_histogram("memvm_source_age_seconds", val)

    def inc_shadow_regression(self, amount: int = 1) -> None:
        """Increment ``memvm_shadow_regressions_total``."""
        self.inc_counter("memvm_shadow_regressions_total", amount=amount)

    def inc_advisory_timeout(self, amount: int = 1) -> None:
        """Increment ``memvm_advisory_timeouts_total``."""
        self.inc_counter("memvm_advisory_timeouts_total", amount=amount)

    def inc_worker_job(self, job_type: str, status: str, amount: int = 1) -> None:
        """Increment ``memvm_worker_jobs_total{job_type,status}``."""
        self.inc_counter(
            "memvm_worker_jobs_total",
            {"job_type": str(job_type), "status": str(status)},
            amount=amount,
        )

    def render_prometheus(self) -> str:
        """Render all registered metrics in deterministic Prometheus text exposition format."""
        lines: list[str] = []
        with self._lock:
            for kind, name in self._order:
                if kind == "counter":
                    counter = self._counters[name]
                    if counter.help_text:
                        lines.append(f"# HELP {counter.name} {_escape_prom_help(counter.help_text)}")
                    lines.append(f"# TYPE {counter.name} counter")
                    for label_vals in sorted(counter.values.keys()):
                        pairs = list(zip(counter.label_names, label_vals, strict=True))
                        label_str = _format_prom_labels(pairs)
                        lines.append(
                            f"{counter.name}{label_str} {_format_prom_number(counter.values[label_vals])}"
                        )
                else:
                    hist = self._histograms[name]
                    if hist.help_text:
                        lines.append(f"# HELP {hist.name} {_escape_prom_help(hist.help_text)}")
                    lines.append(f"# TYPE {hist.name} histogram")
                    for label_vals in sorted(hist.series.keys()):
                        state = hist.series[label_vals]
                        base_pairs = list(zip(hist.label_names, label_vals, strict=True))
                        for upper, count in zip(hist.buckets, state.bucket_counts, strict=True):
                            bucket_pairs = [*base_pairs, ("le", _format_prom_number(upper))]
                            lines.append(
                                f"{hist.name}_bucket{_format_prom_labels(bucket_pairs)} {count}"
                            )
                        inf_pairs = [*base_pairs, ("le", "+Inf")]
                        lines.append(
                            f"{hist.name}_bucket{_format_prom_labels(inf_pairs)} {state.total_count}"
                        )
                        base_label_str = _format_prom_labels(base_pairs)
                        lines.append(
                            f"{hist.name}_sum{base_label_str} {_format_prom_number(state.total_sum)}"
                        )
                        lines.append(f"{hist.name}_count{base_label_str} {state.total_count}")
        return "\n".join(lines) + "\n"


def _is_forbidden_key(key: str, forbidden: frozenset[str]) -> bool:
    normalized = key.strip().lower()
    if normalized in forbidden:
        return True
    tail = normalized.rsplit(".", 1)[-1]
    return tail in forbidden


def _sanitize_value(value: Any, _seen: set[int], forbidden: frozenset[str]) -> Any:
    """Recursively sanitize nested values, stripping any keys matching ``forbidden``."""
    if value is None or type(value) is bool or type(value) is int or type(value) is str:
        return value
    if type(value) is float:
        return value if math.isfinite(value) else str(value)
    if isinstance(value, datetime):
        if value.tzinfo is not None and value.utcoffset() is not None:
            return format_utc(value)
        return value.isoformat()
    if isinstance(value, Enum):
        return _sanitize_value(value.value, _seen, forbidden)
    if hasattr(value, "model_dump") and callable(value.model_dump):
        return _sanitize_value(value.model_dump(mode="python"), _seen, forbidden)
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in _seen:
            return "<cycle>"
        _seen.add(obj_id)
        try:
            sanitized: dict[str, Any] = {}
            for key, item in value.items():
                key_str = str(key)
                if _is_forbidden_key(key_str, forbidden):
                    continue
                sanitized[key_str] = _sanitize_value(item, _seen, forbidden)
            return sanitized
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in _seen:
            return "<cycle>"
        _seen.add(obj_id)
        try:
            return [_sanitize_value(item, _seen, forbidden) for item in value]
        finally:
            _seen.discard(obj_id)
    if isinstance(value, (set, frozenset)):
        obj_id = id(value)
        if obj_id in _seen:
            return "<cycle>"
        _seen.add(obj_id)
        try:
            items = [_sanitize_value(item, _seen, forbidden) for item in value]
            return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, default=str))
        finally:
            _seen.discard(obj_id)
    return str(value)


def _active_otel_trace_id() -> str | None:
    span = trace.get_current_span()
    if span is None:
        return None
    ctx = span.get_span_context()
    if ctx is not None and getattr(ctx, "is_valid", False):
        return f"{ctx.trace_id:032x}"
    return None


def emit_structured_log(
    event: str,
    trace_id: str | None = None,
    **fields: Any,
) -> str:
    """Serialize deterministic single-line JSON log entry, stripping all disallowed secret keys."""
    seen: set[int] = set()
    payload: dict[str, Any] = {}
    for key, val in fields.items():
        key_str = str(key)
        if _is_forbidden_key(key_str, DISALLOWED_DATA_KEYS):
            continue
        payload[key_str] = _sanitize_value(val, seen, DISALLOWED_DATA_KEYS)

    payload["event"] = str(event)
    resolved_trace_id = str(trace_id) if trace_id is not None else _active_otel_trace_id()
    if resolved_trace_id is not None:
        payload["trace_id"] = resolved_trace_id

    line = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    _STRUCTURED_LOGGER.info(line)
    return line


def sanitize_span_attributes(
    attributes: Mapping[str, Any] | None,
) -> dict[str, str | bool | int | float]:
    """Strip forbidden metric labels and disallowed secret keys from OpenTelemetry span attributes."""
    if not attributes:
        return {}
    safe: dict[str, str | bool | int | float] = {}
    for raw_key, raw_val in attributes.items():
        key = str(raw_key)
        if _is_forbidden_key(key, _FORBIDDEN_SPAN_ATTR_KEYS):
            continue
        if raw_val is None:
            continue
        if isinstance(raw_val, Enum):
            raw_val = raw_val.value
        if type(raw_val) is bool or type(raw_val) is int or type(raw_val) is str:
            safe[key] = raw_val
        elif type(raw_val) is float:
            if math.isfinite(raw_val):
                safe[key] = raw_val
        elif isinstance(raw_val, (Mapping, list, tuple, set, frozenset)) or (
            hasattr(raw_val, "model_dump") and callable(raw_val.model_dump)
        ):
            sanitized_nested = _sanitize_value(raw_val, set(), _FORBIDDEN_SPAN_ATTR_KEYS)
            safe[key] = json.dumps(
                sanitized_nested,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        else:
            safe[key] = str(raw_val)
    return safe


@contextmanager
def start_span(
    name: str,
    trace_id: str | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> Iterator[trace.Span]:
    """Start an OpenTelemetry span via ``get_tracer('memvm')`` with sanitized safe attributes."""
    tracer = trace.get_tracer("memvm")
    safe_attrs = sanitize_span_attributes(attributes)
    if trace_id is not None:
        safe_attrs["memvm.trace_id"] = str(trace_id)
    with tracer.start_as_current_span(name, attributes=safe_attrs) as span:
        yield span


__all__ = [
    "EVALUATION_DURATION_MS_BUCKETS",
    "FORBIDDEN_METRIC_LABELS",
    "SOURCE_AGE_SECONDS_BUCKETS",
    "MetricsRegistry",
    "emit_structured_log",
    "sanitize_span_attributes",
    "start_span",
]
