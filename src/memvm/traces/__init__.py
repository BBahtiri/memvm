"""Lossless raw-trace archival store and cost-vs-accuracy telemetry comparator."""

from memvm.traces.store import TraceService
from memvm.traces.telemetry import compute_trace_telemetry

__all__ = [
    "TraceService",
    "compute_trace_telemetry",
]
