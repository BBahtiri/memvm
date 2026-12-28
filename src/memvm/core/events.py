"""Closed v1 event contract enforcement, recursive secret filter, dedup intake & trace projection."""

from __future__ import annotations

import copy
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any, NoReturn

from memvm.core.canonical import canonical_json, normalize_utc, sha256_digest
from memvm.core.errors import ForbiddenError, ValidationError
from memvm.core.models import (
    INT32_MAX,
    INT64_MAX,
    INT64_MIN,
    EventEnvelope,
    RawTraceRecord,
    RetrievalMode,
    SecurityRejectionRecord,
)
from memvm.storage.protocol import (
    Clock,
    EventIngestResult,
    StorageRepository,
    bound_identifier,
)

DISALLOWED_DATA_KEYS: frozenset[str] = frozenset(
    {
        "prompt",
        "raw_reasoning",
        "api_key",
        "password",
        "token",
        "secret",
        "authorization",
    }
)

PROJECTABLE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "tool.observed",
        "case.decided",
        "epoch.resolved",
        "operation.reserved",
        "operation.conflict",
        "operation.rejected",
    }
)

DEFAULT_PRODUCER_ALLOWLIST: dict[str, frozenset[str]] = {
    "case_adapter": frozenset(
        {
            "tool.observed",
            "case.decided",
            "case.opened",
            "case.closed",
        }
    ),
    "epoch": frozenset(
        {
            "epoch.resolved",
            "operation.reserved",
            "operation.committed",
            "operation.conflict",
            "operation.rejected",
            "operation.aborted",
            "operation.compensated",
        }
    ),
    "memvm": frozenset(
        {
            "source.published",
            "rule.compiled",
            "rule.transitioned",
            "rule.quarantined",
            "rule.evaluated",
            "cohort.scored",
            "pawl.certified",
        }
    ),
    "contrascope": frozenset(
        {
            "audit.completed",
            "audit.flagged",
            "drift.detected",
            "counterfactual.evaluated",
        }
    ),
    "host": frozenset(
        {
            "tool.observed",
            "case.decided",
        }
    ),
}

_VALID_RETRIEVAL_MODES: frozenset[str] = frozenset(mode.value for mode in RetrievalMode)

_DEFAULT_STATUS_BY_EVENT_TYPE: dict[str, str] = {
    "epoch.resolved": "RESOLVED",
    "operation.reserved": "RESERVED",
    "operation.conflict": "CONFLICT",
    "operation.rejected": "REJECTED",
}


def assert_no_disallowed_keys(obj: Any) -> None:
    """Recursively reject disallowed prompt/secret keys across nested dicts, lists, and tuples.

    Keys are normalized via ``str(key).strip().lower()`` against ``DISALLOWED_DATA_KEYS``.
    Raises ``ValidationError("DISALLOWED_DATA_FIELD", ...)`` and NEVER echoes submitted values.
    """
    stack: list[Any] = [obj]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if isinstance(current, Mapping):
            obj_id = id(current)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            items = list(current.items())
            for key, _val in items:
                normalized_key = str(key).strip().lower()
                if normalized_key in DISALLOWED_DATA_KEYS:
                    raise ValidationError(
                        "DISALLOWED_DATA_FIELD",
                        f"Disallowed data field key: {normalized_key}",
                    )
            for _key, val in reversed(items):
                if isinstance(val, (Mapping, list, tuple)):
                    stack.append(val)
        elif isinstance(current, (list, tuple)):
            obj_id = id(current)
            if obj_id in seen:
                continue
            seen.add(obj_id)
            for item in reversed(current):
                if isinstance(item, (Mapping, list, tuple)):
                    stack.append(item)


def _extract_result_status(event_type: str, data: Mapping[str, Any]) -> str:
    for key in ("result_status", "status", "decision"):
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip():
            return bound_identifier(raw.strip(), 64)
    return _DEFAULT_STATUS_BY_EVENT_TYPE.get(event_type, "UNKNOWN")


def _extract_retrieval_mode(data: Mapping[str, Any]) -> RetrievalMode:
    raw_mode = data.get("retrieval_mode")
    if isinstance(raw_mode, str) and raw_mode in _VALID_RETRIEVAL_MODES:
        return RetrievalMode(raw_mode)
    raw_used_compiled = data.get("used_compiled_rule")
    if type(raw_used_compiled) is bool:
        return (
            RetrievalMode.COMPILED_RULE
            if raw_used_compiled
            else RetrievalMode.RAW_TRACE_SEARCH
        )
    return RetrievalMode.UNKNOWN


def project_event_to_trace(event: EventEnvelope) -> RawTraceRecord | None:
    """Deterministically project a projectable v1 event into a typed RawTraceRecord.

    Returns ``None`` for non-projectable event types. Uses strict type checks so strings
    (e.g. ``"false"``) or integers (e.g. ``1``) are never coerced into booleans.
    """
    if event.type not in PROJECTABLE_EVENT_TYPES:
        return None

    assert_no_disallowed_keys(event.data)
    data = event.data

    raw_tool = data.get("tool")
    if isinstance(raw_tool, str) and raw_tool.strip():
        tool = bound_identifier(raw_tool.strip(), 128)
    else:
        tool = bound_identifier(event.type, 128)

    raw_workflow = data.get("workflow")
    workflow = raw_workflow.strip() if isinstance(raw_workflow, str) and raw_workflow.strip() else None

    raw_refs = data.get("source_refs")
    if isinstance(raw_refs, list) and all(isinstance(item, str) for item in raw_refs):
        source_refs: list[str] = list(raw_refs)
    else:
        source_refs = []

    raw_success = data.get("independent_success")
    independent_success = raw_success if type(raw_success) is bool else None

    raw_cost = data.get("cost_minor")
    if type(raw_cost) is int:
        cost_minor = max(INT64_MIN, min(INT64_MAX, raw_cost))
    else:
        cost_minor = 0

    raw_latency = data.get("latency_ms")
    if type(raw_latency) is int and raw_latency >= 0:
        latency_ms = min(INT32_MAX, raw_latency)
    else:
        latency_ms = 0

    try:
        observation_copy = copy.deepcopy(dict(data))
    except RecursionError as exc:
        raise ValidationError(
            "INVALID_EVENT_DATA",
            "Event data exceeds maximum nesting depth",
        ) from exc

    return RawTraceRecord(
        tenant_id=event.tenant_id,
        trace_record_id=bound_identifier(f"evt:{event.producer}:{event.event_id}", 128),
        run_id=event.run_id,
        workflow=workflow,
        tool=tool,
        input_shape={str(k): type(v).__name__ for k, v in data.items()},
        source_refs=source_refs,
        observation=observation_copy,
        result_status=_extract_result_status(event.type, data),
        independent_success=independent_success,
        cost_minor=cost_minor,
        latency_ms=latency_ms,
        retrieval_mode=_extract_retrieval_mode(data),
        occurred_at=event.occurred_at,
    )


def build_memvm_event(
    tenant_id: str,
    stream_id: str,
    seq: int,
    run_id: str,
    event_type: str,
    data: dict[str, Any],
    occurred_at: datetime | str | None = None,
    event_id: str | None = None,
    trace_id: str | None = None,
) -> EventEnvelope:
    """Build a closed v1 EventEnvelope authored by producer ``'memvm'``."""
    allowed_memvm_types = DEFAULT_PRODUCER_ALLOWLIST["memvm"]
    if event_type not in allowed_memvm_types:
        raise ValidationError(
            "UNTRUSTED_EVENT_TYPE",
            f"Event type {event_type!r} is not allowlisted for producer 'memvm'",
        )
    if not isinstance(data, dict):
        raise ValidationError("INVALID_EVENT_DATA", "Event data must be a JSON object")

    assert_no_disallowed_keys(data)
    try:
        canonical_json(data)
        data_copy = copy.deepcopy(data)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError(
            "INVALID_EVENT_DATA",
            "Event data must be valid finite JSON",
        ) from exc

    ts = datetime.now(UTC) if occurred_at is None else occurred_at
    eid = f"evt-{uuid.uuid4().hex}" if event_id is None else event_id
    return EventEnvelope(
        v=1,
        tenant_id=tenant_id,
        producer="memvm",
        stream_id=stream_id,
        seq=seq,
        event_id=eid,
        run_id=run_id,
        occurred_at=ts,
        type=event_type,
        trace_id=trace_id,
        data=data_copy,
    )


class EventService:
    """Deduplicated shared v1 event intake service with allowlist & secret-filter enforcement."""

    def __init__(
        self,
        repo: StorageRepository,
        clock: Clock,
        producer_allowlist: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        self.repo = repo
        self.clock = clock
        source = DEFAULT_PRODUCER_ALLOWLIST if producer_allowlist is None else producer_allowlist
        self.producer_allowlist: dict[str, frozenset[str]] = {
            str(producer): frozenset(types) for producer, types in source.items()
        }

    def _record_and_reject(
        self,
        *,
        auth_tenant_id: str,
        auth_subject: str,
        reason_code: str,
        message: str,
        endpoint: str,
        occurred_at: datetime,
        sanitized_context: dict[str, Any],
    ) -> NoReturn:
        self.repo.record_security_rejection(
            SecurityRejectionRecord(
                rejection_id=bound_identifier(f"rej-{uuid.uuid4().hex}", 128),
                auth_tenant_id=auth_tenant_id,
                auth_subject=auth_subject,
                reason_code=reason_code,
                endpoint=endpoint,
                occurred_at=occurred_at,
                sanitized_context=sanitized_context,
            )
        )
        raise ForbiddenError(reason_code, message, security_event=False)

    def ingest_event(
        self,
        event: EventEnvelope,
        principal_tenant_id: str,
        principal_subject: str,
        principal_producer: str | None,
        *,
        endpoint: str = "/v1/events",
    ) -> EventIngestResult:
        """Validate, authorize, deduplicate, and atomically ingest a closed v1 event.

        Security-Rejection Single-Audit Contract (Ruling 5):
        - When ``event.tenant_id != principal_tenant_id`` (``403 TENANT_MISMATCH``),
          ``principal_producer is None or event.producer != principal_producer``
          (``403 PRODUCER_MISMATCH``), or ``event.type`` is not allowlisted for
          ``event.producer`` (``403 UNTRUSTED_EVENT_TYPE``), this method persists
          EXACTLY ONE sanitized ``SecurityRejectionRecord`` (via
          ``repo.record_security_rejection``, excluding any foreign tenant IDs and any
          submitted event data values) and then raises
          ``ForbiddenError(code, message, security_event=False)`` so HTTP/transport
          middleware auditing ``exc.security_event == True`` NEVER double-records it.
        """
        if not isinstance(event, EventEnvelope):
            raise ValidationError("INVALID_EVENT", "event must be an EventEnvelope")
        if not isinstance(principal_tenant_id, str) or not principal_tenant_id.strip():
            raise ValidationError(
                "INVALID_TENANT_ID",
                "principal_tenant_id must be a non-empty string",
            )
        if not isinstance(principal_subject, str) or not principal_subject.strip():
            raise ValidationError(
                "INVALID_SUBJECT",
                "principal_subject must be a non-empty string",
            )

        now = normalize_utc(self.clock.now())
        bounded_tenant = bound_identifier(principal_tenant_id, 128)
        bounded_subject = bound_identifier(principal_subject, 128)
        bounded_endpoint = bound_identifier(
            endpoint if isinstance(endpoint, str) and endpoint.strip() else "/v1/events",
            256,
        )

        # 1) Tenant isolation check (never log foreign tenant IDs or submitted data values)
        if event.tenant_id != principal_tenant_id:
            self._record_and_reject(
                auth_tenant_id=bounded_tenant,
                auth_subject=bounded_subject,
                reason_code="TENANT_MISMATCH",
                message="Event tenant_id does not match authenticated principal tenant",
                endpoint=bounded_endpoint,
                occurred_at=now,
                sanitized_context={"field": "tenant_id", "mismatch": True},
            )

        # 2) Producer identity binding check
        if (
            principal_producer is None
            or not isinstance(principal_producer, str)
            or not principal_producer.strip()
            or event.producer != principal_producer
        ):
            expected_producer = (
                bound_identifier(principal_producer, 128)
                if isinstance(principal_producer, str) and principal_producer.strip()
                else None
            )
            self._record_and_reject(
                auth_tenant_id=bounded_tenant,
                auth_subject=bounded_subject,
                reason_code="PRODUCER_MISMATCH",
                message="Event producer does not match authenticated principal producer",
                endpoint=bounded_endpoint,
                occurred_at=now,
                sanitized_context={
                    "field": "producer",
                    "expected_producer": expected_producer,
                },
            )

        # 3) Per-producer event type allowlist check
        allowed_types = self.producer_allowlist.get(event.producer, frozenset())
        if event.type not in allowed_types:
            self._record_and_reject(
                auth_tenant_id=bounded_tenant,
                auth_subject=bounded_subject,
                reason_code="UNTRUSTED_EVENT_TYPE",
                message="Event type is not allowlisted for producer",
                endpoint=bounded_endpoint,
                occurred_at=now,
                sanitized_context={
                    "field": "type",
                    "producer": bound_identifier(event.producer, 128),
                },
            )

        # 4) Recursive disallowed prompt/secret key rejection (zero values echoed)
        assert_no_disallowed_keys(event.data)

        # 5) Canonical finite-JSON digest over the full closed envelope
        try:
            canonical_digest = sha256_digest(event)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValidationError(
                "INVALID_EVENT_DATA",
                "Event data must be valid finite JSON",
            ) from exc

        # 6) Deterministic trace projection & atomic commit-before-acknowledge intake
        trace_record = project_event_to_trace(event)
        return self.repo.ingest_event_atomic(
            event=event,
            canonical_digest=canonical_digest,
            trace_record=trace_record,
            now=now,
        )


__all__ = [
    "DEFAULT_PRODUCER_ALLOWLIST",
    "DISALLOWED_DATA_KEYS",
    "PROJECTABLE_EVENT_TYPES",
    "EventService",
    "assert_no_disallowed_keys",
    "build_memvm_event",
    "project_event_to_trace",
]
