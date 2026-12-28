"""Atomic StorageRepository protocol, clocks, snapshot/result types, and packaged migration loader."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol, runtime_checkable

from memvm.core.canonical import normalize_utc
from memvm.core.models import (
    EventEnvelope,
    PairRecordInput,
    PawlCertificateRecord,
    PawlExperimentRecord,
    RawTraceRecord,
    RuleInput,
    RuleState,
    RuleVersionRecord,
    SecurityRejectionRecord,
    SourcePublishRequest,
    SourceRevisionRecord,
    TransitionRecord,
    TransitionRequest,
    WorkerJobRecord,
)

# Exact rule lifecycle state machine (Spec Section 6.2 #3)
ALLOWED_TRANSITIONS: dict[RuleState, frozenset[RuleState]] = {
    RuleState.SHADOW: frozenset({RuleState.ACTIVE, RuleState.QUARANTINED, RuleState.RETIRED}),
    RuleState.ACTIVE: frozenset({RuleState.QUARANTINED, RuleState.RETIRED}),
    RuleState.QUARANTINED: frozenset({RuleState.RETIRED}),
    RuleState.RETIRED: frozenset(),
}

InheritanceValidator = Callable[[RuleInput, int, RuleVersionRecord, int], None]

_ERROR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}\Z")


def extract_cohort_id_from_payload(payload_json: Any) -> str | None:
    """Safely extract non-empty cohort_id from serialized worker_jobs.payload_json."""
    if isinstance(payload_json, dict):
        parsed: Any = payload_json
    elif isinstance(payload_json, str):
        try:
            parsed = json.loads(payload_json)
        except (ValueError, TypeError, RecursionError):
            return None
    else:
        return None
    if not isinstance(parsed, dict):
        return None
    cohort_id = parsed.get("cohort_id")
    if type(cohort_id) is str and cohort_id.strip():
        return cohort_id
    return None


def build_failed_cohort_summary(error: str, terminal_status: str) -> dict[str, str]:
    """Build a sanitized, secret-free failure summary for eval_cohorts.summary_json."""
    raw = error.strip() if isinstance(error, str) else ""
    if ":" in raw:
        prefix, rest = raw.split(":", 1)
        code_candidate = prefix.strip()
        if _ERROR_CODE_RE.fullmatch(code_candidate):
            first_line = rest.strip().splitlines()[0] if rest.strip() else code_candidate
            cleaned = "".join(ch for ch in first_line if ord(ch) >= 0x20 and ord(ch) != 0x7F)[:256]
            return {
                "error_code": code_candidate,
                "message": cleaned or code_candidate,
            }
    if terminal_status == "PARKED":
        return {
            "error_code": "EVAL_COHORT_PARKED",
            "message": "Cohort evaluation failed after exhausting maximum worker attempts",
        }
    return {
        "error_code": "EVAL_COHORT_REJECTED",
        "message": "Cohort evaluation job was permanently rejected",
    }


def bound_identifier(value: str, max_length: int) -> str:
    """Deterministically bound a system-generated identifier or path to max_length.

    When ``len(value) <= max_length``, returns ``value`` unchanged. Otherwise
    truncates the prefix and appends ``:<16-hex-sha256>`` so the result has
    exact length ``max_length`` and remains deterministic and collision-resistant.
    """
    if max_length < 1:
        raise ValueError("max_length must be >= 1")
    if len(value) <= max_length:
        return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    suffix = f":{digest[:16]}"
    if max_length <= len(suffix):
        return digest[:max_length]
    return f"{value[: max_length - len(suffix)]}{suffix}"


def load_migration_sql(
    dialect: Literal["sqlite", "postgres"], filename: str = "001_initial.sql"
) -> str:
    """Load packaged SQL migration text via importlib.resources (wheel-safe)."""
    if dialect not in ("sqlite", "postgres"):
        raise ValueError(f"Unsupported migration dialect: {dialect!r}")
    return (
        importlib.resources.files("memvm.storage")
        .joinpath("migrations", dialect, filename)
        .read_text(encoding="utf-8")
    )


@runtime_checkable
class Clock(Protocol):
    """UTC clock abstraction for deterministic expiry and worker lease testing."""

    def now(self) -> datetime:
        """Return the current timezone-aware UTC datetime."""
        ...


class SystemClock:
    """Production wall-clock returning timezone-aware UTC timestamps."""

    def now(self) -> datetime:
        return datetime.now(UTC)


class FakeClock:
    """Deterministic controllable UTC clock for boundary and lease-timeline tests."""

    def __init__(self, initial: datetime | str | None = None) -> None:
        if initial is None:
            self._now = datetime.now(UTC)
        else:
            self._now = normalize_utc(initial)

    def now(self) -> datetime:
        return self._now

    def set(self, dt: datetime | str) -> datetime:
        self._now = normalize_utc(dt)
        return self._now

    def advance(self, seconds: float) -> datetime:
        self._now = self._now + timedelta(seconds=seconds)
        return self._now

    def advance_us(self, microseconds: int) -> datetime:
        self._now = self._now + timedelta(microseconds=microseconds)
        return self._now


@dataclass(frozen=True)
class PublishSourceResult:
    """Outcome of an atomic source clause publication and drift quarantine cascade."""

    revision: SourceRevisionRecord
    created: bool
    quarantined_rules: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class EventIngestResult:
    """Outcome of transactional event intake and deduplication."""

    status: Literal["ACCEPTED", "DUPLICATE"]
    event_id: str


@dataclass(frozen=True)
class ActiveRuleSnapshot:
    """Single-snapshot direct lookup of an ACTIVE rule version with its source pointer and revision."""

    rule: RuleVersionRecord
    source_revision: SourceRevisionRecord
    current_revision: int
    effective_valid_until: datetime | None = None
    ancestor_stale: bool = False


@dataclass(frozen=True)
class ScopedRoutingCandidate:
    """Single-snapshot scoped routing candidate (ACTIVE or previously-activated QUARANTINED)."""

    rule: RuleVersionRecord
    source_revision: SourceRevisionRecord
    current_revision: int
    effective_valid_until: datetime | None = None
    ancestor_stale: bool = False


@dataclass(frozen=True)
class JobEffectBatch:
    """Structured DB side effects committed atomically inside a fenced worker completion."""

    cohort_update: dict[str, Any] | None = None
    pawl_certificate: PawlCertificateRecord | None = None
    system_quarantine_rule: dict[str, Any] | None = None
    quarantine_expired_source_id: str | None = None
    quarantine_expired_all: bool = False


@runtime_checkable
class StorageRepository(Protocol):
    """Tenant-scoped atomic storage repository contract implemented by SQLite & PostgreSQL adapters.

    Security-Rejection Single-Audit Invariant (Ruling 5):
    - ``apply_transition_atomic`` rolls back the business transaction and persists the
      sanitized ``SELF_APPROVAL_FORBIDDEN`` row to ``security_rejections`` in its own
      independent committed transaction (so both CLI and HTTP callers always audit it
      once), then raises ``ForbiddenError("SELF_APPROVAL_FORBIDDEN", ..., security_event=False)``
      so transport/HTTP exception handlers that audit ``exc.security_event == True`` NEVER
      double-record the same rejection.
    - Storage-raised ``TENANT_MISMATCH`` errors (``ingest_event_atomic``,
      ``register_pawl_experiment``, ``save_pawl_certificate`` / ``commit_job_result_atomic``)
      do NOT persist inside storage and raise ``ForbiddenError("TENANT_MISMATCH", ..., security_event=True)``
      for the caller/API boundary to audit once.
    """

    def apply_migrations(self) -> None: ...

    def publish_source_atomic(
        self,
        tenant_id: str,
        source_id: str,
        req: SourcePublishRequest,
        payload_digest: str,
        actor: str,
        now: datetime,
    ) -> PublishSourceResult: ...

    def get_source(
        self, tenant_id: str, source_id: str
    ) -> tuple[int, SourceRevisionRecord] | None: ...

    def get_source_revision(
        self, tenant_id: str, source_id: str, revision: int
    ) -> SourceRevisionRecord | None: ...

    def compile_rule_atomic(
        self,
        tenant_id: str,
        rule_id: str,
        version: int,
        rule_input: RuleInput,
        actor: str,
        now: datetime,
        validate_inheritance: InheritanceValidator,
    ) -> tuple[RuleVersionRecord, bool]: ...

    def get_rule_version(
        self, tenant_id: str, rule_id: str, version: int
    ) -> RuleVersionRecord | None: ...

    def list_rule_transitions(
        self, tenant_id: str, rule_id: str, version: int
    ) -> list[TransitionRecord]: ...

    def apply_transition_atomic(
        self,
        tenant_id: str,
        rule_id: str,
        version: int,
        transition_id: str,
        req: TransitionRequest,
        request_digest: str,
        reviewer_id: str,
        now: datetime,
        validate_inheritance: InheritanceValidator,
        enforce_pawl_retirement_gate: bool = False,
    ) -> tuple[RuleVersionRecord, TransitionRecord, bool]: ...

    def get_active_rule_snapshot(
        self, tenant_id: str, rule_id: str
    ) -> ActiveRuleSnapshot | None: ...

    def list_routing_candidates_snapshot(
        self, tenant_id: str, tool: str, currency: str
    ) -> list[ScopedRoutingCandidate]: ...

    def ingest_event_atomic(
        self,
        event: EventEnvelope,
        canonical_digest: str,
        trace_record: RawTraceRecord | None,
        now: datetime,
    ) -> EventIngestResult: ...

    def record_security_rejection(self, rejection: SecurityRejectionRecord) -> None: ...

    def list_security_rejections(
        self, tenant_id: str, limit: int = 100
    ) -> list[SecurityRejectionRecord]: ...

    def create_cohort(self, tenant_id: str, cohort: dict[str, Any]) -> dict[str, Any]: ...

    def get_cohort(self, tenant_id: str, cohort_id: str) -> dict[str, Any] | None: ...

    def add_pairs(
        self,
        tenant_id: str,
        cohort_id: str,
        pairs: list[PairRecordInput],
        now: datetime,
    ) -> int: ...

    def finalize_cohort_atomic(
        self, tenant_id: str, cohort_id: str, now: datetime
    ) -> WorkerJobRecord: ...

    def list_pairs(self, tenant_id: str, cohort_id: str) -> list[dict[str, Any]]: ...

    def list_pairs_for_rule(
        self, tenant_id: str, rule_id: str, version: int
    ) -> list[dict[str, Any]]: ...

    def register_pawl_experiment(
        self, tenant_id: str, exp: PawlExperimentRecord
    ) -> PawlExperimentRecord: ...

    def get_pawl_experiment(
        self, tenant_id: str, experiment_id: str
    ) -> PawlExperimentRecord | None: ...

    def record_pawl_assignment(
        self, tenant_id: str, experiment_id: str, trial: dict[str, Any]
    ) -> dict[str, Any]: ...

    def record_pawl_outcome(
        self,
        tenant_id: str,
        experiment_id: str,
        assignment_seq: int,
        reward: float,
        critical_regression: bool,
        outcome_delay_s: float,
        recorded_at: datetime,
        outcome_matured_at: datetime,
    ) -> dict[str, Any]: ...

    def list_pawl_trials(self, tenant_id: str, experiment_id: str) -> list[dict[str, Any]]: ...

    def save_pawl_certificate(self, tenant_id: str, cert: PawlCertificateRecord) -> None: ...

    def list_pawl_certificates(
        self, tenant_id: str, subject_kind: str, subject_id: str
    ) -> list[PawlCertificateRecord]: ...

    def insert_raw_trace(self, trace: RawTraceRecord) -> None: ...

    def search_raw_traces(
        self,
        tenant_id: str,
        tool: str | None = None,
        workflow: str | None = None,
        result_status: str | None = None,
        independent_success: bool | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[RawTraceRecord]: ...

    def enqueue_job(
        self,
        tenant_id: str,
        job_type: str,
        payload: dict[str, Any],
        now: datetime,
        max_attempts: int = 10,
    ) -> WorkerJobRecord: ...

    def get_job(self, tenant_id: str, job_id: str) -> WorkerJobRecord | None: ...

    def lease_next_job_privileged(
        self, now: datetime, lease_seconds: int = 30
    ) -> WorkerJobRecord | None: ...

    def lease_job_for_tenant(
        self,
        tenant_id: str,
        job_id: str,
        now: datetime,
        lease_seconds: int = 30,
    ) -> WorkerJobRecord | None: ...

    def renew_job_lease(
        self,
        tenant_id: str,
        job_id: str,
        lease_token: str,
        now: datetime,
        lease_seconds: int = 30,
    ) -> bool: ...

    def commit_job_result_atomic(
        self,
        tenant_id: str,
        job_id: str,
        lease_token: str,
        result: dict[str, Any],
        effects: JobEffectBatch,
        now: datetime,
    ) -> bool: ...

    def fail_job(
        self,
        tenant_id: str,
        job_id: str,
        lease_token: str,
        error: str,
        retry_after_s: float | None,
        permanent_reject: bool,
        now: datetime,
    ) -> str | None: ...


__all__ = [
    "ALLOWED_TRANSITIONS",
    "ActiveRuleSnapshot",
    "Clock",
    "EventIngestResult",
    "FakeClock",
    "InheritanceValidator",
    "JobEffectBatch",
    "PublishSourceResult",
    "ScopedRoutingCandidate",
    "StorageRepository",
    "SystemClock",
    "bound_identifier",
    "build_failed_cohort_summary",
    "extract_cohort_id_from_payload",
    "load_migration_sql",
]
