"""SQLite 3.45+ storage adapter implementing MemVM's atomic StorageRepository protocol."""

from __future__ import annotations

import json
import math
import secrets
import sqlite3
import threading
import uuid
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

from memvm.core.canonical import (
    canonical_json,
    format_sqlite_utc,
    format_utc,
    normalize_utc,
    sha256_digest,
)
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from memvm.core.models import (
    ApplicabilityHeader,
    EventEnvelope,
    JobStatus,
    JobType,
    Operator,
    PairRecordInput,
    PawlCertificateRecord,
    PawlDecision,
    PawlDiagnostic,
    PawlExperimentRecord,
    RawTraceRecord,
    RetrievalMode,
    RuleAction,
    RuleInput,
    RuleState,
    RuleVersionRecord,
    SecurityRejectionRecord,
    SourceMetadata,
    SourcePublishRequest,
    SourceRevisionRecord,
    TransitionRecord,
    TransitionRequest,
    TrialMode,
    WorkerJobRecord,
)
from memvm.storage.protocol import (
    ALLOWED_TRANSITIONS,
    ActiveRuleSnapshot,
    EventIngestResult,
    InheritanceValidator,
    JobEffectBatch,
    PublishSourceResult,
    ScopedRoutingCandidate,
    bound_identifier,
    build_failed_cohort_summary,
    extract_cohort_id_from_payload,
    load_migration_sql,
)


class _SelfApprovalRollback(Exception):
    """Internal control-flow sentinel to roll back business tx before independent audit write."""


def _classify_integrity_error(
    exc: sqlite3.IntegrityError,
    *,
    conflict_code: str,
    conflict_message: str,
    validation_code: str,
    validation_message: str,
) -> ConflictError | ValidationError:
    """Classify sqlite3.IntegrityError into ValidationError (CHECK/NOTNULL) or ConflictError (PK/UNIQUE)."""
    code = getattr(exc, "sqlite_errorcode", None)
    msg = str(exc)
    if (
        code in (sqlite3.SQLITE_CONSTRAINT_CHECK, sqlite3.SQLITE_CONSTRAINT_NOTNULL)
        or "CHECK constraint failed" in msg
        or "NOT NULL constraint failed" in msg
    ):
        return ValidationError(validation_code, f"{validation_message}: {msg}")
    if (
        code in (sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY)
        or "UNIQUE constraint failed" in msg
    ):
        return ConflictError(conflict_code, conflict_message)
    return ValidationError(validation_code, f"{validation_message}: {msg}")


def _require_finite_float(value: float, *, field_name: str, error_code: str) -> float:
    """Reject NaN/Infinity floats before SQLite converts NaN to NULL."""
    val = float(value)
    if not math.isfinite(val):
        raise ValidationError(error_code, f"{field_name} must be a finite float")
    return val


class SQLiteRepository:
    """Thread-safe SQLite 3.45+ implementation of StorageRepository.

    Guarantees:
    - All writes run inside explicit ``BEGIN IMMEDIATE`` transactions.
    - All evaluation reads run inside a single consistent read-only snapshot.
    - Every timestamp column is stored as fixed-width 27-char 6-microsecond UTC text
      (``format_sqlite_utc``) so SQL lexicographic comparisons match exact UTC chronology.
    - ``record_security_rejection`` commits in its own independent transaction so audit
      records survive any rolled-back business transaction.
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_connection()

    def _configure_connection(self) -> None:
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL;")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                if self._conn.in_transaction:
                    self._conn.execute("COMMIT")

    @contextmanager
    def _read_snapshot(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                yield self._conn
            finally:
                if self._conn.in_transaction:
                    self._conn.execute("COMMIT")

    def apply_migrations(self) -> None:
        sql = load_migration_sql("sqlite", "001_initial.sql")
        with self._lock:
            self._conn.executescript(sql)
            self._conn.execute("PRAGMA foreign_keys = ON;")

    def backup_to(self, target_path: str) -> None:
        dst_path = Path(target_path)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dst_conn = sqlite3.connect(str(dst_path))
            try:
                self._conn.backup(dst_conn)
            finally:
                dst_conn.close()

    # ------------------------------------------------------------------
    # Row deserializers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_source_revision(row: sqlite3.Row, prefix: str = "") -> SourceRevisionRecord:
        return SourceRevisionRecord(
            tenant_id=row["tenant_id"],
            source_id=row["source_id"],
            revision=row[f"{prefix}revision"],
            threshold_minor=row[f"{prefix}threshold_minor"],
            valid_until=normalize_utc(row[f"{prefix}valid_until"]),
            metadata=SourceMetadata.model_validate(json.loads(row[f"{prefix}metadata_json"])),
            payload_digest=row[f"{prefix}payload_digest"],
            created_by=row[f"{prefix}created_by"],
            created_at=normalize_utc(row[f"{prefix}created_at"]),
        )

    @staticmethod
    def _row_to_rule_version(row: sqlite3.Row) -> RuleVersionRecord:
        return RuleVersionRecord(
            tenant_id=row["tenant_id"],
            rule_id=row["rule_id"],
            version=row["version"],
            source_id=row["source_id"],
            source_revision=row["source_revision"],
            tool=row["tool"],
            currency=row["currency"],
            operator=Operator(row["operator"]),
            action=RuleAction(row["action"]),
            scope_path=row["scope_path"],
            parent_rule_id=row["parent_rule_id"],
            parent_version=row["parent_version"],
            applicability=ApplicabilityHeader.model_validate(json.loads(row["applicability_json"])),
            compiled=json.loads(row["compiled_json"]),
            compiled_digest=row["compiled_digest"],
            state=RuleState(row["state"]),
            was_activated=bool(row["was_activated"]),
            created_by=row["created_by"],
            created_at=normalize_utc(row["created_at"]),
            updated_at=normalize_utc(row["updated_at"]),
        )

    @staticmethod
    def _row_to_transition(row: sqlite3.Row) -> TransitionRecord:
        return TransitionRecord(
            tenant_id=row["tenant_id"],
            rule_id=row["rule_id"],
            version=row["version"],
            transition_id=row["transition_id"],
            from_state=RuleState(row["from_state"]),
            to_state=RuleState(row["to_state"]),
            review_id=row["review_id"],
            reviewer_id=row["reviewer_id"],
            reason=row["reason"],
            request_digest=row["request_digest"],
            created_at=normalize_utc(row["created_at"]),
        )

    @staticmethod
    def _row_to_security_rejection(row: sqlite3.Row) -> SecurityRejectionRecord:
        return SecurityRejectionRecord(
            rejection_id=row["rejection_id"],
            auth_tenant_id=row["auth_tenant_id"],
            auth_subject=row["auth_subject"],
            reason_code=row["reason_code"],
            endpoint=row["endpoint"],
            occurred_at=normalize_utc(row["occurred_at"]),
            sanitized_context=json.loads(row["sanitized_context_json"]),
        )

    @staticmethod
    def _row_to_cohort(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "cohort_id": row["cohort_id"],
            "rule_id": row["rule_id"],
            "candidate_version": row["candidate_version"],
            "use_case": row["use_case"],
            "model_revision": row["model_revision"],
            "tool_set": json.loads(row["tool_set_json"]),
            "source_id": row["source_id"],
            "source_revision": row["source_revision"],
            "target_population": row["target_population"],
            "sample_count": row["sample_count"],
            "decision_threshold": row["decision_threshold"],
            "min_pairs": row["min_pairs"],
            "status": row["status"],
            "summary": None if row["summary_json"] is None else json.loads(row["summary_json"]),
            "created_by": row["created_by"],
            "created_at": normalize_utc(row["created_at"]),
            "updated_at": normalize_utc(row["updated_at"]),
        }

    @staticmethod
    def _row_to_pair(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "cohort_id": row["cohort_id"],
            "pair_id": row["pair_id"],
            "case_id": row["case_id"],
            "split": row["split"],
            "split_group": row["split_group"],
            "branch_order": row["branch_order"],
            "inputs_equivalent": bool(row["inputs_equivalent"]),
            "with_advice_correct": (
                None if row["with_advice_correct"] is None else bool(row["with_advice_correct"])
            ),
            "without_advice_correct": (
                None
                if row["without_advice_correct"] is None
                else bool(row["without_advice_correct"])
            ),
            "critical_regression": bool(row["critical_regression"]),
            "exclusion_reason": row["exclusion_reason"],
            "extra_reviews": row["extra_reviews"],
            "cost_delta_minor": row["cost_delta_minor"],
            "latency_delta_ms": row["latency_delta_ms"],
            "oracle_type": row["oracle_type"],
            "recorded_at": normalize_utc(row["recorded_at"]),
        }

    @staticmethod
    def _row_to_pawl_experiment(row: sqlite3.Row) -> PawlExperimentRecord:
        return PawlExperimentRecord(
            tenant_id=row["tenant_id"],
            experiment_id=row["experiment_id"],
            subject_kind=row["subject_kind"],
            subject_id=row["subject_id"],
            subject_revision_digest=row["subject_revision_digest"],
            mode=TrialMode(row["mode"]),
            evaluator_version=row["evaluator_version"],
            assignment_policy=row["assignment_policy"],
            q_min=row["q_min"],
            scale_bound=row["scale_bound"],
            alpha=row["alpha"],
            error_scope=row["error_scope"],
            min_samples=row["min_samples"],
            authorized=bool(row["authorized"]),
            created_by=row["created_by"],
            created_at=normalize_utc(row["created_at"]),
        )

    @staticmethod
    def _row_to_pawl_trial(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "experiment_id": row["experiment_id"],
            "assignment_seq": row["assignment_seq"],
            "trial_id": row["trial_id"],
            "eligible": bool(row["eligible"]),
            "withholding_prob": row["withholding_prob"],
            "withheld": bool(row["withheld"]),
            "baseline_score": row["baseline_score"],
            "assigned_at": normalize_utc(row["assigned_at"]),
            "outcome_recorded": bool(row["outcome_recorded"]),
            "reward": row["reward"],
            "critical_regression": bool(row["critical_regression"]),
            "outcome_delay_s": row["outcome_delay_s"],
            "recorded_at": None if row["recorded_at"] is None else normalize_utc(row["recorded_at"]),
            "outcome_matured_at": (
                None
                if row["outcome_matured_at"] is None
                else normalize_utc(row["outcome_matured_at"])
            ),
        }

    @staticmethod
    def _row_to_pawl_certificate(row: sqlite3.Row) -> PawlCertificateRecord:
        return PawlCertificateRecord(
            tenant_id=row["tenant_id"],
            certificate_id=row["certificate_id"],
            experiment_id=row["experiment_id"],
            subject_kind=row["subject_kind"],
            subject_id=row["subject_id"],
            subject_revision_digest=row["subject_revision_digest"],
            decision=PawlDecision(row["decision"]),
            diagnostic_code=(
                None if row["diagnostic_code"] is None else PawlDiagnostic(row["diagnostic_code"])
            ),
            sample_count=row["sample_count"],
            resolved_prefix_seq=row["resolved_prefix_seq"],
            pending_count=row["pending_count"],
            unresolved_gaps=row["unresolved_gaps"],
            ineligible_count=row["ineligible_count"],
            critical_regressions=row["critical_regressions"],
            mean_lift=row["mean_lift"],
            lcb=row["lcb"],
            ucb=row["ucb"],
            alpha=row["alpha"],
            error_scope=row["error_scope"],
            method=row["method"],
            retirement_recommended=bool(row["retirement_recommended"]),
            issued_at=normalize_utc(row["issued_at"]),
        )

    @staticmethod
    def _row_to_raw_trace(row: sqlite3.Row) -> RawTraceRecord:
        return RawTraceRecord(
            tenant_id=row["tenant_id"],
            trace_record_id=row["trace_record_id"],
            run_id=row["run_id"],
            workflow=row["workflow"],
            tool=row["tool"],
            input_shape=json.loads(row["input_shape_json"]),
            source_refs=json.loads(row["source_refs_json"]),
            observation=json.loads(row["observation_json"]),
            result_status=row["result_status"],
            independent_success=(
                None if row["independent_success"] is None else bool(row["independent_success"])
            ),
            cost_minor=row["cost_minor"],
            latency_ms=row["latency_ms"],
            retrieval_mode=RetrievalMode(row["retrieval_mode"]),
            occurred_at=normalize_utc(row["occurred_at"]),
        )

    @staticmethod
    def _row_to_worker_job(row: sqlite3.Row) -> WorkerJobRecord:
        return WorkerJobRecord(
            job_id=row["job_id"],
            tenant_id=row["tenant_id"],
            job_type=JobType(row["job_type"]),
            payload=json.loads(row["payload_json"]),
            status=JobStatus(row["status"]),
            attempts=row["attempts"],
            max_attempts=row["max_attempts"],
            lease_token=row["lease_token"],
            lease_expires_at=(
                None if row["lease_expires_at"] is None else normalize_utc(row["lease_expires_at"])
            ),
            available_at=normalize_utc(row["available_at"]),
            last_error=row["last_error"],
            result=None if row["result_json"] is None else json.loads(row["result_json"]),
            created_at=normalize_utc(row["created_at"]),
            updated_at=normalize_utc(row["updated_at"]),
        )

    # ------------------------------------------------------------------
    # Internal helpers (executed inside caller's write transaction)
    # ------------------------------------------------------------------

    @staticmethod
    def _quarantine_rules_and_descendants(
        conn: sqlite3.Connection,
        tenant_id: str,
        root_rows: list[tuple[str, int, str]],
        *,
        root_reason: str,
        root_review_id: str,
        reviewer_id: str,
        now_str: str,
    ) -> list[dict[str, Any]]:
        quarantined: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        queue: deque[tuple[str, int]] = deque()

        def _quarantine_one(
            rule_id: str,
            version: int,
            from_state: str,
            reason: str,
            review_id: str,
        ) -> None:
            key = (rule_id, version)
            if key in seen:
                return
            seen.add(key)
            conn.execute(
                """
                UPDATE rule_versions
                SET state = 'QUARANTINED', updated_at = ?
                WHERE tenant_id = ? AND rule_id = ? AND version = ?
                """,
                (now_str, tenant_id, rule_id, version),
            )
            transition_id = bound_identifier(f"sys-quar-{uuid.uuid4().hex}", 128)
            bounded_review_id = bound_identifier(review_id, 128)
            bounded_reviewer_id = bound_identifier(reviewer_id, 128)
            bounded_reason = bound_identifier(reason, 512)
            req_digest = sha256_digest(
                {
                    "trigger": bounded_reason,
                    "review_id": bounded_review_id,
                    "rule_id": rule_id,
                    "version": version,
                    "from_state": from_state,
                    "to_state": "QUARANTINED",
                }
            )
            conn.execute(
                """
                INSERT INTO rule_transitions (
                    tenant_id, rule_id, version, transition_id,
                    from_state, to_state, review_id, reviewer_id,
                    reason, request_digest, created_at
                ) VALUES (?, ?, ?, ?, ?, 'QUARANTINED', ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    rule_id,
                    version,
                    transition_id,
                    from_state,
                    bounded_review_id,
                    bounded_reviewer_id,
                    bounded_reason,
                    req_digest,
                    now_str,
                ),
            )
            quarantined.append(
                {
                    "rule_id": rule_id,
                    "version": version,
                    "from_state": from_state,
                    "to_state": "QUARANTINED",
                    "reason": bounded_reason,
                    "transition_id": transition_id,
                }
            )
            queue.append(key)

        for r_id, r_ver, r_state in sorted(root_rows, key=lambda item: (item[0], item[1])):
            _quarantine_one(r_id, r_ver, r_state, root_reason, root_review_id)

        while queue:
            parent_rule_id, parent_version = queue.popleft()
            child_rows = conn.execute(
                """
                SELECT rule_id, version, state
                FROM rule_versions
                WHERE tenant_id = ?
                  AND parent_rule_id = ?
                  AND parent_version = ?
                  AND state IN ('SHADOW', 'ACTIVE')
                ORDER BY rule_id ASC, version ASC
                """,
                (tenant_id, parent_rule_id, parent_version),
            ).fetchall()
            for child in child_rows:
                _quarantine_one(
                    child["rule_id"],
                    child["version"],
                    child["state"],
                    "PARENT_RULE_QUARANTINED",
                    bound_identifier(
                        f"system:parent-drift:{parent_rule_id}:v{parent_version}", 128
                    ),
                )

        return quarantined

    @staticmethod
    def _insert_pawl_certificate_in_tx(
        conn: sqlite3.Connection, tenant_id: str, cert: PawlCertificateRecord
    ) -> None:
        if cert.tenant_id is not None and cert.tenant_id != tenant_id:
            raise ForbiddenError(
                "TENANT_MISMATCH",
                "Certificate tenant_id does not match target tenant",
                security_event=True,
            )
        try:
            conn.execute(
                """
                INSERT INTO pawl_certificates (
                    tenant_id, certificate_id, experiment_id, subject_kind, subject_id,
                    subject_revision_digest, decision, diagnostic_code, sample_count,
                    resolved_prefix_seq, pending_count, unresolved_gaps, ineligible_count,
                    critical_regressions, mean_lift, lcb, ucb, alpha, error_scope,
                    method, retirement_recommended, issued_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    cert.certificate_id,
                    cert.experiment_id,
                    cert.subject_kind,
                    cert.subject_id,
                    cert.subject_revision_digest,
                    str(cert.decision),
                    None if cert.diagnostic_code is None else str(cert.diagnostic_code),
                    cert.sample_count,
                    cert.resolved_prefix_seq,
                    cert.pending_count,
                    cert.unresolved_gaps,
                    cert.ineligible_count,
                    cert.critical_regressions,
                    cert.mean_lift,
                    cert.lcb,
                    cert.ucb,
                    cert.alpha,
                    cert.error_scope,
                    str(cert.method),
                    cert.retirement_recommended,
                    format_sqlite_utc(cert.issued_at),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise _classify_integrity_error(
                exc,
                conflict_code="CERTIFICATE_ALREADY_EXISTS",
                conflict_message=f"PAWL certificate {cert.certificate_id!r} already exists",
                validation_code="INVALID_PAWL_CERTIFICATE",
                validation_message=f"Invalid PAWL certificate {cert.certificate_id!r}",
            ) from exc

    @staticmethod
    def _insert_raw_trace_in_tx(conn: sqlite3.Connection, trace: RawTraceRecord) -> None:
        try:
            conn.execute(
                """
                INSERT INTO raw_traces (
                    tenant_id, trace_record_id, run_id, workflow, tool,
                    input_shape_json, source_refs_json, observation_json,
                    result_status, independent_success, cost_minor, latency_ms,
                    retrieval_mode, occurred_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace.tenant_id,
                    trace.trace_record_id,
                    trace.run_id,
                    trace.workflow,
                    trace.tool,
                    canonical_json(trace.input_shape),
                    canonical_json(trace.source_refs),
                    canonical_json(trace.observation),
                    trace.result_status,
                    trace.independent_success,
                    trace.cost_minor,
                    trace.latency_ms,
                    str(trace.retrieval_mode),
                    format_sqlite_utc(trace.occurred_at),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise _classify_integrity_error(
                exc,
                conflict_code="TRACE_ALREADY_EXISTS",
                conflict_message=f"Trace record {trace.trace_record_id!r} already exists",
                validation_code="INVALID_RAW_TRACE",
                validation_message=f"Invalid trace record {trace.trace_record_id!r}",
            ) from exc

    # ------------------------------------------------------------------
    # Sources & Drift Cascade
    # ------------------------------------------------------------------

    def publish_source_atomic(
        self,
        tenant_id: str,
        source_id: str,
        req: SourcePublishRequest,
        payload_digest: str,
        actor: str,
        now: datetime,
    ) -> PublishSourceResult:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        valid_until_str = format_sqlite_utc(req.valid_until)
        metadata_json = canonical_json(req.metadata.model_dump(mode="python"))

        with self._write_tx() as conn:
            ptr_row = conn.execute(
                """
                SELECT current_revision
                FROM source_pointers
                WHERE tenant_id = ? AND source_id = ?
                """,
                (tenant_id, source_id),
            ).fetchone()

            existing_rev = conn.execute(
                """
                SELECT *
                FROM source_revisions
                WHERE tenant_id = ? AND source_id = ? AND revision = ?
                """,
                (tenant_id, source_id, req.revision),
            ).fetchone()

            if existing_rev is not None:
                if existing_rev["payload_digest"] == payload_digest:
                    return PublishSourceResult(
                        revision=self._row_to_source_revision(existing_rev),
                        created=False,
                        quarantined_rules=[],
                    )
                raise ConflictError(
                    "REVISION_PAYLOAD_MISMATCH",
                    f"Source {source_id!r} revision {req.revision} already exists with a different payload digest",
                )

            if ptr_row is not None and req.revision <= ptr_row["current_revision"]:
                raise ConflictError(
                    "NON_MONOTONIC_REVISION",
                    f"Source {source_id!r} revision {req.revision} must exceed current revision {ptr_row['current_revision']}",
                )

            if ptr_row is None:
                conn.execute(
                    """
                    INSERT INTO source_pointers (
                        tenant_id, source_id, current_revision, updated_at, updated_by
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (tenant_id, source_id, req.revision, now_str, actor),
                )
            else:
                conn.execute(
                    """
                    UPDATE source_pointers
                    SET current_revision = ?, updated_at = ?, updated_by = ?
                    WHERE tenant_id = ? AND source_id = ?
                    """,
                    (req.revision, now_str, actor, tenant_id, source_id),
                )

            conn.execute(
                """
                INSERT INTO source_revisions (
                    tenant_id, source_id, revision, threshold_minor, valid_until,
                    metadata_json, payload_digest, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    source_id,
                    req.revision,
                    req.threshold_minor,
                    valid_until_str,
                    metadata_json,
                    payload_digest,
                    actor,
                    now_str,
                ),
            )

            superseded_rows = conn.execute(
                """
                SELECT rule_id, version, state
                FROM rule_versions
                WHERE tenant_id = ?
                  AND source_id = ?
                  AND state IN ('SHADOW', 'ACTIVE')
                  AND source_revision < ?
                ORDER BY rule_id ASC, version ASC
                """,
                (tenant_id, source_id, req.revision),
            ).fetchall()

            quarantined_rules = self._quarantine_rules_and_descendants(
                conn,
                tenant_id,
                [(r["rule_id"], r["version"], r["state"]) for r in superseded_rows],
                root_reason="SOURCE_REVISION_SUPERSEDED",
                root_review_id=bound_identifier(
                    f"system:source-drift:{source_id}:r{req.revision}", 128
                ),
                reviewer_id="system:drift",
                now_str=now_str,
            )

            created_record = SourceRevisionRecord(
                tenant_id=tenant_id,
                source_id=source_id,
                revision=req.revision,
                threshold_minor=req.threshold_minor,
                valid_until=normalize_utc(req.valid_until),
                metadata=req.metadata,
                payload_digest=payload_digest,
                created_by=actor,
                created_at=now_utc,
            )
            return PublishSourceResult(
                revision=created_record,
                created=True,
                quarantined_rules=quarantined_rules,
            )

    def get_source(
        self, tenant_id: str, source_id: str
    ) -> tuple[int, SourceRevisionRecord] | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                """
                SELECT sp.current_revision, sr.*
                FROM source_pointers sp
                JOIN source_revisions sr
                  ON sr.tenant_id = sp.tenant_id
                 AND sr.source_id = sp.source_id
                 AND sr.revision = sp.current_revision
                WHERE sp.tenant_id = ? AND sp.source_id = ?
                """,
                (tenant_id, source_id),
            ).fetchone()
            if row is None:
                return None
            return row["current_revision"], self._row_to_source_revision(row)

    def get_source_revision(
        self, tenant_id: str, source_id: str, revision: int
    ) -> SourceRevisionRecord | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM source_revisions
                WHERE tenant_id = ? AND source_id = ? AND revision = ?
                """,
                (tenant_id, source_id, revision),
            ).fetchone()
            return None if row is None else self._row_to_source_revision(row)

    # ------------------------------------------------------------------
    # Compilation & Lifecycle Transitions
    # ------------------------------------------------------------------

    def compile_rule_atomic(
        self,
        tenant_id: str,
        rule_id: str,
        version: int,
        rule_input: RuleInput,
        actor: str,
        now: datetime,
        validate_inheritance: InheritanceValidator,
    ) -> tuple[RuleVersionRecord, bool]:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        operator_enum = Operator(rule_input.operator)
        action_enum = RuleAction(rule_input.action)

        if (
            rule_input.parent_rule_id is not None
            and rule_input.parent_rule_id == rule_id
            and rule_input.parent_version == version
        ):
            raise ValidationError(
                "SELF_PARENT_FORBIDDEN",
                f"Rule {rule_id!r} v{version} cannot declare itself as its own parent",
            )

        with self._write_tx() as conn:
            parent_record: RuleVersionRecord | None = None
            parent_source_rev: SourceRevisionRecord | None = None
            if rule_input.parent_rule_id is not None:
                assert rule_input.parent_version is not None
                visited: set[tuple[str, int]] = {(rule_id, version)}
                cur_anc_id: str | None = rule_input.parent_rule_id
                cur_anc_ver: int | None = rule_input.parent_version
                depth = 0
                while cur_anc_id is not None:
                    assert cur_anc_ver is not None
                    if depth >= 64 or (cur_anc_id, cur_anc_ver) in visited:
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            "Ancestor rule chain is cyclic or exceeds maximum depth",
                        )
                    visited.add((cur_anc_id, cur_anc_ver))
                    anc_row = conn.execute(
                        """
                        SELECT *
                        FROM rule_versions
                        WHERE tenant_id = ? AND rule_id = ? AND version = ?
                        """,
                        (tenant_id, cur_anc_id, cur_anc_ver),
                    ).fetchone()
                    if anc_row is None:
                        if depth == 0:
                            raise NotFoundError(
                                "PARENT_RULE_NOT_FOUND",
                                f"Parent rule {cur_anc_id!r} v{cur_anc_ver} not found",
                            )
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Ancestor rule {cur_anc_id!r} v{cur_anc_ver} does not exist",
                        )
                    anc_record = self._row_to_rule_version(anc_row)
                    if anc_record.state not in (RuleState.SHADOW, RuleState.ACTIVE):
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Parent rule {anc_record.rule_id!r} v{anc_record.version} is {anc_record.state.value}",
                        )
                    anc_ptr_row = conn.execute(
                        """
                        SELECT current_revision
                        FROM source_pointers
                        WHERE tenant_id = ? AND source_id = ?
                        """,
                        (tenant_id, anc_record.source_id),
                    ).fetchone()
                    anc_sr_row = conn.execute(
                        """
                        SELECT *
                        FROM source_revisions
                        WHERE tenant_id = ? AND source_id = ? AND revision = ?
                        """,
                        (tenant_id, anc_record.source_id, anc_record.source_revision),
                    ).fetchone()
                    if anc_ptr_row is None or anc_sr_row is None:
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            "Parent rule source revision is missing",
                        )
                    anc_source_rev = self._row_to_source_revision(anc_sr_row)
                    if (
                        anc_record.source_revision != anc_ptr_row["current_revision"]
                        or anc_source_rev.valid_until <= now_utc
                    ):
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Ancestor rule {anc_record.rule_id!r} v{anc_record.version} source is stale or expired",
                        )
                    if depth == 0:
                        parent_record = anc_record
                        parent_source_rev = anc_source_rev
                    cur_anc_id = anc_record.parent_rule_id
                    cur_anc_ver = anc_record.parent_version
                    depth += 1

            ptr_row = conn.execute(
                """
                SELECT current_revision
                FROM source_pointers
                WHERE tenant_id = ? AND source_id = ?
                """,
                (tenant_id, rule_input.source_id),
            ).fetchone()
            sr_row = conn.execute(
                """
                SELECT *
                FROM source_revisions
                WHERE tenant_id = ? AND source_id = ? AND revision = ?
                """,
                (tenant_id, rule_input.source_id, rule_input.source_revision),
            ).fetchone()
            if ptr_row is None or sr_row is None:
                raise NotFoundError(
                    "SOURCE_NOT_FOUND",
                    f"Source {rule_input.source_id!r} revision {rule_input.source_revision} not found",
                )

            source_rev = self._row_to_source_revision(sr_row)
            if rule_input.source_revision != ptr_row["current_revision"]:
                raise ConflictError(
                    "STALE_SOURCE",
                    f"Source revision {rule_input.source_revision} is superseded by revision {ptr_row['current_revision']}",
                )
            if source_rev.valid_until <= now_utc:
                raise ValidationError(
                    "EXPIRED_SOURCE",
                    f"Source {rule_input.source_id!r} revision {rule_input.source_revision} expired at {format_utc(source_rev.valid_until)}",
                )

            if parent_record is not None and parent_source_rev is not None:
                validate_inheritance(
                    rule_input,
                    source_rev.threshold_minor,
                    parent_record,
                    parent_source_rev.threshold_minor,
                )

            applicability = ApplicabilityHeader(
                source_id=rule_input.source_id,
                source_revision=rule_input.source_revision,
                source_digest=source_rev.payload_digest,
                valid_until=source_rev.valid_until,
                tool=rule_input.tool,
                currency=rule_input.currency,
                scope_path=rule_input.scope_path,
                tool_schema_digest=rule_input.tool_schema_digest,
                preconditions=list(rule_input.preconditions),
            )
            compiled_payload: dict[str, Any] = {
                "rule_id": rule_id,
                "version": version,
                "source_id": rule_input.source_id,
                "source_revision": rule_input.source_revision,
                "source_digest": source_rev.payload_digest,
                "threshold_minor": source_rev.threshold_minor,
                "valid_until": format_utc(source_rev.valid_until),
                "tool": rule_input.tool,
                "currency": rule_input.currency,
                "operator": operator_enum.value,
                "action": action_enum.value,
                "scope_path": rule_input.scope_path,
                "parent_rule_id": rule_input.parent_rule_id,
                "parent_version": rule_input.parent_version,
                "tool_schema_digest": rule_input.tool_schema_digest,
                "preconditions": [p.model_dump(mode="json") for p in rule_input.preconditions],
            }
            compiled_digest = sha256_digest(compiled_payload)

            existing_row = conn.execute(
                """
                SELECT *
                FROM rule_versions
                WHERE tenant_id = ? AND rule_id = ? AND version = ?
                """,
                (tenant_id, rule_id, version),
            ).fetchone()
            if existing_row is not None:
                existing_record = self._row_to_rule_version(existing_row)
                if existing_record.compiled_digest == compiled_digest:
                    return existing_record, False
                raise ConflictError(
                    "VERSION_PAYLOAD_MISMATCH",
                    f"Rule {rule_id!r} version {version} already exists with a different compiled digest",
                )

            conn.execute(
                """
                INSERT INTO rule_versions (
                    tenant_id, rule_id, version, source_id, source_revision,
                    tool, currency, operator, action, scope_path,
                    parent_rule_id, parent_version, applicability_json,
                    compiled_json, compiled_digest, state, was_activated,
                    created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SHADOW', FALSE, ?, ?, ?)
                """,
                (
                    tenant_id,
                    rule_id,
                    version,
                    rule_input.source_id,
                    rule_input.source_revision,
                    rule_input.tool,
                    rule_input.currency,
                    operator_enum.value,
                    action_enum.value,
                    rule_input.scope_path,
                    rule_input.parent_rule_id,
                    rule_input.parent_version,
                    canonical_json(applicability),
                    canonical_json(compiled_payload),
                    compiled_digest,
                    actor,
                    now_str,
                    now_str,
                ),
            )

            created = RuleVersionRecord(
                tenant_id=tenant_id,
                rule_id=rule_id,
                version=version,
                source_id=rule_input.source_id,
                source_revision=rule_input.source_revision,
                tool=rule_input.tool,
                currency=rule_input.currency,
                operator=operator_enum,
                action=action_enum,
                scope_path=rule_input.scope_path,
                parent_rule_id=rule_input.parent_rule_id,
                parent_version=rule_input.parent_version,
                applicability=applicability,
                compiled=compiled_payload,
                compiled_digest=compiled_digest,
                state=RuleState.SHADOW,
                was_activated=False,
                created_by=actor,
                created_at=now_utc,
                updated_at=now_utc,
            )
            return created, True

    def get_rule_version(
        self, tenant_id: str, rule_id: str, version: int
    ) -> RuleVersionRecord | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM rule_versions
                WHERE tenant_id = ? AND rule_id = ? AND version = ?
                """,
                (tenant_id, rule_id, version),
            ).fetchone()
            return None if row is None else self._row_to_rule_version(row)

    def list_rule_transitions(
        self, tenant_id: str, rule_id: str, version: int
    ) -> list[TransitionRecord]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM rule_transitions
                WHERE tenant_id = ? AND rule_id = ? AND version = ?
                ORDER BY created_at ASC, transition_id ASC
                """,
                (tenant_id, rule_id, version),
            ).fetchall()
            return [self._row_to_transition(row) for row in rows]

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
    ) -> tuple[RuleVersionRecord, TransitionRecord, bool]:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        expected_state = RuleState(req.expected_state)
        target_state = RuleState(req.target_state)

        try:
            with self._write_tx() as conn:
                # Step 1: Idempotency check on (tenant_id, rule_id, version, transition_id)
                existing_tx = conn.execute(
                    """
                    SELECT *
                    FROM rule_transitions
                    WHERE tenant_id = ? AND rule_id = ? AND version = ? AND transition_id = ?
                    """,
                    (tenant_id, rule_id, version, transition_id),
                ).fetchone()
                if existing_tx is not None:
                    if existing_tx["request_digest"] == request_digest:
                        cur_rule = conn.execute(
                            """
                            SELECT *
                            FROM rule_versions
                            WHERE tenant_id = ? AND rule_id = ? AND version = ?
                            """,
                            (tenant_id, rule_id, version),
                        ).fetchone()
                        assert cur_rule is not None
                        return (
                            self._row_to_rule_version(cur_rule),
                            self._row_to_transition(existing_tx),
                            False,
                        )
                    raise ConflictError(
                        "TRANSITION_KEY_REUSE",
                        f"Transition {transition_id!r} was already used with a different request digest",
                    )

                # Step 2: Fetch candidate rule
                cand_row = conn.execute(
                    """
                    SELECT *
                    FROM rule_versions
                    WHERE tenant_id = ? AND rule_id = ? AND version = ?
                    """,
                    (tenant_id, rule_id, version),
                ).fetchone()
                if cand_row is None:
                    raise NotFoundError(
                        "RULE_NOT_FOUND",
                        f"Rule {rule_id!r} version {version} not found",
                    )
                candidate = self._row_to_rule_version(cand_row)

                # Step 3: Separation of duties -> rollback tx first, then independent audit commit
                if reviewer_id == candidate.created_by:
                    raise _SelfApprovalRollback()

                # Step 5: State match & valid edge
                if candidate.state != expected_state:
                    raise ConflictError(
                        "STATE_CONFLICT",
                        f"Expected rule state {expected_state.value}, found {candidate.state.value}",
                    )
                if target_state not in ALLOWED_TRANSITIONS[candidate.state]:
                    raise ConflictError(
                        "INVALID_TRANSITION",
                        f"Transition from {candidate.state.value} to {target_state.value} is not allowed",
                    )

                # Step 6: Additional promotion gates when entering ACTIVE
                if target_state == RuleState.ACTIVE:
                    ptr_row = conn.execute(
                        """
                        SELECT current_revision
                        FROM source_pointers
                        WHERE tenant_id = ? AND source_id = ?
                        """,
                        (tenant_id, candidate.source_id),
                    ).fetchone()
                    sr_row = conn.execute(
                        """
                        SELECT *
                        FROM source_revisions
                        WHERE tenant_id = ? AND source_id = ? AND revision = ?
                        """,
                        (tenant_id, candidate.source_id, candidate.source_revision),
                    ).fetchone()
                    if ptr_row is None or sr_row is None:
                        raise ConflictError(
                            "STALE_SOURCE",
                            f"Source {candidate.source_id!r} revision {candidate.source_revision} is unavailable",
                        )
                    source_rev = self._row_to_source_revision(sr_row)
                    if (
                        candidate.source_revision != ptr_row["current_revision"]
                        or source_rev.valid_until <= now_utc
                    ):
                        raise ConflictError(
                            "STALE_SOURCE",
                            f"Source {candidate.source_id!r} revision {candidate.source_revision} is stale or expired",
                        )

                    other_active = conn.execute(
                        """
                        SELECT version
                        FROM rule_versions
                        WHERE tenant_id = ?
                          AND rule_id = ?
                          AND state = 'ACTIVE'
                          AND version != ?
                        LIMIT 1
                        """,
                        (tenant_id, rule_id, version),
                    ).fetchone()
                    if other_active is not None:
                        raise ConflictError(
                            "ACTIVE_VERSION_EXISTS",
                            f"Rule {rule_id!r} already has ACTIVE version {other_active['version']}",
                        )

                    if candidate.parent_rule_id is not None:
                        assert candidate.parent_version is not None
                        visited_anc: set[tuple[str, int]] = {(rule_id, version)}
                        cur_anc_id: str | None = candidate.parent_rule_id
                        cur_anc_ver: int | None = candidate.parent_version
                        depth = 0
                        parent_record: RuleVersionRecord | None = None
                        parent_source_rev: SourceRevisionRecord | None = None
                        while cur_anc_id is not None:
                            assert cur_anc_ver is not None
                            if depth >= 64 or (cur_anc_id, cur_anc_ver) in visited_anc:
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    "Ancestor rule chain is cyclic or exceeds maximum depth",
                                )
                            visited_anc.add((cur_anc_id, cur_anc_ver))
                            anc_row = conn.execute(
                                """
                                SELECT *
                                FROM rule_versions
                                WHERE tenant_id = ? AND rule_id = ? AND version = ?
                                """,
                                (tenant_id, cur_anc_id, cur_anc_ver),
                            ).fetchone()
                            if anc_row is None:
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    "Parent rule version does not exist",
                                )
                            anc_record = self._row_to_rule_version(anc_row)
                            if anc_record.state != RuleState.ACTIVE:
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    f"Parent rule {anc_record.rule_id!r} v{anc_record.version} must be ACTIVE",
                                )
                            p_ptr = conn.execute(
                                """
                                SELECT current_revision
                                FROM source_pointers
                                WHERE tenant_id = ? AND source_id = ?
                                """,
                                (tenant_id, anc_record.source_id),
                            ).fetchone()
                            p_sr = conn.execute(
                                """
                                SELECT *
                                FROM source_revisions
                                WHERE tenant_id = ? AND source_id = ? AND revision = ?
                                """,
                                (tenant_id, anc_record.source_id, anc_record.source_revision),
                            ).fetchone()
                            if p_ptr is None or p_sr is None:
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    "Parent rule source revision is missing",
                                )
                            anc_source_rev = self._row_to_source_revision(p_sr)
                            if (
                                anc_record.source_revision != p_ptr["current_revision"]
                                or anc_source_rev.valid_until <= now_utc
                            ):
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    "Parent rule source is stale or expired",
                                )
                            if depth == 0:
                                parent_record = anc_record
                                parent_source_rev = anc_source_rev
                            cur_anc_id = anc_record.parent_rule_id
                            cur_anc_ver = anc_record.parent_version
                            depth += 1

                        assert parent_record is not None and parent_source_rev is not None
                        # Ruling 3: reconstruct RuleInput from locked candidate for unified validator signature
                        child_input = RuleInput(
                            source_id=candidate.source_id,
                            source_revision=candidate.source_revision,
                            tool=candidate.tool,
                            currency=candidate.currency,
                            operator=candidate.operator,
                            action=candidate.action,
                            scope_path=candidate.scope_path,
                            parent_rule_id=candidate.parent_rule_id,
                            parent_version=candidate.parent_version,
                            tool_schema_digest=candidate.applicability.tool_schema_digest,
                            preconditions=list(candidate.applicability.preconditions),
                        )
                        try:
                            validate_inheritance(
                                child_input,
                                source_rev.threshold_minor,
                                parent_record,
                                parent_source_rev.threshold_minor,
                            )
                        except ValidationError as exc:
                            raise ConflictError("PARENT_RULE_UNAVAILABLE", exc.message) from exc

                    # Critical evidence gate across ANY cohort (even excluded or unfinalized)
                    crit_row = conn.execute(
                        """
                        SELECT 1
                        FROM mem_pairs p
                        JOIN eval_cohorts c
                          ON c.tenant_id = p.tenant_id
                         AND c.cohort_id = p.cohort_id
                        WHERE c.tenant_id = ?
                          AND c.rule_id = ?
                          AND c.candidate_version = ?
                          AND p.split IN ('EVAL', 'HOLDOUT')
                          AND p.critical_regression = TRUE
                        LIMIT 1
                        """,
                        (tenant_id, rule_id, version),
                    ).fetchone()
                    if crit_row is not None:
                        raise ConflictError(
                            "CRITICAL_REGRESSION_BLOCKED",
                            f"Rule {rule_id!r} v{version} has critical regression(s) recorded on EVAL/HOLDOUT pairs",
                        )

                    # Opt-in PAWL retirement gate (diagnostic-only by default)
                    if enforce_pawl_retirement_gate:
                        pawl_retire = conn.execute(
                            """
                            SELECT 1
                            FROM pawl_certificates
                            WHERE tenant_id = ?
                              AND subject_kind = 'RULE'
                              AND subject_id = ?
                              AND decision = 'CERTIFIED_RETIRE'
                            LIMIT 1
                            """,
                            (tenant_id, f"{rule_id}:v{version}"),
                        ).fetchone()
                        if pawl_retire is not None:
                            raise ConflictError(
                                "CERTIFIED_RETIREMENT_OVERRIDE",
                                f"Rule {rule_id!r} v{version} has a CERTIFIED_RETIRE PAWL certificate",
                            )

                # Step 7: Update state + activation marker and append ledger entry
                new_was_activated = candidate.was_activated or (target_state == RuleState.ACTIVE)
                try:
                    conn.execute(
                        """
                        UPDATE rule_versions
                        SET state = ?, was_activated = ?, updated_at = ?
                        WHERE tenant_id = ? AND rule_id = ? AND version = ?
                        """,
                        (
                            target_state.value,
                            new_was_activated,
                            now_str,
                            tenant_id,
                            rule_id,
                            version,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise _classify_integrity_error(
                        exc,
                        conflict_code="ACTIVE_VERSION_EXISTS",
                        conflict_message=f"Rule {rule_id!r} already has an ACTIVE version",
                        validation_code="INVALID_TRANSITION",
                        validation_message=f"Invalid rule state transition for {rule_id!r} v{version}",
                    ) from exc

                conn.execute(
                    """
                    INSERT INTO rule_transitions (
                        tenant_id, rule_id, version, transition_id,
                        from_state, to_state, review_id, reviewer_id,
                        reason, request_digest, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        rule_id,
                        version,
                        transition_id,
                        candidate.state.value,
                        target_state.value,
                        req.review_id,
                        reviewer_id,
                        req.reason,
                        request_digest,
                        now_str,
                    ),
                )

                updated_rule = candidate.model_copy(
                    update={
                        "state": target_state,
                        "was_activated": new_was_activated,
                        "updated_at": now_utc,
                    }
                )
                new_transition = TransitionRecord(
                    tenant_id=tenant_id,
                    rule_id=rule_id,
                    version=version,
                    transition_id=transition_id,
                    from_state=candidate.state,
                    to_state=target_state,
                    review_id=req.review_id,
                    reviewer_id=reviewer_id,
                    reason=req.reason,
                    request_digest=request_digest,
                    created_at=now_utc,
                )
                return updated_rule, new_transition, True
        except _SelfApprovalRollback:
            endpoint = bound_identifier(
                f"/v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}", 256
            )
            self.record_security_rejection(
                SecurityRejectionRecord(
                    rejection_id=f"rej-{uuid.uuid4().hex}",
                    auth_tenant_id=tenant_id,
                    auth_subject=reviewer_id,
                    reason_code="SELF_APPROVAL_FORBIDDEN",
                    endpoint=endpoint,
                    occurred_at=now_utc,
                    sanitized_context={
                        "rule_id": rule_id,
                        "version": version,
                        "target_state": target_state.value,
                    },
                )
            )
            raise ForbiddenError(
                "SELF_APPROVAL_FORBIDDEN",
                "Reviewer cannot transition a rule version they authored",
                security_event=False,
            )

    # ------------------------------------------------------------------
    # Strictly Read-Only Single-Snapshot Evaluation Queries
    # ------------------------------------------------------------------

    def _resolve_ancestor_freshness_in_tx(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        rule: RuleVersionRecord,
        own_valid_until: datetime,
    ) -> tuple[datetime, bool]:
        """Walk explicit parent_rule_id/parent_version chain inside the active read snapshot.

        Returns ``(effective_valid_until, ancestor_stale)`` where ``effective_valid_until``
        is the earliest ``valid_until`` across ``rule`` and all reachable ancestors, and
        ``ancestor_stale`` is ``True`` if any ancestor is missing, cyclic, non-ACTIVE, or
        bound to a superseded/missing source revision.
        """
        if rule.parent_rule_id is None or rule.parent_version is None:
            return own_valid_until, False

        rows = conn.execute(
            """
            WITH RECURSIVE chain(
                rule_id, version, parent_rule_id, parent_version,
                state, source_revision, current_revision, sr_valid_until, depth
            ) AS (
                SELECT
                    rv.rule_id,
                    rv.version,
                    rv.parent_rule_id,
                    rv.parent_version,
                    rv.state,
                    rv.source_revision,
                    sp.current_revision,
                    sr.valid_until AS sr_valid_until,
                    1 AS depth
                FROM rule_versions rv
                LEFT JOIN source_pointers sp
                  ON sp.tenant_id = rv.tenant_id
                 AND sp.source_id = rv.source_id
                LEFT JOIN source_revisions sr
                  ON sr.tenant_id = rv.tenant_id
                 AND sr.source_id = rv.source_id
                 AND sr.revision = rv.source_revision
                WHERE rv.tenant_id = ?
                  AND rv.rule_id = ?
                  AND rv.version = ?
                UNION ALL
                SELECT
                    p.rule_id,
                    p.version,
                    p.parent_rule_id,
                    p.parent_version,
                    p.state,
                    p.source_revision,
                    sp.current_revision,
                    sr.valid_until AS sr_valid_until,
                    c.depth + 1 AS depth
                FROM chain c
                JOIN rule_versions p
                  ON p.tenant_id = ?
                 AND p.rule_id = c.parent_rule_id
                 AND p.version = c.parent_version
                LEFT JOIN source_pointers sp
                  ON sp.tenant_id = p.tenant_id
                 AND sp.source_id = p.source_id
                LEFT JOIN source_revisions sr
                  ON sr.tenant_id = p.tenant_id
                 AND sr.source_id = p.source_id
                 AND sr.revision = p.source_revision
                WHERE c.parent_rule_id IS NOT NULL
                  AND c.parent_version IS NOT NULL
                  AND c.depth < 64
            )
            SELECT * FROM chain ORDER BY depth ASC
            """,
            (tenant_id, rule.parent_rule_id, rule.parent_version, tenant_id),
        ).fetchall()

        effective_valid_until = own_valid_until
        visited: set[tuple[str, int]] = {(rule.rule_id, rule.version)}
        expected: tuple[str, int] | None = (rule.parent_rule_id, rule.parent_version)
        ancestor_stale = False

        if not rows:
            return effective_valid_until, True

        for arow in rows:
            key = (str(arow["rule_id"]), int(arow["version"]))
            if expected is None or key != expected or key in visited:
                ancestor_stale = True
                break
            visited.add(key)

            if str(arow["state"]) != RuleState.ACTIVE.value:
                ancestor_stale = True
            cur_rev = arow["current_revision"]
            sr_valid = arow["sr_valid_until"]
            if cur_rev is None or sr_valid is None:
                ancestor_stale = True
            else:
                anc_valid_until = normalize_utc(sr_valid)
                effective_valid_until = min(effective_valid_until, anc_valid_until)
                if int(arow["source_revision"]) != int(cur_rev):
                    ancestor_stale = True

            if arow["parent_rule_id"] is not None and arow["parent_version"] is not None:
                expected = (str(arow["parent_rule_id"]), int(arow["parent_version"]))
            else:
                expected = None

        if expected is not None:
            ancestor_stale = True
        return effective_valid_until, ancestor_stale

    def get_active_rule_snapshot(
        self, tenant_id: str, rule_id: str
    ) -> ActiveRuleSnapshot | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                """
                SELECT
                    rv.*,
                    sp.current_revision,
                    sr.revision AS sr_revision,
                    sr.threshold_minor AS sr_threshold_minor,
                    sr.valid_until AS sr_valid_until,
                    sr.metadata_json AS sr_metadata_json,
                    sr.payload_digest AS sr_payload_digest,
                    sr.created_by AS sr_created_by,
                    sr.created_at AS sr_created_at
                FROM rule_versions rv
                JOIN source_pointers sp
                  ON sp.tenant_id = rv.tenant_id
                 AND sp.source_id = rv.source_id
                JOIN source_revisions sr
                  ON sr.tenant_id = rv.tenant_id
                 AND sr.source_id = rv.source_id
                 AND sr.revision = rv.source_revision
                WHERE rv.tenant_id = ?
                  AND rv.rule_id = ?
                  AND rv.state = 'ACTIVE'
                LIMIT 1
                """,
                (tenant_id, rule_id),
            ).fetchone()
            if row is None:
                return None
            rule = self._row_to_rule_version(row)
            source_rev = self._row_to_source_revision(row, prefix="sr_")
            effective_valid_until, ancestor_stale = self._resolve_ancestor_freshness_in_tx(
                conn, tenant_id, rule, source_rev.valid_until
            )
            return ActiveRuleSnapshot(
                rule=rule,
                source_revision=source_rev,
                current_revision=row["current_revision"],
                effective_valid_until=effective_valid_until,
                ancestor_stale=ancestor_stale,
            )

    def list_routing_candidates_snapshot(
        self, tenant_id: str, tool: str, currency: str
    ) -> list[ScopedRoutingCandidate]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT
                    rv.*,
                    sp.current_revision,
                    sr.revision AS sr_revision,
                    sr.threshold_minor AS sr_threshold_minor,
                    sr.valid_until AS sr_valid_until,
                    sr.metadata_json AS sr_metadata_json,
                    sr.payload_digest AS sr_payload_digest,
                    sr.created_by AS sr_created_by,
                    sr.created_at AS sr_created_at
                FROM rule_versions rv
                JOIN source_pointers sp
                  ON sp.tenant_id = rv.tenant_id
                 AND sp.source_id = rv.source_id
                JOIN source_revisions sr
                  ON sr.tenant_id = rv.tenant_id
                 AND sr.source_id = rv.source_id
                 AND sr.revision = rv.source_revision
                WHERE rv.tenant_id = ?
                  AND rv.tool = ?
                  AND rv.currency = ?
                  AND (rv.state = 'ACTIVE' OR (rv.state = 'QUARANTINED' AND rv.was_activated = TRUE))
                ORDER BY rv.rule_id ASC, rv.version ASC
                """,
                (tenant_id, tool, currency),
            ).fetchall()
            candidates: list[ScopedRoutingCandidate] = []
            for row in rows:
                rule = self._row_to_rule_version(row)
                source_rev = self._row_to_source_revision(row, prefix="sr_")
                effective_valid_until, ancestor_stale = self._resolve_ancestor_freshness_in_tx(
                    conn, tenant_id, rule, source_rev.valid_until
                )
                candidates.append(
                    ScopedRoutingCandidate(
                        rule=rule,
                        source_revision=source_rev,
                        current_revision=row["current_revision"],
                        effective_valid_until=effective_valid_until,
                        ancestor_stale=ancestor_stale,
                    )
                )
            return candidates

    # ------------------------------------------------------------------
    # Event Inbox & Transactional Trace Projection
    # ------------------------------------------------------------------

    def ingest_event_atomic(
        self,
        event: EventEnvelope,
        canonical_digest: str,
        trace_record: RawTraceRecord | None,
        now: datetime,
    ) -> EventIngestResult:
        now_str = format_sqlite_utc(now)
        occurred_str = format_sqlite_utc(event.occurred_at)
        data_json = canonical_json(event.data)

        with self._write_tx() as conn:
            cur = conn.execute(
                """
                INSERT INTO event_inbox (
                    tenant_id, producer, event_id, v, stream_id, seq, run_id,
                    occurred_at, event_type, trace_id, data_json, canonical_digest, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT DO NOTHING
                """,
                (
                    event.tenant_id,
                    event.producer,
                    event.event_id,
                    event.v,
                    event.stream_id,
                    event.seq,
                    event.run_id,
                    occurred_str,
                    event.type,
                    event.trace_id,
                    data_json,
                    canonical_digest,
                    now_str,
                ),
            )
            if cur.rowcount == 1:
                if trace_record is not None:
                    if trace_record.tenant_id != event.tenant_id:
                        raise ForbiddenError(
                            "TENANT_MISMATCH",
                            "Trace tenant_id does not match event tenant_id",
                            security_event=True,
                        )
                    self._insert_raw_trace_in_tx(conn, trace_record)
                return EventIngestResult(status="ACCEPTED", event_id=event.event_id)

            # Conflict: distinguish duplicate/collision on event_id vs sequence conflict
            existing = conn.execute(
                """
                SELECT canonical_digest
                FROM event_inbox
                WHERE tenant_id = ? AND producer = ? AND event_id = ?
                """,
                (event.tenant_id, event.producer, event.event_id),
            ).fetchone()
            if existing is not None:
                if existing["canonical_digest"] == canonical_digest:
                    return EventIngestResult(status="DUPLICATE", event_id=event.event_id)
                raise ConflictError(
                    "EVENT_KEY_COLLISION",
                    f"Event {event.event_id!r} already exists with a different payload",
                )
            raise ConflictError(
                "SEQUENCE_CONFLICT",
                f"Sequence {event.seq} on stream {event.stream_id!r} already exists for another event_id",
            )

    # ------------------------------------------------------------------
    # Rollback-Surviving Security Rejections
    # ------------------------------------------------------------------

    def record_security_rejection(self, rejection: SecurityRejectionRecord) -> None:
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO security_rejections (
                    rejection_id, auth_tenant_id, auth_subject, reason_code,
                    endpoint, occurred_at, sanitized_context_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rejection.rejection_id,
                    rejection.auth_tenant_id,
                    rejection.auth_subject,
                    rejection.reason_code,
                    rejection.endpoint,
                    format_sqlite_utc(rejection.occurred_at),
                    canonical_json(rejection.sanitized_context),
                ),
            )

    def list_security_rejections(
        self, tenant_id: str, limit: int = 100
    ) -> list[SecurityRejectionRecord]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM security_rejections
                WHERE auth_tenant_id = ?
                ORDER BY occurred_at DESC, rejection_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
            return [self._row_to_security_rejection(row) for row in rows]

    # ------------------------------------------------------------------
    # Fixed-Cohort Evaluation (eval_cohorts & mem_pairs)
    # ------------------------------------------------------------------

    def create_cohort(self, tenant_id: str, cohort: dict[str, Any]) -> dict[str, Any]:
        cohort_id = cohort["cohort_id"]
        created_at = normalize_utc(cohort.get("created_at", datetime.now(UTC)))
        updated_at = normalize_utc(cohort.get("updated_at", created_at))
        status = str(cohort.get("status", "FROZEN"))
        summary = cohort.get("summary")
        tool_set = list(cohort["tool_set"])

        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO eval_cohorts (
                        tenant_id, cohort_id, rule_id, candidate_version, use_case,
                        model_revision, tool_set_json, source_id, source_revision,
                        target_population, sample_count, decision_threshold, min_pairs,
                        status, summary_json, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        cohort_id,
                        cohort["rule_id"],
                        cohort["candidate_version"],
                        cohort["use_case"],
                        cohort["model_revision"],
                        canonical_json(tool_set),
                        cohort["source_id"],
                        cohort["source_revision"],
                        cohort["target_population"],
                        cohort.get("sample_count", 100),
                        cohort.get("decision_threshold", 0.05),
                        cohort.get("min_pairs", 20),
                        status,
                        None if summary is None else canonical_json(summary),
                        cohort.get("created_by", "system"),
                        format_sqlite_utc(created_at),
                        format_sqlite_utc(updated_at),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise _classify_integrity_error(
                    exc,
                    conflict_code="COHORT_ALREADY_EXISTS",
                    conflict_message=f"Cohort {cohort_id!r} already exists",
                    validation_code="INVALID_COHORT",
                    validation_message=f"Invalid cohort {cohort_id!r}",
                ) from exc

            row = conn.execute(
                "SELECT * FROM eval_cohorts WHERE tenant_id = ? AND cohort_id = ?",
                (tenant_id, cohort_id),
            ).fetchone()
            assert row is not None
            return self._row_to_cohort(row)

    def get_cohort(self, tenant_id: str, cohort_id: str) -> dict[str, Any] | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                "SELECT * FROM eval_cohorts WHERE tenant_id = ? AND cohort_id = ?",
                (tenant_id, cohort_id),
            ).fetchone()
            return None if row is None else self._row_to_cohort(row)

    def add_pairs(
        self,
        tenant_id: str,
        cohort_id: str,
        pairs: list[PairRecordInput],
        now: datetime,
    ) -> int:
        now_str = format_sqlite_utc(now)
        with self._write_tx() as conn:
            coh_row = conn.execute(
                "SELECT status FROM eval_cohorts WHERE tenant_id = ? AND cohort_id = ?",
                (tenant_id, cohort_id),
            ).fetchone()
            if coh_row is None:
                raise NotFoundError("COHORT_NOT_FOUND", f"Cohort {cohort_id!r} not found")
            if coh_row["status"] != "FROZEN":
                raise ConflictError(
                    "COHORT_SEALED",
                    f"Cohort {cohort_id!r} has status {coh_row['status']} and cannot accept new pairs",
                )

            seen_pair_ids: set[str] = set()
            seen_case_ids: set[str] = set()
            for pair in pairs:
                if pair.pair_id in seen_pair_ids:
                    raise ConflictError(
                        "PAIR_ALREADY_EXISTS",
                        f"Duplicate pair_id {pair.pair_id!r} in cohort {cohort_id!r}",
                    )
                seen_pair_ids.add(pair.pair_id)
                if pair.case_id in seen_case_ids:
                    raise ConflictError(
                        "DUPLICATE_CASE_ID",
                        f"Duplicate case_id {pair.case_id!r} in cohort {cohort_id!r}",
                    )
                seen_case_ids.add(pair.case_id)

            try:
                for pair in pairs:
                    conn.execute(
                        """
                        INSERT INTO mem_pairs (
                            tenant_id, cohort_id, pair_id, case_id, split, split_group,
                            branch_order, inputs_equivalent, with_advice_correct,
                            without_advice_correct, critical_regression, exclusion_reason,
                            extra_reviews, cost_delta_minor, latency_delta_ms, oracle_type,
                            recorded_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tenant_id,
                            cohort_id,
                            pair.pair_id,
                            pair.case_id,
                            str(pair.split),
                            pair.split_group,
                            str(pair.branch_order),
                            pair.inputs_equivalent,
                            pair.with_advice_correct,
                            pair.without_advice_correct,
                            pair.critical_regression,
                            pair.exclusion_reason,
                            pair.extra_reviews,
                            pair.cost_delta_minor,
                            pair.latency_delta_ms,
                            str(pair.oracle_type),
                            now_str,
                        ),
                    )
            except sqlite3.IntegrityError as exc:
                msg = str(exc)
                err_code = getattr(exc, "sqlite_errorcode", None)
                is_unique_violation = (
                    err_code == sqlite3.SQLITE_CONSTRAINT_UNIQUE
                    or "UNIQUE constraint failed" in msg
                )
                if is_unique_violation and "case_id" in msg:
                    raise ConflictError(
                        "DUPLICATE_CASE_ID",
                        f"Duplicate case_id in cohort {cohort_id!r}",
                    ) from exc
                raise _classify_integrity_error(
                    exc,
                    conflict_code="PAIR_ALREADY_EXISTS",
                    conflict_message=f"Duplicate pair_id in cohort {cohort_id!r}",
                    validation_code="INVALID_PAIR_RECORD",
                    validation_message=f"Invalid pair record for cohort {cohort_id!r}",
                ) from exc

            return len(pairs)

    def finalize_cohort_atomic(
        self, tenant_id: str, cohort_id: str, now: datetime
    ) -> WorkerJobRecord:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        job_id = f"job-{uuid.uuid4().hex}"
        payload = {"cohort_id": cohort_id}

        with self._write_tx() as conn:
            coh_row = conn.execute(
                "SELECT status, sample_count FROM eval_cohorts WHERE tenant_id = ? AND cohort_id = ?",
                (tenant_id, cohort_id),
            ).fetchone()
            if coh_row is None:
                raise NotFoundError("COHORT_NOT_FOUND", f"Cohort {cohort_id!r} not found")
            if coh_row["status"] != "FROZEN":
                raise ConflictError(
                    "COHORT_SEALED",
                    f"Cohort {cohort_id!r} cannot be finalized from status {coh_row['status']}",
                )

            expected_count = int(coh_row["sample_count"])
            cnt_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM mem_pairs
                WHERE tenant_id = ?
                  AND cohort_id = ?
                  AND split IN ('EVAL', 'HOLDOUT')
                """,
                (tenant_id, cohort_id),
            ).fetchone()
            submitted_count = int(cnt_row["cnt"]) if cnt_row is not None else 0
            if submitted_count != expected_count:
                raise ConflictError(
                    "COHORT_SAMPLE_COUNT_MISMATCH",
                    (
                        f"Cohort {cohort_id!r} requires exactly {expected_count} EVAL/HOLDOUT "
                        f"cases before finalization, found {submitted_count}"
                    ),
                )

            conn.execute(
                """
                UPDATE eval_cohorts
                SET status = 'SEALED', updated_at = ?
                WHERE tenant_id = ? AND cohort_id = ? AND status = 'FROZEN'
                """,
                (now_str, tenant_id, cohort_id),
            )
            conn.execute(
                """
                INSERT INTO worker_jobs (
                    job_id, tenant_id, job_type, payload_json, status,
                    attempts, max_attempts, lease_token, lease_expires_at,
                    available_at, last_error, result_json, created_at, updated_at
                ) VALUES (?, ?, 'EVAL_COHORT', ?, 'PENDING', 0, 10, NULL, NULL, ?, NULL, NULL, ?, ?)
                """,
                (job_id, tenant_id, canonical_json(payload), now_str, now_str, now_str),
            )
            return WorkerJobRecord(
                job_id=job_id,
                tenant_id=tenant_id,
                job_type=JobType.EVAL_COHORT,
                payload=payload,
                status=JobStatus.PENDING,
                attempts=0,
                max_attempts=10,
                lease_token=None,
                lease_expires_at=None,
                available_at=now_utc,
                last_error=None,
                result=None,
                created_at=now_utc,
                updated_at=now_utc,
            )

    def list_pairs(self, tenant_id: str, cohort_id: str) -> list[dict[str, Any]]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM mem_pairs
                WHERE tenant_id = ? AND cohort_id = ?
                ORDER BY recorded_at ASC, pair_id ASC
                """,
                (tenant_id, cohort_id),
            ).fetchall()
            return [self._row_to_pair(row) for row in rows]

    def list_pairs_for_rule(
        self, tenant_id: str, rule_id: str, version: int
    ) -> list[dict[str, Any]]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT p.*
                FROM mem_pairs p
                JOIN eval_cohorts c
                  ON c.tenant_id = p.tenant_id
                 AND c.cohort_id = p.cohort_id
                WHERE c.tenant_id = ?
                  AND c.rule_id = ?
                  AND c.candidate_version = ?
                ORDER BY p.cohort_id ASC, p.recorded_at ASC, p.pair_id ASC
                """,
                (tenant_id, rule_id, version),
            ).fetchall()
            return [self._row_to_pair(row) for row in rows]

    # ------------------------------------------------------------------
    # PAWL Experiments, Trials & Certificates
    # ------------------------------------------------------------------

    def register_pawl_experiment(
        self, tenant_id: str, exp: PawlExperimentRecord
    ) -> PawlExperimentRecord:
        if exp.tenant_id != tenant_id:
            raise ForbiddenError(
                "TENANT_MISMATCH",
                "Experiment tenant_id does not match target tenant",
                security_event=True,
            )
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO pawl_experiments (
                        tenant_id, experiment_id, subject_kind, subject_id,
                        subject_revision_digest, mode, evaluator_version, assignment_policy,
                        q_min, scale_bound, alpha, error_scope, min_samples,
                        authorized, created_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        exp.experiment_id,
                        exp.subject_kind,
                        exp.subject_id,
                        exp.subject_revision_digest,
                        str(exp.mode),
                        exp.evaluator_version,
                        exp.assignment_policy,
                        exp.q_min,
                        exp.scale_bound,
                        exp.alpha,
                        exp.error_scope,
                        exp.min_samples,
                        exp.authorized,
                        exp.created_by,
                        format_sqlite_utc(exp.created_at),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise _classify_integrity_error(
                    exc,
                    conflict_code="EXPERIMENT_ALREADY_EXISTS",
                    conflict_message=f"PAWL experiment {exp.experiment_id!r} already exists",
                    validation_code="INVALID_PAWL_EXPERIMENT",
                    validation_message=f"Invalid PAWL experiment {exp.experiment_id!r}",
                ) from exc
        return exp

    def get_pawl_experiment(
        self, tenant_id: str, experiment_id: str
    ) -> PawlExperimentRecord | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM pawl_experiments
                WHERE tenant_id = ? AND experiment_id = ?
                """,
                (tenant_id, experiment_id),
            ).fetchone()
            return None if row is None else self._row_to_pawl_experiment(row)

    def record_pawl_assignment(
        self, tenant_id: str, experiment_id: str, trial: dict[str, Any]
    ) -> dict[str, Any]:
        assigned_at = normalize_utc(trial["assigned_at"])
        reward = trial.get("reward")
        outcome_recorded = bool(trial.get("outcome_recorded", reward is not None))
        recorded_at = trial.get("recorded_at")
        outcome_matured_at = trial.get("outcome_matured_at")
        recorded_at_str = None if recorded_at is None else format_sqlite_utc(recorded_at)
        matured_at_str = (
            None if outcome_matured_at is None else format_sqlite_utc(outcome_matured_at)
        )
        withholding_prob = _require_finite_float(
            trial.get("withholding_prob", 0.0),
            field_name="withholding_prob",
            error_code="INVALID_PAWL_TRIAL",
        )
        baseline_score = _require_finite_float(
            trial["baseline_score"],
            field_name="baseline_score",
            error_code="INVALID_PAWL_TRIAL",
        )
        reward_val = (
            None
            if reward is None
            else _require_finite_float(
                reward, field_name="reward", error_code="INVALID_PAWL_TRIAL"
            )
        )
        outcome_delay_s = _require_finite_float(
            trial.get("outcome_delay_s", 0.0),
            field_name="outcome_delay_s",
            error_code="INVALID_PAWL_TRIAL",
        )

        with self._write_tx() as conn:
            exp_row = conn.execute(
                "SELECT 1 FROM pawl_experiments WHERE tenant_id = ? AND experiment_id = ?",
                (tenant_id, experiment_id),
            ).fetchone()
            if exp_row is None:
                raise NotFoundError(
                    "EXPERIMENT_NOT_FOUND",
                    f"PAWL experiment {experiment_id!r} not found",
                )
            try:
                conn.execute(
                    """
                    INSERT INTO pawl_trials (
                        tenant_id, experiment_id, assignment_seq, trial_id, eligible,
                        withholding_prob, withheld, baseline_score, assigned_at,
                        outcome_recorded, reward, critical_regression, outcome_delay_s,
                        recorded_at, outcome_matured_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        experiment_id,
                        trial["assignment_seq"],
                        trial["trial_id"],
                        bool(trial.get("eligible", True)),
                        withholding_prob,
                        bool(trial.get("withheld", False)),
                        baseline_score,
                        format_sqlite_utc(assigned_at),
                        outcome_recorded,
                        reward_val,
                        bool(trial.get("critical_regression", False)),
                        outcome_delay_s,
                        recorded_at_str,
                        matured_at_str,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise _classify_integrity_error(
                    exc,
                    conflict_code="TRIAL_CONFLICT",
                    conflict_message=(
                        f"Trial assignment_seq={trial['assignment_seq']} or "
                        f"trial_id={trial['trial_id']!r} already exists"
                    ),
                    validation_code="INVALID_PAWL_TRIAL",
                    validation_message=f"Invalid PAWL trial for experiment {experiment_id!r}",
                ) from exc

            row = conn.execute(
                """
                SELECT *
                FROM pawl_trials
                WHERE tenant_id = ? AND experiment_id = ? AND assignment_seq = ?
                """,
                (tenant_id, experiment_id, trial["assignment_seq"]),
            ).fetchone()
            assert row is not None
            return self._row_to_pawl_trial(row)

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
    ) -> dict[str, Any]:
        reward_val = _require_finite_float(
            reward, field_name="reward", error_code="INVALID_PAWL_OUTCOME"
        )
        delay_val = _require_finite_float(
            outcome_delay_s, field_name="outcome_delay_s", error_code="INVALID_PAWL_OUTCOME"
        )
        with self._write_tx() as conn:
            exp_row = conn.execute(
                "SELECT 1 FROM pawl_experiments WHERE tenant_id = ? AND experiment_id = ?",
                (tenant_id, experiment_id),
            ).fetchone()
            if exp_row is None:
                raise NotFoundError(
                    "EXPERIMENT_NOT_FOUND",
                    f"PAWL experiment {experiment_id!r} not found",
                )
            existing = conn.execute(
                """
                SELECT outcome_recorded
                FROM pawl_trials
                WHERE tenant_id = ? AND experiment_id = ? AND assignment_seq = ?
                """,
                (tenant_id, experiment_id, assignment_seq),
            ).fetchone()
            if existing is None:
                raise ConflictError(
                    "ASSIGNMENT_REQUIRED",
                    f"Assignment seq {assignment_seq} must be recorded before outcome",
                )
            if bool(existing["outcome_recorded"]):
                raise ConflictError(
                    "OUTCOME_ALREADY_RECORDED",
                    f"Outcome for assignment_seq {assignment_seq} was already recorded",
                )

            try:
                conn.execute(
                    """
                    UPDATE pawl_trials
                    SET outcome_recorded = TRUE,
                        reward = ?,
                        critical_regression = ?,
                        outcome_delay_s = ?,
                        recorded_at = ?,
                        outcome_matured_at = ?
                    WHERE tenant_id = ? AND experiment_id = ? AND assignment_seq = ?
                    """,
                    (
                        reward_val,
                        bool(critical_regression),
                        delay_val,
                        format_sqlite_utc(recorded_at),
                        format_sqlite_utc(outcome_matured_at),
                        tenant_id,
                        experiment_id,
                        assignment_seq,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise _classify_integrity_error(
                    exc,
                    conflict_code="TRIAL_CONFLICT",
                    conflict_message=f"Outcome conflict for assignment_seq={assignment_seq}",
                    validation_code="INVALID_PAWL_OUTCOME",
                    validation_message=(
                        f"Invalid PAWL outcome for experiment {experiment_id!r} "
                        f"assignment_seq={assignment_seq}"
                    ),
                ) from exc
            row = conn.execute(
                """
                SELECT *
                FROM pawl_trials
                WHERE tenant_id = ? AND experiment_id = ? AND assignment_seq = ?
                """,
                (tenant_id, experiment_id, assignment_seq),
            ).fetchone()
            assert row is not None
            return self._row_to_pawl_trial(row)

    def list_pawl_trials(self, tenant_id: str, experiment_id: str) -> list[dict[str, Any]]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM pawl_trials
                WHERE tenant_id = ? AND experiment_id = ?
                ORDER BY assignment_seq ASC
                """,
                (tenant_id, experiment_id),
            ).fetchall()
            return [self._row_to_pawl_trial(row) for row in rows]

    def save_pawl_certificate(self, tenant_id: str, cert: PawlCertificateRecord) -> None:
        with self._write_tx() as conn:
            self._insert_pawl_certificate_in_tx(conn, tenant_id, cert)

    def list_pawl_certificates(
        self, tenant_id: str, subject_kind: str, subject_id: str
    ) -> list[PawlCertificateRecord]:
        with self._read_snapshot() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM pawl_certificates
                WHERE tenant_id = ? AND subject_kind = ? AND subject_id = ?
                ORDER BY issued_at DESC, certificate_id DESC
                """,
                (tenant_id, subject_kind, subject_id),
            ).fetchall()
            return [self._row_to_pawl_certificate(row) for row in rows]

    # ------------------------------------------------------------------
    # Raw Episodic Trace Archive
    # ------------------------------------------------------------------

    def insert_raw_trace(self, trace: RawTraceRecord) -> None:
        with self._write_tx() as conn:
            self._insert_raw_trace_in_tx(conn, trace)

    def search_raw_traces(
        self,
        tenant_id: str,
        tool: str | None = None,
        workflow: str | None = None,
        result_status: str | None = None,
        independent_success: bool | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[RawTraceRecord]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]

        if tool is not None:
            clauses.append("tool = ?")
            params.append(tool)
        if workflow is not None:
            clauses.append("workflow = ?")
            params.append(workflow)
        if result_status is not None:
            clauses.append("result_status = ?")
            params.append(result_status)
        if independent_success is not None:
            clauses.append("independent_success = ?")
            params.append(1 if independent_success else 0)
        if query:
            q_lower = query.lower()
            clauses.append(
                "("
                "INSTR(LOWER(tool), ?) > 0 "
                "OR INSTR(LOWER(COALESCE(workflow, '')), ?) > 0 "
                "OR INSTR(LOWER(result_status), ?) > 0 "
                "OR INSTR(LOWER(input_shape_json), ?) > 0 "
                "OR INSTR(LOWER(source_refs_json), ?) > 0 "
                "OR INSTR(LOWER(observation_json), ?) > 0"
                ")"
            )
            params.extend([q_lower] * 6)

        params.append(limit)
        sql = f"""
            SELECT *
            FROM raw_traces
            WHERE {' AND '.join(clauses)}
            ORDER BY occurred_at DESC, trace_record_id DESC
            LIMIT ?
        """
        with self._read_snapshot() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [self._row_to_raw_trace(row) for row in rows]

    # ------------------------------------------------------------------
    # Fenced Background Worker Jobs
    # ------------------------------------------------------------------

    def enqueue_job(
        self,
        tenant_id: str,
        job_type: str,
        payload: dict[str, Any],
        now: datetime,
        max_attempts: int = 10,
    ) -> WorkerJobRecord:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        job_id = f"job-{uuid.uuid4().hex}"
        validated_type = JobType(job_type)
        payload_json = canonical_json(payload)

        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO worker_jobs (
                        job_id, tenant_id, job_type, payload_json, status,
                        attempts, max_attempts, lease_token, lease_expires_at,
                        available_at, last_error, result_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'PENDING', 0, ?, NULL, NULL, ?, NULL, NULL, ?, ?)
                    """,
                    (
                        job_id,
                        tenant_id,
                        validated_type.value,
                        payload_json,
                        max_attempts,
                        now_str,
                        now_str,
                        now_str,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise _classify_integrity_error(
                    exc,
                    conflict_code="JOB_ALREADY_EXISTS",
                    conflict_message=f"Job {job_id!r} already exists",
                    validation_code="INVALID_WORKER_JOB",
                    validation_message="Invalid worker job parameters",
                ) from exc
        return WorkerJobRecord(
            job_id=job_id,
            tenant_id=tenant_id,
            job_type=validated_type,
            payload=payload,
            status=JobStatus.PENDING,
            attempts=0,
            max_attempts=max_attempts,
            lease_token=None,
            lease_expires_at=None,
            available_at=now_utc,
            last_error=None,
            result=None,
            created_at=now_utc,
            updated_at=now_utc,
        )

    def get_job(self, tenant_id: str, job_id: str) -> WorkerJobRecord | None:
        with self._read_snapshot() as conn:
            row = conn.execute(
                "SELECT * FROM worker_jobs WHERE tenant_id = ? AND job_id = ?",
                (tenant_id, job_id),
            ).fetchone()
            return None if row is None else self._row_to_worker_job(row)

    def lease_next_job_privileged(
        self, now: datetime, lease_seconds: int = 30
    ) -> WorkerJobRecord | None:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        expires_utc = now_utc + timedelta(seconds=lease_seconds)
        expires_str = format_sqlite_utc(expires_utc)

        with self._write_tx() as conn:
            # Park any expired LEASED jobs that already exhausted max_attempts
            parked_rows = conn.execute(
                """
                UPDATE worker_jobs
                SET status = 'PARKED',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    last_error = COALESCE(last_error, 'lease_exhausted_max_attempts'),
                    updated_at = ?
                WHERE status = 'LEASED'
                  AND lease_expires_at <= ?
                  AND attempts >= max_attempts
                RETURNING tenant_id, job_type, payload_json, last_error
                """,
                (now_str, now_str),
            ).fetchall()
            for parked in parked_rows:
                if parked["job_type"] == JobType.EVAL_COHORT.value:
                    cohort_id = extract_cohort_id_from_payload(parked["payload_json"])
                    if cohort_id is not None:
                        failed_summary = build_failed_cohort_summary(
                            str(parked["last_error"] or ""), "PARKED"
                        )
                        conn.execute(
                            """
                            UPDATE eval_cohorts
                            SET status = 'FAILED', summary_json = ?, updated_at = ?
                            WHERE tenant_id = ? AND cohort_id = ? AND status = 'SEALED'
                            """,
                            (
                                canonical_json(failed_summary),
                                now_str,
                                parked["tenant_id"],
                                cohort_id,
                            ),
                        )

            candidate = conn.execute(
                """
                SELECT *
                FROM worker_jobs
                WHERE (status = 'PENDING' AND available_at <= ? AND attempts < max_attempts)
                   OR (status = 'LEASED' AND lease_expires_at <= ? AND attempts < max_attempts)
                ORDER BY available_at ASC, created_at ASC, job_id ASC
                LIMIT 1
                """,
                (now_str, now_str),
            ).fetchone()
            if candidate is None:
                return None

            lease_token = secrets.token_hex(16)
            conn.execute(
                """
                UPDATE worker_jobs
                SET status = 'LEASED',
                    attempts = attempts + 1,
                    lease_token = ?,
                    lease_expires_at = ?,
                    updated_at = ?
                WHERE job_id = ?
                """,
                (lease_token, expires_str, now_str, candidate["job_id"]),
            )
            updated = conn.execute(
                "SELECT * FROM worker_jobs WHERE job_id = ?",
                (candidate["job_id"],),
            ).fetchone()
            assert updated is not None
            return self._row_to_worker_job(updated)

    def lease_job_for_tenant(
        self,
        tenant_id: str,
        job_id: str,
        now: datetime,
        lease_seconds: int = 30,
    ) -> WorkerJobRecord | None:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        expires_utc = now_utc + timedelta(seconds=lease_seconds)
        expires_str = format_sqlite_utc(expires_utc)

        with self._write_tx() as conn:
            candidate = conn.execute(
                """
                SELECT *
                FROM worker_jobs
                WHERE tenant_id = ?
                  AND job_id = ?
                  AND (
                      (status = 'PENDING' AND available_at <= ? AND attempts < max_attempts)
                      OR (status = 'LEASED' AND lease_expires_at <= ? AND attempts < max_attempts)
                  )
                """,
                (tenant_id, job_id, now_str, now_str),
            ).fetchone()
            if candidate is None:
                return None

            lease_token = secrets.token_hex(16)
            conn.execute(
                """
                UPDATE worker_jobs
                SET status = 'LEASED',
                    attempts = attempts + 1,
                    lease_token = ?,
                    lease_expires_at = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND job_id = ?
                """,
                (lease_token, expires_str, now_str, tenant_id, job_id),
            )
            updated = conn.execute(
                "SELECT * FROM worker_jobs WHERE tenant_id = ? AND job_id = ?",
                (tenant_id, job_id),
            ).fetchone()
            assert updated is not None
            return self._row_to_worker_job(updated)

    def renew_job_lease(
        self,
        tenant_id: str,
        job_id: str,
        lease_token: str,
        now: datetime,
        lease_seconds: int = 30,
    ) -> bool:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        new_expires_str = format_sqlite_utc(now_utc + timedelta(seconds=lease_seconds))

        with self._write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE worker_jobs
                SET lease_expires_at = ?, updated_at = ?
                WHERE tenant_id = ?
                  AND job_id = ?
                  AND status = 'LEASED'
                  AND lease_token = ?
                  AND lease_expires_at > ?
                """,
                (new_expires_str, now_str, tenant_id, job_id, lease_token, now_str),
            )
            return cur.rowcount == 1

    def commit_job_result_atomic(
        self,
        tenant_id: str,
        job_id: str,
        lease_token: str,
        result: dict[str, Any],
        effects: JobEffectBatch,
        now: datetime,
    ) -> bool:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)
        result_json = canonical_json(result)

        with self._write_tx() as conn:
            # Fenced completion predicate evaluated inside the SAME atomic transaction as all effects
            cur = conn.execute(
                """
                UPDATE worker_jobs
                SET status = 'COMPLETED',
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    result_json = ?,
                    updated_at = ?
                WHERE tenant_id = ?
                  AND job_id = ?
                  AND status = 'LEASED'
                  AND lease_token = ?
                  AND lease_expires_at > ?
                """,
                (result_json, now_str, tenant_id, job_id, lease_token, now_str),
            )
            if cur.rowcount == 0:
                conn.execute("ROLLBACK")
                return False

            if effects.cohort_update is not None:
                coh = effects.cohort_update
                coh_status = str(coh.get("status", "COMPLETED"))
                coh_summary = coh.get("summary")
                conn.execute(
                    """
                    UPDATE eval_cohorts
                    SET status = ?, summary_json = ?, updated_at = ?
                    WHERE tenant_id = ? AND cohort_id = ?
                    """,
                    (
                        coh_status,
                        None if coh_summary is None else canonical_json(coh_summary),
                        now_str,
                        tenant_id,
                        coh["cohort_id"],
                    ),
                )

            if effects.pawl_certificate is not None:
                self._insert_pawl_certificate_in_tx(conn, tenant_id, effects.pawl_certificate)

            if effects.system_quarantine_rule is not None:
                sq = effects.system_quarantine_rule
                r_id = sq["rule_id"]
                r_ver = int(sq["version"])
                target = conn.execute(
                    """
                    SELECT rule_id, version, state
                    FROM rule_versions
                    WHERE tenant_id = ?
                      AND rule_id = ?
                      AND version = ?
                      AND state IN ('SHADOW', 'ACTIVE')
                    """,
                    (tenant_id, r_id, r_ver),
                ).fetchone()
                if target is not None:
                    self._quarantine_rules_and_descendants(
                        conn,
                        tenant_id,
                        [(target["rule_id"], target["version"], target["state"])],
                        root_reason=str(sq.get("reason", "PAWL_CERTIFIED_RETIRE")),
                        root_review_id=str(sq.get("review_id", f"system:worker:{job_id}")),
                        reviewer_id=str(sq.get("reviewer_id", "system:worker")),
                        now_str=now_str,
                    )

            if effects.quarantine_expired_source_id is not None or effects.quarantine_expired_all:
                sweep_all = (
                    effects.quarantine_expired_all
                    or effects.quarantine_expired_source_id == "*"
                )
                if sweep_all:
                    exp_rows = conn.execute(
                        """
                        SELECT rv.rule_id, rv.version, rv.state
                        FROM rule_versions rv
                        JOIN source_revisions sr
                          ON sr.tenant_id = rv.tenant_id
                         AND sr.source_id = rv.source_id
                         AND sr.revision = rv.source_revision
                        WHERE rv.tenant_id = ?
                          AND rv.state IN ('SHADOW', 'ACTIVE')
                          AND sr.valid_until <= ?
                        ORDER BY rv.rule_id ASC, rv.version ASC
                        """,
                        (tenant_id, now_str),
                    ).fetchall()
                else:
                    exp_rows = conn.execute(
                        """
                        SELECT rv.rule_id, rv.version, rv.state
                        FROM rule_versions rv
                        JOIN source_revisions sr
                          ON sr.tenant_id = rv.tenant_id
                         AND sr.source_id = rv.source_id
                         AND sr.revision = rv.source_revision
                        WHERE rv.tenant_id = ?
                          AND rv.source_id = ?
                          AND rv.state IN ('SHADOW', 'ACTIVE')
                          AND sr.valid_until <= ?
                        ORDER BY rv.rule_id ASC, rv.version ASC
                        """,
                        (tenant_id, effects.quarantine_expired_source_id, now_str),
                    ).fetchall()

                if exp_rows:
                    self._quarantine_rules_and_descendants(
                        conn,
                        tenant_id,
                        [(r["rule_id"], r["version"], r["state"]) for r in exp_rows],
                        root_reason="SOURCE_EXPIRED",
                        root_review_id=f"system:drift-probe:{job_id}",
                        reviewer_id="system:worker",
                        now_str=now_str,
                    )

            return True

    def fail_job(
        self,
        tenant_id: str,
        job_id: str,
        lease_token: str,
        error: str,
        retry_after_s: float | None,
        permanent_reject: bool,
        now: datetime,
    ) -> str | None:
        now_utc = normalize_utc(now)
        now_str = format_sqlite_utc(now_utc)

        with self._write_tx() as conn:
            row = conn.execute(
                """
                SELECT job_type, payload_json, attempts, max_attempts
                FROM worker_jobs
                WHERE tenant_id = ?
                  AND job_id = ?
                  AND status = 'LEASED'
                  AND lease_token = ?
                  AND lease_expires_at > ?
                """,
                (tenant_id, job_id, lease_token, now_str),
            ).fetchone()
            if row is None:
                return None

            if permanent_reject:
                new_status = "REJECTED"
                new_available_str = now_str
            elif row["attempts"] >= row["max_attempts"]:
                new_status = "PARKED"
                new_available_str = now_str
            else:
                new_status = "PENDING"
                delay = max(0.0, float(retry_after_s)) if retry_after_s is not None else 0.0
                new_available_str = format_sqlite_utc(now_utc + timedelta(seconds=delay))

            cur = conn.execute(
                """
                UPDATE worker_jobs
                SET status = ?,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    available_at = ?,
                    last_error = ?,
                    updated_at = ?
                WHERE tenant_id = ?
                  AND job_id = ?
                  AND status = 'LEASED'
                  AND lease_token = ?
                  AND lease_expires_at > ?
                """,
                (
                    new_status,
                    new_available_str,
                    error,
                    now_str,
                    tenant_id,
                    job_id,
                    lease_token,
                    now_str,
                ),
            )
            if cur.rowcount == 0:
                conn.execute("ROLLBACK")
                return None

            if new_status in ("REJECTED", "PARKED") and row["job_type"] == JobType.EVAL_COHORT.value:
                cohort_id = extract_cohort_id_from_payload(row["payload_json"])
                if cohort_id is not None:
                    failed_summary = build_failed_cohort_summary(error, new_status)
                    conn.execute(
                        """
                        UPDATE eval_cohorts
                        SET status = 'FAILED', summary_json = ?, updated_at = ?
                        WHERE tenant_id = ? AND cohort_id = ? AND status = 'SEALED'
                        """,
                        (canonical_json(failed_summary), now_str, tenant_id, cohort_id),
                    )
            return new_status


__all__ = ["SQLiteRepository"]
