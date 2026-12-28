"""Production PostgreSQL 17 storage adapter (psycopg3) implementing MemVM's StorageRepository."""

from __future__ import annotations

import json
import math
import queue
import re
import secrets
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from typing import Any, Self

from memvm.core.canonical import (
    canonical_json,
    format_utc,
    normalize_utc,
    sha256_digest,
)
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    MemVMError,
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

_CONSTRAINT_NAME_RE = re.compile(r'constraint\s+"([^"]+)"')
_PG_ERROR_CLASS_NAMES = frozenset(
    {
        "IntegrityError",
        "UniqueViolation",
        "CheckViolation",
        "NotNullViolation",
        "ForeignKeyViolation",
        "ExclusionViolation",
        "DataError",
        "NumericValueOutOfRange",
        "InvalidTextRepresentation",
    }
)


class _SelfApprovalRollback(Exception):
    """Internal control-flow sentinel to roll back business tx before independent audit write."""


class _RollbackAndReturn(Exception):
    """Internal control-flow sentinel to roll back a fenced worker tx and return a value."""

    def __init__(self, value: Any) -> None:
        super().__init__()
        self.value = value


def _extract_pg_error_info(exc: BaseException) -> tuple[str | None, str | None]:
    """Extract (sqlstate, constraint_name) from psycopg3/psycopg2-like exceptions without importing psycopg."""
    diag = getattr(exc, "diag", None)
    sqlstate = getattr(exc, "sqlstate", None)
    if sqlstate is None and diag is not None:
        sqlstate = getattr(diag, "sqlstate", None)
    if sqlstate is None:
        sqlstate = getattr(exc, "pgcode", None)

    constraint_name = getattr(diag, "constraint_name", None) if diag is not None else None
    if constraint_name is None:
        constraint_name = getattr(exc, "constraint_name", None)
    if constraint_name is None:
        match = _CONSTRAINT_NAME_RE.search(str(exc))
        if match is not None:
            constraint_name = match.group(1)

    return (
        str(sqlstate) if sqlstate is not None else None,
        str(constraint_name) if constraint_name is not None else None,
    )


def _is_pg_db_error(exc: BaseException) -> bool:
    """Return True if exc represents a PostgreSQL integrity or data exception."""
    if isinstance(exc, (MemVMError, _SelfApprovalRollback, _RollbackAndReturn)):
        return False
    sqlstate, _ = _extract_pg_error_info(exc)
    if sqlstate is not None and sqlstate.startswith(("23", "22")):
        return True
    return type(exc).__name__ in _PG_ERROR_CLASS_NAMES


def _classify_pg_error(
    exc: BaseException,
    *,
    conflict_code: str,
    conflict_message: str,
    validation_code: str,
    validation_message: str,
    constraint_conflicts: dict[str, tuple[str, str]] | None = None,
) -> ConflictError | ValidationError:
    """Map PostgreSQL SQLSTATE errors cleanly into ConflictError (23505) or ValidationError (23514/23502/22*)."""
    sqlstate, constraint_name = _extract_pg_error_info(exc)
    exc_name = type(exc).__name__
    msg = str(exc)

    if sqlstate == "23505" or exc_name == "UniqueViolation":
        if constraint_conflicts and constraint_name:
            if constraint_name in constraint_conflicts:
                code, message = constraint_conflicts[constraint_name]
                return ConflictError(code, message)
            for pattern, (code, message) in constraint_conflicts.items():
                if pattern in constraint_name:
                    return ConflictError(code, message)
        return ConflictError(conflict_code, conflict_message)

    if (
        sqlstate in ("23514", "23502", "22P02", "22003")
        or (sqlstate is not None and sqlstate.startswith("22"))
        or exc_name
        in (
            "CheckViolation",
            "NotNullViolation",
            "DataError",
            "NumericValueOutOfRange",
            "InvalidTextRepresentation",
        )
    ):
        return ValidationError(validation_code, f"{validation_message}: {msg}")

    return ValidationError(validation_code, f"{validation_message}: {msg}")


def _require_finite_float(value: float, *, field_name: str, error_code: str) -> float:
    """Reject NaN/Infinity floats before PostgreSQL accepts IEEE non-finite DOUBLE PRECISION."""
    val = float(value)
    if not math.isfinite(val):
        raise ValidationError(error_code, f"{field_name} must be a finite float")
    return val


@contextmanager
def _cursor(conn: Any) -> Iterator[Any]:
    """Open a DB-API / psycopg3 cursor supporting both context-manager and plain cursors."""
    cur = conn.cursor()
    if hasattr(cur, "__enter__") and hasattr(cur, "__exit__"):
        with cur as managed:
            yield managed
    else:
        try:
            yield cur
        finally:
            close = getattr(cur, "close", None)
            if callable(close):
                close()


class PostgresRepository:
    """Production PostgreSQL 17 implementation of StorageRepository using psycopg3.

    Guarantees:
    - Lazy-imports ``psycopg`` only when opening a real ``dsn`` connection.
    - Deterministic global lock ordering: ``source_pointers`` ascending by ``source_id``
      strictly before ``rule_versions`` ascending by ``(rule_id, version)``.
    - Read-only evaluation snapshots run under
      ``SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY``.
    - Worker leasing uses ``LIMIT 1 FOR UPDATE SKIP LOCKED``.
    - Fenced worker updates evaluate ``lease_expires_at > clock_timestamp()`` AFTER lock
      acquisition (when ``use_db_clock_for_leases=True``) and roll back the entire
      transaction when ``rowcount == 0``.
    - ``record_security_rejection`` commits in its own independent transaction so audit
      rows survive rolled-back business transactions (Ruling 5 single-audit contract).
    """

    def __init__(
        self,
        dsn: str | None = None,
        connection_factory: Callable[[], Any] | None = None,
        use_db_clock_for_leases: bool = True,
    ) -> None:
        if dsn is None and connection_factory is None:
            raise ValueError("Either dsn or connection_factory must be provided")
        self._dsn = dsn
        self._connection_factory = connection_factory
        self.use_db_clock_for_leases = bool(use_db_clock_for_leases)
        self._pool: queue.LifoQueue[Any] = queue.LifoQueue(maxsize=16)
        self._closed = False

    def _open_dsn_connection(self) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        assert self._dsn is not None
        return psycopg.connect(self._dsn, autocommit=False, row_factory=dict_row)

    def _acquire_connection(self) -> tuple[Any, bool]:
        if self._closed:
            raise RuntimeError("PostgresRepository is closed")
        if self._connection_factory is not None:
            return self._connection_factory(), False
        while True:
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                return self._open_dsn_connection(), True
            if getattr(conn, "closed", False) or getattr(conn, "broken", False):
                self._safe_close(conn)
                continue
            return conn, True

    @staticmethod
    def _safe_close(conn: Any) -> None:
        close = getattr(conn, "close", None)
        if callable(close):
            with suppress(Exception):
                close()

    @staticmethod
    def _safe_rollback(conn: Any) -> bool:
        """Roll back conn during error unwinding; return True if conn appears broken."""
        rolled_back = False
        with suppress(Exception):
            conn.rollback()
            rolled_back = True
        return not rolled_back

    def _release_connection(self, conn: Any, owned: bool, *, broken: bool = False) -> None:
        if not owned:
            return
        if (
            broken
            or self._closed
            or getattr(conn, "closed", False)
            or getattr(conn, "broken", False)
        ):
            self._safe_close(conn)
            return
        try:
            self._pool.put_nowait(conn)
        except queue.Full:
            self._safe_close(conn)

    def close(self) -> None:
        self._closed = True
        while True:
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                break
            self._safe_close(conn)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @contextmanager
    def _write_tx(self) -> Iterator[tuple[Any, Any]]:
        conn, owned = self._acquire_connection()
        broken = False
        try:
            with _cursor(conn) as cur:
                yield conn, cur
            conn.commit()
        except BaseException:
            broken = self._safe_rollback(conn)
            raise
        finally:
            self._release_connection(conn, owned, broken=broken)

    @contextmanager
    def _read_snapshot(self) -> Iterator[tuple[Any, Any]]:
        conn, owned = self._acquire_connection()
        broken = False
        try:
            with _cursor(conn) as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                yield conn, cur
            conn.commit()
        except BaseException:
            broken = self._safe_rollback(conn)
            raise
        finally:
            self._release_connection(conn, owned, broken=broken)

    def apply_migrations(self) -> None:
        sql = load_migration_sql("postgres", "001_initial.sql")
        with self._write_tx() as (_, cur):
            cur.execute(sql)

    # ------------------------------------------------------------------
    # Row deserializers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_source_revision(row: dict[str, Any], prefix: str = "") -> SourceRevisionRecord:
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
    def _row_to_rule_version(row: dict[str, Any]) -> RuleVersionRecord:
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
    def _row_to_transition(row: dict[str, Any]) -> TransitionRecord:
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
    def _row_to_security_rejection(row: dict[str, Any]) -> SecurityRejectionRecord:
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
    def _row_to_cohort(row: dict[str, Any]) -> dict[str, Any]:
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
    def _row_to_pair(row: dict[str, Any]) -> dict[str, Any]:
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
    def _row_to_pawl_experiment(row: dict[str, Any]) -> PawlExperimentRecord:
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
    def _row_to_pawl_trial(row: dict[str, Any]) -> dict[str, Any]:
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
    def _row_to_pawl_certificate(row: dict[str, Any]) -> PawlCertificateRecord:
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
    def _row_to_raw_trace(row: dict[str, Any]) -> RawTraceRecord:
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
    def _row_to_worker_job(row: dict[str, Any]) -> WorkerJobRecord:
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
    def _discover_superseded_closure(
        cur: Any, tenant_id: str, source_id: str, revision: int
    ) -> list[dict[str, Any]]:
        """Discover superseded roots + all live transitive descendants without taking row locks."""
        cur.execute(
            """
            WITH RECURSIVE closure (
                rule_id, version, source_id, parent_rule_id, parent_version, is_root
            ) AS (
                SELECT rv.rule_id, rv.version, rv.source_id,
                       rv.parent_rule_id, rv.parent_version, TRUE
                FROM rule_versions rv
                WHERE rv.tenant_id = %s
                  AND rv.source_id = %s
                  AND rv.state IN ('SHADOW', 'ACTIVE')
                  AND rv.source_revision < %s
                UNION
                SELECT child.rule_id, child.version, child.source_id,
                       child.parent_rule_id, child.parent_version, FALSE
                FROM rule_versions child
                JOIN closure c
                  ON child.tenant_id = %s
                 AND child.parent_rule_id = c.rule_id
                 AND child.parent_version = c.version
                WHERE child.state IN ('SHADOW', 'ACTIVE')
            )
            SELECT rule_id, version, source_id, parent_rule_id, parent_version, is_root
            FROM closure
            ORDER BY rule_id ASC, version ASC
            """,
            (tenant_id, source_id, revision, tenant_id),
        )
        return cur.fetchall()

    @staticmethod
    def _discover_rule_closure(
        cur: Any, tenant_id: str, rule_id: str, version: int
    ) -> list[dict[str, Any]]:
        """Discover a target live rule + all live transitive descendants without taking row locks."""
        cur.execute(
            """
            WITH RECURSIVE closure (
                rule_id, version, source_id, parent_rule_id, parent_version, is_root
            ) AS (
                SELECT rv.rule_id, rv.version, rv.source_id,
                       rv.parent_rule_id, rv.parent_version, TRUE
                FROM rule_versions rv
                WHERE rv.tenant_id = %s
                  AND rv.rule_id = %s
                  AND rv.version = %s
                  AND rv.state IN ('SHADOW', 'ACTIVE')
                UNION
                SELECT child.rule_id, child.version, child.source_id,
                       child.parent_rule_id, child.parent_version, FALSE
                FROM rule_versions child
                JOIN closure c
                  ON child.tenant_id = %s
                 AND child.parent_rule_id = c.rule_id
                 AND child.parent_version = c.version
                WHERE child.state IN ('SHADOW', 'ACTIVE')
            )
            SELECT rule_id, version, source_id, parent_rule_id, parent_version, is_root
            FROM closure
            ORDER BY rule_id ASC, version ASC
            """,
            (tenant_id, rule_id, version, tenant_id),
        )
        return cur.fetchall()

    @staticmethod
    def _discover_expired_closure(
        cur: Any, tenant_id: str, now_utc: datetime, source_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Discover expired live rules + all live transitive descendants without taking row locks."""
        if source_id is None:
            cur.execute(
                """
                WITH RECURSIVE closure (
                    rule_id, version, source_id, parent_rule_id, parent_version, is_root
                ) AS (
                    SELECT rv.rule_id, rv.version, rv.source_id,
                           rv.parent_rule_id, rv.parent_version, TRUE
                    FROM rule_versions rv
                    JOIN source_revisions sr
                      ON sr.tenant_id = rv.tenant_id
                     AND sr.source_id = rv.source_id
                     AND sr.revision = rv.source_revision
                    WHERE rv.tenant_id = %s
                      AND rv.state IN ('SHADOW', 'ACTIVE')
                      AND sr.valid_until <= %s
                    UNION
                    SELECT child.rule_id, child.version, child.source_id,
                           child.parent_rule_id, child.parent_version, FALSE
                    FROM rule_versions child
                    JOIN closure c
                      ON child.tenant_id = %s
                     AND child.parent_rule_id = c.rule_id
                     AND child.parent_version = c.version
                    WHERE child.state IN ('SHADOW', 'ACTIVE')
                )
                SELECT rule_id, version, source_id, parent_rule_id, parent_version, is_root
                FROM closure
                ORDER BY rule_id ASC, version ASC
                """,
                (tenant_id, now_utc, tenant_id),
            )
        else:
            cur.execute(
                """
                WITH RECURSIVE closure (
                    rule_id, version, source_id, parent_rule_id, parent_version, is_root
                ) AS (
                    SELECT rv.rule_id, rv.version, rv.source_id,
                           rv.parent_rule_id, rv.parent_version, TRUE
                    FROM rule_versions rv
                    JOIN source_revisions sr
                      ON sr.tenant_id = rv.tenant_id
                     AND sr.source_id = rv.source_id
                     AND sr.revision = rv.source_revision
                    WHERE rv.tenant_id = %s
                      AND rv.source_id = %s
                      AND rv.state IN ('SHADOW', 'ACTIVE')
                      AND sr.valid_until <= %s
                    UNION
                    SELECT child.rule_id, child.version, child.source_id,
                           child.parent_rule_id, child.parent_version, FALSE
                    FROM rule_versions child
                    JOIN closure c
                      ON child.tenant_id = %s
                     AND child.parent_rule_id = c.rule_id
                     AND child.parent_version = c.version
                    WHERE child.state IN ('SHADOW', 'ACTIVE')
                )
                SELECT rule_id, version, source_id, parent_rule_id, parent_version, is_root
                FROM closure
                ORDER BY rule_id ASC, version ASC
                """,
                (tenant_id, source_id, now_utc, tenant_id),
            )
        return cur.fetchall()

    @staticmethod
    def _build_closure_metadata(
        rows: list[dict[str, Any]],
        *,
        root_reason: str,
        root_review_id: str,
        reviewer_id: str,
    ) -> dict[tuple[str, int], tuple[str, str, str]]:
        """Map each (rule_id, version) in a discovered closure to (reason, review_id, reviewer_id)."""
        meta: dict[tuple[str, int], tuple[bool, str, str, str]] = {}
        for row in rows:
            key = (row["rule_id"], int(row["version"]))
            is_root = bool(row.get("is_root", False))
            if is_root:
                reason = root_reason
                review_id = root_review_id
            else:
                reason = "PARENT_RULE_QUARANTINED"
                p_id = row.get("parent_rule_id")
                p_ver = row.get("parent_version")
                review_id = bound_identifier(f"system:parent-drift:{p_id}:v{p_ver}", 128)
            existing = meta.get(key)
            if existing is None or (is_root and not existing[0]):
                meta[key] = (is_root, reason, review_id, reviewer_id)
        return {k: (reason, rev_id, revr_id) for k, (_, reason, rev_id, revr_id) in meta.items()}

    @staticmethod
    def _lock_source_pointers_asc(
        cur: Any, tenant_id: str, source_ids: set[str]
    ) -> dict[str, int | None]:
        """Acquire FOR UPDATE locks on source_pointers in strictly ascending source_id order."""
        locked: dict[str, int | None] = {}
        for sid in sorted(source_ids):
            cur.execute(
                """
                SELECT current_revision
                FROM source_pointers
                WHERE tenant_id = %s AND source_id = %s
                FOR UPDATE
                """,
                (tenant_id, sid),
            )
            prow = cur.fetchone()
            locked[sid] = None if prow is None else prow["current_revision"]
        return locked

    @staticmethod
    def _lock_and_quarantine_closure(
        cur: Any,
        tenant_id: str,
        metadata_by_key: dict[tuple[str, int], tuple[str, str, str]],
        *,
        now_utc: datetime,
    ) -> list[dict[str, Any]]:
        """Lock all candidate + descendant rule_versions in ONE strictly ascending pass and quarantine."""
        if not metadata_by_key:
            return []
        sorted_keys = sorted(metadata_by_key.keys())
        rule_ids = [r_id for r_id, _ in sorted_keys]
        versions = [r_ver for _, r_ver in sorted_keys]

        cur.execute(
            """
            SELECT rule_id, version, state
            FROM rule_versions
            WHERE tenant_id = %s
              AND (rule_id, version) IN (
                  SELECT u.rule_id, u.version
                  FROM UNNEST(%s::text[], %s::bigint[]) AS u(rule_id, version)
              )
              AND state IN ('SHADOW', 'ACTIVE')
            ORDER BY rule_id COLLATE "C" ASC, version ASC
            FOR UPDATE
            """,
            (tenant_id, rule_ids, versions),
        )
        locked_rows = cur.fetchall()

        quarantined: list[dict[str, Any]] = []
        for row in locked_rows:
            rule_id = row["rule_id"]
            version = int(row["version"])
            from_state = row["state"]
            reason, review_id, reviewer_id = metadata_by_key[(rule_id, version)]

            cur.execute(
                """
                UPDATE rule_versions
                SET state = 'QUARANTINED', updated_at = %s
                WHERE tenant_id = %s AND rule_id = %s AND version = %s
                """,
                (now_utc, tenant_id, rule_id, version),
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
            cur.execute(
                """
                INSERT INTO rule_transitions (
                    tenant_id, rule_id, version, transition_id,
                    from_state, to_state, review_id, reviewer_id,
                    reason, request_digest, created_at
                ) VALUES (%s, %s, %s, %s, %s, 'QUARANTINED', %s, %s, %s, %s, %s)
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
                    now_utc,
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
        return quarantined

    @staticmethod
    def _insert_pawl_certificate_in_tx(
        cur: Any, tenant_id: str, cert: PawlCertificateRecord
    ) -> None:
        if cert.tenant_id is not None and cert.tenant_id != tenant_id:
            raise ForbiddenError(
                "TENANT_MISMATCH",
                "Certificate tenant_id does not match target tenant",
                security_event=True,
            )
        mean_lift = (
            None
            if cert.mean_lift is None
            else _require_finite_float(
                cert.mean_lift, field_name="mean_lift", error_code="INVALID_PAWL_CERTIFICATE"
            )
        )
        lcb = (
            None
            if cert.lcb is None
            else _require_finite_float(
                cert.lcb, field_name="lcb", error_code="INVALID_PAWL_CERTIFICATE"
            )
        )
        ucb = (
            None
            if cert.ucb is None
            else _require_finite_float(
                cert.ucb, field_name="ucb", error_code="INVALID_PAWL_CERTIFICATE"
            )
        )
        alpha = _require_finite_float(
            cert.alpha, field_name="alpha", error_code="INVALID_PAWL_CERTIFICATE"
        )
        try:
            cur.execute(
                """
                INSERT INTO pawl_certificates (
                    tenant_id, certificate_id, experiment_id, subject_kind, subject_id,
                    subject_revision_digest, decision, diagnostic_code, sample_count,
                    resolved_prefix_seq, pending_count, unresolved_gaps, ineligible_count,
                    critical_regressions, mean_lift, lcb, ucb, alpha, error_scope,
                    method, retirement_recommended, issued_at
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s
                )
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
                    mean_lift,
                    lcb,
                    ucb,
                    alpha,
                    cert.error_scope,
                    str(cert.method),
                    bool(cert.retirement_recommended),
                    normalize_utc(cert.issued_at),
                ),
            )
        except Exception as exc:
            if not _is_pg_db_error(exc):
                raise
            raise _classify_pg_error(
                exc,
                conflict_code="CERTIFICATE_ALREADY_EXISTS",
                conflict_message=f"PAWL certificate {cert.certificate_id!r} already exists",
                validation_code="INVALID_PAWL_CERTIFICATE",
                validation_message=f"Invalid PAWL certificate {cert.certificate_id!r}",
            ) from exc

    @staticmethod
    def _insert_raw_trace_in_tx(cur: Any, trace: RawTraceRecord) -> None:
        try:
            cur.execute(
                """
                INSERT INTO raw_traces (
                    tenant_id, trace_record_id, run_id, workflow, tool,
                    input_shape_json, source_refs_json, observation_json,
                    result_status, independent_success, cost_minor, latency_ms,
                    retrieval_mode, occurred_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                    None if trace.independent_success is None else bool(trace.independent_success),
                    trace.cost_minor,
                    trace.latency_ms,
                    str(trace.retrieval_mode),
                    normalize_utc(trace.occurred_at),
                ),
            )
        except Exception as exc:
            if not _is_pg_db_error(exc):
                raise
            raise _classify_pg_error(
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
        valid_until_utc = normalize_utc(req.valid_until)
        metadata_json = canonical_json(req.metadata.model_dump(mode="python"))

        with self._write_tx() as (_, cur):
            # Step 1: Race-safe pointer creation (holds lock only on brand-new row)
            cur.execute(
                """
                INSERT INTO source_pointers (
                    tenant_id, source_id, current_revision, updated_at, updated_by
                ) VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, source_id) DO NOTHING
                """,
                (tenant_id, source_id, req.revision, now_utc, actor),
            )
            inserted_pointer = cur.rowcount == 1

            # Step 2: Discover candidate + descendant closure unlocked to find all involved sources
            involved_sources: set[str] = {source_id}
            if not inserted_pointer:
                pre_closure = self._discover_superseded_closure(
                    cur, tenant_id, source_id, req.revision
                )
                involved_sources.update(row["source_id"] for row in pre_closure)

            # Step 3: Lock all involved source_pointers in strictly ascending source_id order
            locked_ptrs = self._lock_source_pointers_asc(cur, tenant_id, involved_sources)
            current_rev = locked_ptrs.get(source_id)

            cur.execute(
                """
                SELECT *
                FROM source_revisions
                WHERE tenant_id = %s AND source_id = %s AND revision = %s
                """,
                (tenant_id, source_id, req.revision),
            )
            existing_rev = cur.fetchone()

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

            if not inserted_pointer:
                if current_rev is not None and req.revision <= current_rev:
                    raise ConflictError(
                        "NON_MONOTONIC_REVISION",
                        f"Source {source_id!r} revision {req.revision} must exceed current revision {current_rev}",
                    )
                cur.execute(
                    """
                    UPDATE source_pointers
                    SET current_revision = %s, updated_at = %s, updated_by = %s
                    WHERE tenant_id = %s AND source_id = %s
                    """,
                    (req.revision, now_utc, actor, tenant_id, source_id),
                )

            cur.execute(
                """
                INSERT INTO source_revisions (
                    tenant_id, source_id, revision, threshold_minor, valid_until,
                    metadata_json, payload_digest, created_by, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant_id,
                    source_id,
                    req.revision,
                    req.threshold_minor,
                    valid_until_utc,
                    metadata_json,
                    payload_digest,
                    actor,
                    now_utc,
                ),
            )

            # Step 4: Re-read authoritative closure under source_pointers lock, then lock ALL
            #         candidate + descendant rule_versions in ONE strictly ascending pass
            quarantined_rules: list[dict[str, Any]] = []
            if not inserted_pointer:
                closure_rows = self._discover_superseded_closure(
                    cur, tenant_id, source_id, req.revision
                )
                metadata_by_key = self._build_closure_metadata(
                    closure_rows,
                    root_reason="SOURCE_REVISION_SUPERSEDED",
                    root_review_id=bound_identifier(
                        f"system:source-drift:{source_id}:r{req.revision}", 128
                    ),
                    reviewer_id="system:drift",
                )
                quarantined_rules = self._lock_and_quarantine_closure(
                    cur, tenant_id, metadata_by_key, now_utc=now_utc
                )

            created_record = SourceRevisionRecord(
                tenant_id=tenant_id,
                source_id=source_id,
                revision=req.revision,
                threshold_minor=req.threshold_minor,
                valid_until=valid_until_utc,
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
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT sp.current_revision, sr.*
                FROM source_pointers sp
                JOIN source_revisions sr
                  ON sr.tenant_id = sp.tenant_id
                 AND sr.source_id = sp.source_id
                 AND sr.revision = sp.current_revision
                WHERE sp.tenant_id = %s AND sp.source_id = %s
                """,
                (tenant_id, source_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return row["current_revision"], self._row_to_source_revision(row)

    def get_source_revision(
        self, tenant_id: str, source_id: str, revision: int
    ) -> SourceRevisionRecord | None:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM source_revisions
                WHERE tenant_id = %s AND source_id = %s AND revision = %s
                """,
                (tenant_id, source_id, revision),
            )
            row = cur.fetchone()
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

        with self._write_tx() as (_, cur):
            # Unlocked peek to discover immutable ancestor chain (rule_keys + source_ids) before locking
            ancestor_keys: list[tuple[str, int]] = []
            ancestor_source_ids: set[str] = set()
            if rule_input.parent_rule_id is not None:
                assert rule_input.parent_version is not None
                visited_peek: set[tuple[str, int]] = {(rule_id, version)}
                cur_pid: str | None = rule_input.parent_rule_id
                cur_pver: int | None = rule_input.parent_version
                depth = 0
                while cur_pid is not None:
                    assert cur_pver is not None
                    if depth >= 64 or (cur_pid, cur_pver) in visited_peek:
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            "Ancestor rule chain is cyclic or exceeds maximum depth",
                        )
                    visited_peek.add((cur_pid, cur_pver))
                    cur.execute(
                        """
                        SELECT source_id, parent_rule_id, parent_version
                        FROM rule_versions
                        WHERE tenant_id = %s AND rule_id = %s AND version = %s
                        """,
                        (tenant_id, cur_pid, cur_pver),
                    )
                    anc_peek = cur.fetchone()
                    if anc_peek is None:
                        if depth == 0:
                            raise NotFoundError(
                                "PARENT_RULE_NOT_FOUND",
                                f"Parent rule {cur_pid!r} v{cur_pver} not found",
                            )
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Ancestor rule {cur_pid!r} v{cur_pver} does not exist",
                        )
                    ancestor_keys.append((cur_pid, cur_pver))
                    ancestor_source_ids.add(anc_peek["source_id"])
                    cur_pid = anc_peek.get("parent_rule_id")
                    cur_pver = anc_peek.get("parent_version")
                    depth += 1

            # Step 1: Lock all involved source_pointers in strictly ascending source_id order
            source_ids = sorted({rule_input.source_id, *ancestor_source_ids})
            locked_ptrs: dict[str, int | None] = {}
            for sid in source_ids:
                cur.execute(
                    """
                    SELECT current_revision
                    FROM source_pointers
                    WHERE tenant_id = %s AND source_id = %s
                    FOR UPDATE
                    """,
                    (tenant_id, sid),
                )
                prow = cur.fetchone()
                locked_ptrs[sid] = None if prow is None else prow["current_revision"]

            # Step 2: Lock all ancestor rule_versions strictly AFTER source_pointers, ascending by (rule_id, version)
            locked_ancestors: dict[tuple[str, int], dict[str, Any] | None] = {}
            for anc_rid, anc_ver in sorted(set(ancestor_keys)):
                cur.execute(
                    """
                    SELECT *
                    FROM rule_versions
                    WHERE tenant_id = %s AND rule_id = %s AND version = %s
                    FOR UPDATE
                    """,
                    (tenant_id, anc_rid, anc_ver),
                )
                locked_ancestors[(anc_rid, anc_ver)] = cur.fetchone()

            parent_record: RuleVersionRecord | None = None
            parent_source_rev: SourceRevisionRecord | None = None
            if rule_input.parent_rule_id is not None:
                assert rule_input.parent_version is not None
                for depth, (anc_rid, anc_ver) in enumerate(ancestor_keys):
                    anc_row = locked_ancestors.get((anc_rid, anc_ver))
                    if anc_row is None:
                        if depth == 0:
                            raise NotFoundError(
                                "PARENT_RULE_NOT_FOUND",
                                f"Parent rule {anc_rid!r} v{anc_ver} not found",
                            )
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Ancestor rule {anc_rid!r} v{anc_ver} does not exist",
                        )
                    anc_record = self._row_to_rule_version(anc_row)
                    if anc_record.state not in (RuleState.SHADOW, RuleState.ACTIVE):
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Parent rule {anc_record.rule_id!r} v{anc_record.version} is {anc_record.state.value}",
                        )
                    anc_current_rev = locked_ptrs.get(anc_record.source_id)
                    cur.execute(
                        """
                        SELECT *
                        FROM source_revisions
                        WHERE tenant_id = %s AND source_id = %s AND revision = %s
                        """,
                        (tenant_id, anc_record.source_id, anc_record.source_revision),
                    )
                    anc_sr_row = cur.fetchone()
                    if anc_current_rev is None or anc_sr_row is None:
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            "Parent rule source revision is missing",
                        )
                    anc_source_rev = self._row_to_source_revision(anc_sr_row)
                    if (
                        anc_record.source_revision != anc_current_rev
                        or anc_source_rev.valid_until <= now_utc
                    ):
                        raise ConflictError(
                            "PARENT_RULE_UNAVAILABLE",
                            f"Ancestor rule {anc_record.rule_id!r} v{anc_record.version} source is stale or expired",
                        )
                    if depth == 0:
                        parent_record = anc_record
                        parent_source_rev = anc_source_rev

            current_rev = locked_ptrs.get(rule_input.source_id)
            cur.execute(
                """
                SELECT *
                FROM source_revisions
                WHERE tenant_id = %s AND source_id = %s AND revision = %s
                """,
                (tenant_id, rule_input.source_id, rule_input.source_revision),
            )
            sr_row = cur.fetchone()
            if current_rev is None or sr_row is None:
                raise NotFoundError(
                    "SOURCE_NOT_FOUND",
                    f"Source {rule_input.source_id!r} revision {rule_input.source_revision} not found",
                )

            source_rev = self._row_to_source_revision(sr_row)
            if rule_input.source_revision != current_rev:
                raise ConflictError(
                    "STALE_SOURCE",
                    f"Source revision {rule_input.source_revision} is superseded by revision {current_rev}",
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

            cur.execute(
                """
                SELECT *
                FROM rule_versions
                WHERE tenant_id = %s AND rule_id = %s AND version = %s
                """,
                (tenant_id, rule_id, version),
            )
            existing_row = cur.fetchone()
            if existing_row is not None:
                existing_record = self._row_to_rule_version(existing_row)
                if existing_record.compiled_digest == compiled_digest:
                    return existing_record, False
                raise ConflictError(
                    "VERSION_PAYLOAD_MISMATCH",
                    f"Rule {rule_id!r} version {version} already exists with a different compiled digest",
                )

            cur.execute(
                """
                INSERT INTO rule_versions (
                    tenant_id, rule_id, version, source_id, source_revision,
                    tool, currency, operator, action, scope_path,
                    parent_rule_id, parent_version, applicability_json,
                    compiled_json, compiled_digest, state, was_activated,
                    created_by, created_at, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, 'SHADOW', FALSE,
                    %s, %s, %s
                )
                ON CONFLICT (tenant_id, rule_id, version) DO NOTHING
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
                    now_utc,
                    now_utc,
                ),
            )
            if cur.rowcount == 0:
                cur.execute(
                    """
                    SELECT *
                    FROM rule_versions
                    WHERE tenant_id = %s AND rule_id = %s AND version = %s
                    """,
                    (tenant_id, rule_id, version),
                )
                raced_row = cur.fetchone()
                assert raced_row is not None
                raced_record = self._row_to_rule_version(raced_row)
                if raced_record.compiled_digest == compiled_digest:
                    return raced_record, False
                raise ConflictError(
                    "VERSION_PAYLOAD_MISMATCH",
                    f"Rule {rule_id!r} version {version} already exists with a different compiled digest",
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
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM rule_versions
                WHERE tenant_id = %s AND rule_id = %s AND version = %s
                """,
                (tenant_id, rule_id, version),
            )
            row = cur.fetchone()
            return None if row is None else self._row_to_rule_version(row)

    def list_rule_transitions(
        self, tenant_id: str, rule_id: str, version: int
    ) -> list[TransitionRecord]:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM rule_transitions
                WHERE tenant_id = %s AND rule_id = %s AND version = %s
                ORDER BY created_at ASC, transition_id ASC
                """,
                (tenant_id, rule_id, version),
            )
            return [self._row_to_transition(row) for row in cur.fetchall()]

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
        expected_state = RuleState(req.expected_state)
        target_state = RuleState(req.target_state)

        try:
            with self._write_tx() as (_, cur):
                # Step 1: Fast-path idempotency check on (tenant_id, rule_id, version, transition_id)
                cur.execute(
                    """
                    SELECT *
                    FROM rule_transitions
                    WHERE tenant_id = %s AND rule_id = %s AND version = %s AND transition_id = %s
                    """,
                    (tenant_id, rule_id, version, transition_id),
                )
                existing_tx = cur.fetchone()
                if existing_tx is not None:
                    if existing_tx["request_digest"] == request_digest:
                        cur.execute(
                            """
                            SELECT *
                            FROM rule_versions
                            WHERE tenant_id = %s AND rule_id = %s AND version = %s
                            """,
                            (tenant_id, rule_id, version),
                        )
                        cur_rule = cur.fetchone()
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

                # Step 2: Unlocked peek to discover immutable source/parent/author before locking
                cur.execute(
                    """
                    SELECT source_id, parent_rule_id, parent_version, created_by
                    FROM rule_versions
                    WHERE tenant_id = %s AND rule_id = %s AND version = %s
                    """,
                    (tenant_id, rule_id, version),
                )
                cand_peek = cur.fetchone()
                if cand_peek is None:
                    raise NotFoundError(
                        "RULE_NOT_FOUND",
                        f"Rule {rule_id!r} version {version} not found",
                    )

                # Step 3: Separation of duties -> rollback tx first, then independent audit commit
                if reviewer_id == cand_peek["created_by"]:
                    raise _SelfApprovalRollback()

                parent_rule_id: str | None = cand_peek["parent_rule_id"]
                parent_version: int | None = cand_peek["parent_version"]
                ancestor_keys: list[tuple[str, int]] = []
                ancestor_source_ids: set[str] = set()
                ancestor_chain_broken = False
                if parent_rule_id is not None and parent_version is not None:
                    visited_peek: set[tuple[str, int]] = {(rule_id, version)}
                    cur_pid: str | None = parent_rule_id
                    cur_pver: int | None = parent_version
                    depth = 0
                    while cur_pid is not None and cur_pver is not None:
                        if depth >= 64 or (cur_pid, cur_pver) in visited_peek:
                            ancestor_chain_broken = True
                            break
                        visited_peek.add((cur_pid, cur_pver))
                        cur.execute(
                            """
                            SELECT source_id, parent_rule_id, parent_version
                            FROM rule_versions
                            WHERE tenant_id = %s AND rule_id = %s AND version = %s
                            """,
                            (tenant_id, cur_pid, cur_pver),
                        )
                        p_peek = cur.fetchone()
                        if p_peek is None:
                            ancestor_chain_broken = True
                            break
                        ancestor_keys.append((cur_pid, cur_pver))
                        ancestor_source_ids.add(p_peek["source_id"])
                        cur_pid = p_peek.get("parent_rule_id")
                        cur_pver = p_peek.get("parent_version")
                        depth += 1

                # Step 4: Deterministic global lock ordering:
                # 4a) source_pointers ascending by source_id
                source_ids = sorted({cand_peek["source_id"], *ancestor_source_ids})
                locked_ptrs: dict[str, int | None] = {}
                for sid in source_ids:
                    cur.execute(
                        """
                        SELECT current_revision
                        FROM source_pointers
                        WHERE tenant_id = %s AND source_id = %s
                        FOR UPDATE
                        """,
                        (tenant_id, sid),
                    )
                    prow = cur.fetchone()
                    locked_ptrs[sid] = None if prow is None else prow["current_revision"]

                # 4b) rule_versions ascending by (rule_id, version)
                rule_keys: list[tuple[str, int]] = sorted({(rule_id, version), *ancestor_keys})
                locked_rules: dict[tuple[str, int], dict[str, Any] | None] = {}
                for r_id, r_ver in rule_keys:
                    cur.execute(
                        """
                        SELECT *
                        FROM rule_versions
                        WHERE tenant_id = %s AND rule_id = %s AND version = %s
                        FOR UPDATE
                        """,
                        (tenant_id, r_id, r_ver),
                    )
                    locked_rules[(r_id, r_ver)] = cur.fetchone()

                # Re-check idempotency after acquiring rule_versions lock
                cur.execute(
                    """
                    SELECT *
                    FROM rule_transitions
                    WHERE tenant_id = %s AND rule_id = %s AND version = %s AND transition_id = %s
                    """,
                    (tenant_id, rule_id, version, transition_id),
                )
                existing_tx_locked = cur.fetchone()
                if existing_tx_locked is not None:
                    if existing_tx_locked["request_digest"] == request_digest:
                        locked_cand = locked_rules[(rule_id, version)]
                        assert locked_cand is not None
                        return (
                            self._row_to_rule_version(locked_cand),
                            self._row_to_transition(existing_tx_locked),
                            False,
                        )
                    raise ConflictError(
                        "TRANSITION_KEY_REUSE",
                        f"Transition {transition_id!r} was already used with a different request digest",
                    )

                cand_row = locked_rules[(rule_id, version)]
                if cand_row is None:
                    raise NotFoundError(
                        "RULE_NOT_FOUND",
                        f"Rule {rule_id!r} version {version} not found",
                    )
                candidate = self._row_to_rule_version(cand_row)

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
                    cand_current_rev = locked_ptrs.get(candidate.source_id)
                    cur.execute(
                        """
                        SELECT *
                        FROM source_revisions
                        WHERE tenant_id = %s AND source_id = %s AND revision = %s
                        """,
                        (tenant_id, candidate.source_id, candidate.source_revision),
                    )
                    sr_row = cur.fetchone()
                    if cand_current_rev is None or sr_row is None:
                        raise ConflictError(
                            "STALE_SOURCE",
                            f"Source {candidate.source_id!r} revision {candidate.source_revision} is unavailable",
                        )
                    source_rev = self._row_to_source_revision(sr_row)
                    if (
                        candidate.source_revision != cand_current_rev
                        or source_rev.valid_until <= now_utc
                    ):
                        raise ConflictError(
                            "STALE_SOURCE",
                            f"Source {candidate.source_id!r} revision {candidate.source_revision} is stale or expired",
                        )

                    cur.execute(
                        """
                        SELECT version
                        FROM rule_versions
                        WHERE tenant_id = %s
                          AND rule_id = %s
                          AND state = 'ACTIVE'
                          AND version != %s
                        LIMIT 1
                        """,
                        (tenant_id, rule_id, version),
                    )
                    other_active = cur.fetchone()
                    if other_active is not None:
                        raise ConflictError(
                            "ACTIVE_VERSION_EXISTS",
                            f"Rule {rule_id!r} already has ACTIVE version {other_active['version']}",
                        )

                    if candidate.parent_rule_id is not None:
                        assert candidate.parent_version is not None
                        if ancestor_chain_broken or not ancestor_keys:
                            raise ConflictError(
                                "PARENT_RULE_UNAVAILABLE",
                                "Parent rule version does not exist or ancestor chain is broken",
                            )
                        parent_record: RuleVersionRecord | None = None
                        parent_source_rev: SourceRevisionRecord | None = None
                        for depth, (anc_rid, anc_ver) in enumerate(ancestor_keys):
                            anc_row = locked_rules.get((anc_rid, anc_ver))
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
                            p_current_rev = locked_ptrs.get(anc_record.source_id)
                            cur.execute(
                                """
                                SELECT *
                                FROM source_revisions
                                WHERE tenant_id = %s AND source_id = %s AND revision = %s
                                """,
                                (tenant_id, anc_record.source_id, anc_record.source_revision),
                            )
                            p_sr = cur.fetchone()
                            if p_current_rev is None or p_sr is None:
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    "Parent rule source revision is missing",
                                )
                            anc_source_rev = self._row_to_source_revision(p_sr)
                            if (
                                anc_record.source_revision != p_current_rev
                                or anc_source_rev.valid_until <= now_utc
                            ):
                                raise ConflictError(
                                    "PARENT_RULE_UNAVAILABLE",
                                    "Parent rule source is stale or expired",
                                )
                            if depth == 0:
                                parent_record = anc_record
                                parent_source_rev = anc_source_rev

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
                    cur.execute(
                        """
                        SELECT 1
                        FROM mem_pairs p
                        JOIN eval_cohorts c
                          ON c.tenant_id = p.tenant_id
                         AND c.cohort_id = p.cohort_id
                        WHERE c.tenant_id = %s
                          AND c.rule_id = %s
                          AND c.candidate_version = %s
                          AND p.split IN ('EVAL', 'HOLDOUT')
                          AND p.critical_regression = TRUE
                        LIMIT 1
                        """,
                        (tenant_id, rule_id, version),
                    )
                    if cur.fetchone() is not None:
                        raise ConflictError(
                            "CRITICAL_REGRESSION_BLOCKED",
                            f"Rule {rule_id!r} v{version} has critical regression(s) recorded on EVAL/HOLDOUT pairs",
                        )

                    # Opt-in PAWL retirement gate (diagnostic-only by default)
                    if enforce_pawl_retirement_gate:
                        cur.execute(
                            """
                            SELECT 1
                            FROM pawl_certificates
                            WHERE tenant_id = %s
                              AND subject_kind = 'RULE'
                              AND subject_id = %s
                              AND decision = 'CERTIFIED_RETIRE'
                            LIMIT 1
                            """,
                            (tenant_id, f"{rule_id}:v{version}"),
                        )
                        if cur.fetchone() is not None:
                            raise ConflictError(
                                "CERTIFIED_RETIREMENT_OVERRIDE",
                                f"Rule {rule_id!r} v{version} has a CERTIFIED_RETIRE PAWL certificate",
                            )

                # Step 7: Update state + activation marker and append ledger entry
                new_was_activated = bool(
                    candidate.was_activated or (target_state == RuleState.ACTIVE)
                )
                try:
                    cur.execute(
                        """
                        UPDATE rule_versions
                        SET state = %s, was_activated = %s, updated_at = %s
                        WHERE tenant_id = %s AND rule_id = %s AND version = %s
                        """,
                        (
                            target_state.value,
                            new_was_activated,
                            now_utc,
                            tenant_id,
                            rule_id,
                            version,
                        ),
                    )
                except Exception as exc:
                    if not _is_pg_db_error(exc):
                        raise
                    raise _classify_pg_error(
                        exc,
                        conflict_code="ACTIVE_VERSION_EXISTS",
                        conflict_message=f"Rule {rule_id!r} already has an ACTIVE version",
                        validation_code="INVALID_TRANSITION",
                        validation_message=f"Invalid rule state transition for {rule_id!r} v{version}",
                        constraint_conflicts={
                            "uq_rule_versions_single_active": (
                                "ACTIVE_VERSION_EXISTS",
                                f"Rule {rule_id!r} already has an ACTIVE version",
                            ),
                        },
                    ) from exc

                try:
                    cur.execute(
                        """
                        INSERT INTO rule_transitions (
                            tenant_id, rule_id, version, transition_id,
                            from_state, to_state, review_id, reviewer_id,
                            reason, request_digest, created_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                            now_utc,
                        ),
                    )
                except Exception as exc:
                    if not _is_pg_db_error(exc):
                        raise
                    raise _classify_pg_error(
                        exc,
                        conflict_code="TRANSITION_KEY_REUSE",
                        conflict_message=f"Transition {transition_id!r} already exists",
                        validation_code="INVALID_TRANSITION",
                        validation_message=f"Invalid transition record {transition_id!r}",
                    ) from exc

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
        cur: Any,
        tenant_id: str,
        rule: RuleVersionRecord,
        own_valid_until: datetime,
    ) -> tuple[datetime, bool]:
        """Walk explicit parent_rule_id/parent_version chain inside the active read snapshot."""
        if rule.parent_rule_id is None or rule.parent_version is None:
            return own_valid_until, False

        cur.execute(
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
                WHERE rv.tenant_id = %s
                  AND rv.rule_id = %s
                  AND rv.version = %s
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
                  ON p.tenant_id = %s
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
        )
        rows = cur.fetchall()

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
        with self._read_snapshot() as (_, cur):
            cur.execute(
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
                WHERE rv.tenant_id = %s
                  AND rv.rule_id = %s
                  AND rv.state = 'ACTIVE'
                LIMIT 1
                """,
                (tenant_id, rule_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            rule = self._row_to_rule_version(row)
            source_rev = self._row_to_source_revision(row, prefix="sr_")
            effective_valid_until, ancestor_stale = self._resolve_ancestor_freshness_in_tx(
                cur, tenant_id, rule, source_rev.valid_until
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
        with self._read_snapshot() as (_, cur):
            cur.execute(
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
                WHERE rv.tenant_id = %s
                  AND rv.tool = %s
                  AND rv.currency = %s
                  AND (rv.state = 'ACTIVE' OR (rv.state = 'QUARANTINED' AND rv.was_activated = TRUE))
                ORDER BY rv.rule_id ASC, rv.version ASC
                """,
                (tenant_id, tool, currency),
            )
            candidates: list[ScopedRoutingCandidate] = []
            for row in cur.fetchall():
                rule = self._row_to_rule_version(row)
                source_rev = self._row_to_source_revision(row, prefix="sr_")
                effective_valid_until, ancestor_stale = self._resolve_ancestor_freshness_in_tx(
                    cur, tenant_id, rule, source_rev.valid_until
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
        now_utc = normalize_utc(now)
        occurred_utc = normalize_utc(event.occurred_at)
        data_json = canonical_json(event.data)

        with self._write_tx() as (_, cur):
            try:
                cur.execute(
                    """
                    INSERT INTO event_inbox (
                        tenant_id, producer, event_id, v, stream_id, seq, run_id,
                        occurred_at, event_type, trace_id, data_json, canonical_digest, received_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                        occurred_utc,
                        event.type,
                        event.trace_id,
                        data_json,
                        canonical_digest,
                        now_utc,
                    ),
                )
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
                    exc,
                    conflict_code="EVENT_KEY_COLLISION",
                    conflict_message=f"Event {event.event_id!r} conflicts with an existing event",
                    validation_code="INVALID_EVENT",
                    validation_message=f"Invalid event {event.event_id!r}",
                    constraint_conflicts={
                        "event_inbox_pkey": (
                            "EVENT_KEY_COLLISION",
                            f"Event {event.event_id!r} already exists with a different payload",
                        ),
                        "event_id": (
                            "EVENT_KEY_COLLISION",
                            f"Event {event.event_id!r} already exists with a different payload",
                        ),
                        "stream_id": (
                            "SEQUENCE_CONFLICT",
                            f"Sequence {event.seq} on stream {event.stream_id!r} already exists for another event_id",
                        ),
                        "seq": (
                            "SEQUENCE_CONFLICT",
                            f"Sequence {event.seq} on stream {event.stream_id!r} already exists for another event_id",
                        ),
                    },
                ) from exc

            if cur.rowcount == 1:
                if trace_record is not None:
                    if trace_record.tenant_id != event.tenant_id:
                        raise ForbiddenError(
                            "TENANT_MISMATCH",
                            "Trace tenant_id does not match event tenant_id",
                            security_event=True,
                        )
                    self._insert_raw_trace_in_tx(cur, trace_record)
                return EventIngestResult(status="ACCEPTED", event_id=event.event_id)

            # Conflict: distinguish duplicate/collision on event_id vs sequence conflict
            cur.execute(
                """
                SELECT canonical_digest
                FROM event_inbox
                WHERE tenant_id = %s AND producer = %s AND event_id = %s
                """,
                (event.tenant_id, event.producer, event.event_id),
            )
            existing = cur.fetchone()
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
        with self._write_tx() as (_, cur):
            cur.execute(
                """
                INSERT INTO security_rejections (
                    rejection_id, auth_tenant_id, auth_subject, reason_code,
                    endpoint, occurred_at, sanitized_context_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    rejection.rejection_id,
                    rejection.auth_tenant_id,
                    rejection.auth_subject,
                    rejection.reason_code,
                    rejection.endpoint,
                    normalize_utc(rejection.occurred_at),
                    canonical_json(rejection.sanitized_context),
                ),
            )

    def list_security_rejections(
        self, tenant_id: str, limit: int = 100
    ) -> list[SecurityRejectionRecord]:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM security_rejections
                WHERE auth_tenant_id = %s
                ORDER BY occurred_at DESC, rejection_id DESC
                LIMIT %s
                """,
                (tenant_id, limit),
            )
            return [self._row_to_security_rejection(row) for row in cur.fetchall()]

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
        decision_threshold = _require_finite_float(
            cohort.get("decision_threshold", 0.05),
            field_name="decision_threshold",
            error_code="INVALID_COHORT",
        )

        with self._write_tx() as (_, cur):
            try:
                cur.execute(
                    """
                    INSERT INTO eval_cohorts (
                        tenant_id, cohort_id, rule_id, candidate_version, use_case,
                        model_revision, tool_set_json, source_id, source_revision,
                        target_population, sample_count, decision_threshold, min_pairs,
                        status, summary_json, created_by, created_at, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s
                    )
                    RETURNING *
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
                        decision_threshold,
                        cohort.get("min_pairs", 20),
                        status,
                        None if summary is None else canonical_json(summary),
                        cohort.get("created_by", "system"),
                        created_at,
                        updated_at,
                    ),
                )
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
                    exc,
                    conflict_code="COHORT_ALREADY_EXISTS",
                    conflict_message=f"Cohort {cohort_id!r} already exists",
                    validation_code="INVALID_COHORT",
                    validation_message=f"Invalid cohort {cohort_id!r}",
                ) from exc

            row = cur.fetchone()
            assert row is not None
            return self._row_to_cohort(row)

    def get_cohort(self, tenant_id: str, cohort_id: str) -> dict[str, Any] | None:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                "SELECT * FROM eval_cohorts WHERE tenant_id = %s AND cohort_id = %s",
                (tenant_id, cohort_id),
            )
            row = cur.fetchone()
            return None if row is None else self._row_to_cohort(row)

    def add_pairs(
        self,
        tenant_id: str,
        cohort_id: str,
        pairs: list[PairRecordInput],
        now: datetime,
    ) -> int:
        now_utc = normalize_utc(now)
        with self._write_tx() as (_, cur):
            cur.execute(
                """
                SELECT status
                FROM eval_cohorts
                WHERE tenant_id = %s AND cohort_id = %s
                FOR UPDATE
                """,
                (tenant_id, cohort_id),
            )
            coh_row = cur.fetchone()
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
                    cur.execute(
                        """
                        INSERT INTO mem_pairs (
                            tenant_id, cohort_id, pair_id, case_id, split, split_group,
                            branch_order, inputs_equivalent, with_advice_correct,
                            without_advice_correct, critical_regression, exclusion_reason,
                            extra_reviews, cost_delta_minor, latency_delta_ms, oracle_type,
                            recorded_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s,
                            %s
                        )
                        """,
                        (
                            tenant_id,
                            cohort_id,
                            pair.pair_id,
                            pair.case_id,
                            str(pair.split),
                            pair.split_group,
                            str(pair.branch_order),
                            bool(pair.inputs_equivalent),
                            (
                                None
                                if pair.with_advice_correct is None
                                else bool(pair.with_advice_correct)
                            ),
                            (
                                None
                                if pair.without_advice_correct is None
                                else bool(pair.without_advice_correct)
                            ),
                            bool(pair.critical_regression),
                            pair.exclusion_reason,
                            pair.extra_reviews,
                            pair.cost_delta_minor,
                            pair.latency_delta_ms,
                            str(pair.oracle_type),
                            now_utc,
                        ),
                    )
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
                    exc,
                    conflict_code="PAIR_ALREADY_EXISTS",
                    conflict_message=f"Duplicate pair_id in cohort {cohort_id!r}",
                    validation_code="INVALID_PAIR_RECORD",
                    validation_message=f"Invalid pair record for cohort {cohort_id!r}",
                    constraint_conflicts={
                        "uq_mem_pairs_cohort_case": (
                            "DUPLICATE_CASE_ID",
                            f"Duplicate case_id in cohort {cohort_id!r}",
                        ),
                        "case_id": (
                            "DUPLICATE_CASE_ID",
                            f"Duplicate case_id in cohort {cohort_id!r}",
                        ),
                        "mem_pairs_pkey": (
                            "PAIR_ALREADY_EXISTS",
                            f"Duplicate pair_id in cohort {cohort_id!r}",
                        ),
                        "pair_id": (
                            "PAIR_ALREADY_EXISTS",
                            f"Duplicate pair_id in cohort {cohort_id!r}",
                        ),
                    },
                ) from exc

            return len(pairs)

    def finalize_cohort_atomic(
        self, tenant_id: str, cohort_id: str, now: datetime
    ) -> WorkerJobRecord:
        now_utc = normalize_utc(now)
        job_id = f"job-{uuid.uuid4().hex}"
        payload = {"cohort_id": cohort_id}

        with self._write_tx() as (_, cur):
            cur.execute(
                """
                SELECT status, sample_count
                FROM eval_cohorts
                WHERE tenant_id = %s AND cohort_id = %s
                FOR UPDATE
                """,
                (tenant_id, cohort_id),
            )
            coh_row = cur.fetchone()
            if coh_row is None:
                raise NotFoundError("COHORT_NOT_FOUND", f"Cohort {cohort_id!r} not found")
            if coh_row["status"] != "FROZEN":
                raise ConflictError(
                    "COHORT_SEALED",
                    f"Cohort {cohort_id!r} cannot be finalized from status {coh_row['status']}",
                )

            expected_count = int(coh_row["sample_count"])
            cur.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM mem_pairs
                WHERE tenant_id = %s
                  AND cohort_id = %s
                  AND split IN ('EVAL', 'HOLDOUT')
                """,
                (tenant_id, cohort_id),
            )
            cnt_row = cur.fetchone()
            submitted_count = int(cnt_row["cnt"]) if cnt_row is not None else 0
            if submitted_count != expected_count:
                raise ConflictError(
                    "COHORT_SAMPLE_COUNT_MISMATCH",
                    (
                        f"Cohort {cohort_id!r} requires exactly {expected_count} EVAL/HOLDOUT "
                        f"cases before finalization, found {submitted_count}"
                    ),
                )

            cur.execute(
                """
                UPDATE eval_cohorts
                SET status = 'SEALED', updated_at = %s
                WHERE tenant_id = %s AND cohort_id = %s AND status = 'FROZEN'
                """,
                (now_utc, tenant_id, cohort_id),
            )
            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    INSERT INTO worker_jobs (
                        job_id, tenant_id, job_type, payload_json, status,
                        attempts, max_attempts, lease_token, lease_expires_at,
                        available_at, last_error, result_json, created_at, updated_at
                    ) VALUES (
                        %s, %s, 'EVAL_COHORT', %s, 'PENDING', 0, 10, NULL, NULL,
                        clock_timestamp(), NULL, NULL, clock_timestamp(), clock_timestamp()
                    )
                    RETURNING available_at, created_at, updated_at
                    """,
                    (job_id, tenant_id, canonical_json(payload)),
                )
                ret = cur.fetchone()
                available_at = normalize_utc(ret["available_at"]) if ret is not None else now_utc
                created_at = normalize_utc(ret["created_at"]) if ret is not None else now_utc
                updated_at = normalize_utc(ret["updated_at"]) if ret is not None else now_utc
            else:
                cur.execute(
                    """
                    INSERT INTO worker_jobs (
                        job_id, tenant_id, job_type, payload_json, status,
                        attempts, max_attempts, lease_token, lease_expires_at,
                        available_at, last_error, result_json, created_at, updated_at
                    ) VALUES (%s, %s, 'EVAL_COHORT', %s, 'PENDING', 0, 10, NULL, NULL, %s, NULL, NULL, %s, %s)
                    """,
                    (job_id, tenant_id, canonical_json(payload), now_utc, now_utc, now_utc),
                )
                available_at = now_utc
                created_at = now_utc
                updated_at = now_utc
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
                available_at=available_at,
                last_error=None,
                result=None,
                created_at=created_at,
                updated_at=updated_at,
            )

    def list_pairs(self, tenant_id: str, cohort_id: str) -> list[dict[str, Any]]:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM mem_pairs
                WHERE tenant_id = %s AND cohort_id = %s
                ORDER BY recorded_at ASC, pair_id ASC
                """,
                (tenant_id, cohort_id),
            )
            return [self._row_to_pair(row) for row in cur.fetchall()]

    def list_pairs_for_rule(
        self, tenant_id: str, rule_id: str, version: int
    ) -> list[dict[str, Any]]:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT p.*
                FROM mem_pairs p
                JOIN eval_cohorts c
                  ON c.tenant_id = p.tenant_id
                 AND c.cohort_id = p.cohort_id
                WHERE c.tenant_id = %s
                  AND c.rule_id = %s
                  AND c.candidate_version = %s
                ORDER BY p.cohort_id ASC, p.recorded_at ASC, p.pair_id ASC
                """,
                (tenant_id, rule_id, version),
            )
            return [self._row_to_pair(row) for row in cur.fetchall()]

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
        q_min = _require_finite_float(
            exp.q_min, field_name="q_min", error_code="INVALID_PAWL_EXPERIMENT"
        )
        scale_bound = _require_finite_float(
            exp.scale_bound, field_name="scale_bound", error_code="INVALID_PAWL_EXPERIMENT"
        )
        alpha = _require_finite_float(
            exp.alpha, field_name="alpha", error_code="INVALID_PAWL_EXPERIMENT"
        )
        with self._write_tx() as (_, cur):
            try:
                cur.execute(
                    """
                    INSERT INTO pawl_experiments (
                        tenant_id, experiment_id, subject_kind, subject_id,
                        subject_revision_digest, mode, evaluator_version, assignment_policy,
                        q_min, scale_bound, alpha, error_scope, min_samples,
                        authorized, created_by, created_at
                    ) VALUES (
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s
                    )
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
                        q_min,
                        scale_bound,
                        alpha,
                        exp.error_scope,
                        exp.min_samples,
                        bool(exp.authorized),
                        exp.created_by,
                        normalize_utc(exp.created_at),
                    ),
                )
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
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
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM pawl_experiments
                WHERE tenant_id = %s AND experiment_id = %s
                """,
                (tenant_id, experiment_id),
            )
            row = cur.fetchone()
            return None if row is None else self._row_to_pawl_experiment(row)

    def record_pawl_assignment(
        self, tenant_id: str, experiment_id: str, trial: dict[str, Any]
    ) -> dict[str, Any]:
        assigned_at = normalize_utc(trial["assigned_at"])
        reward = trial.get("reward")
        outcome_recorded = bool(trial.get("outcome_recorded", reward is not None))
        recorded_at = trial.get("recorded_at")
        outcome_matured_at = trial.get("outcome_matured_at")
        recorded_at_utc = None if recorded_at is None else normalize_utc(recorded_at)
        matured_at_utc = None if outcome_matured_at is None else normalize_utc(outcome_matured_at)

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

        with self._write_tx() as (_, cur):
            cur.execute(
                "SELECT 1 FROM pawl_experiments WHERE tenant_id = %s AND experiment_id = %s",
                (tenant_id, experiment_id),
            )
            if cur.fetchone() is None:
                raise NotFoundError(
                    "EXPERIMENT_NOT_FOUND",
                    f"PAWL experiment {experiment_id!r} not found",
                )
            try:
                cur.execute(
                    """
                    INSERT INTO pawl_trials (
                        tenant_id, experiment_id, assignment_seq, trial_id, eligible,
                        withholding_prob, withheld, baseline_score, assigned_at,
                        outcome_recorded, reward, critical_regression, outcome_delay_s,
                        recorded_at, outcome_matured_at
                    ) VALUES (
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s
                    )
                    RETURNING *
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
                        assigned_at,
                        outcome_recorded,
                        reward_val,
                        bool(trial.get("critical_regression", False)),
                        outcome_delay_s,
                        recorded_at_utc,
                        matured_at_utc,
                    ),
                )
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
                    exc,
                    conflict_code="TRIAL_CONFLICT",
                    conflict_message=(
                        f"Trial assignment_seq={trial['assignment_seq']} or "
                        f"trial_id={trial['trial_id']!r} already exists"
                    ),
                    validation_code="INVALID_PAWL_TRIAL",
                    validation_message=f"Invalid PAWL trial for experiment {experiment_id!r}",
                ) from exc

            row = cur.fetchone()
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
        recorded_utc = normalize_utc(recorded_at)
        matured_utc = normalize_utc(outcome_matured_at)

        with self._write_tx() as (_, cur):
            cur.execute(
                "SELECT 1 FROM pawl_experiments WHERE tenant_id = %s AND experiment_id = %s",
                (tenant_id, experiment_id),
            )
            if cur.fetchone() is None:
                raise NotFoundError(
                    "EXPERIMENT_NOT_FOUND",
                    f"PAWL experiment {experiment_id!r} not found",
                )
            cur.execute(
                """
                SELECT outcome_recorded
                FROM pawl_trials
                WHERE tenant_id = %s AND experiment_id = %s AND assignment_seq = %s
                FOR UPDATE
                """,
                (tenant_id, experiment_id, assignment_seq),
            )
            existing = cur.fetchone()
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
                cur.execute(
                    """
                    UPDATE pawl_trials
                    SET outcome_recorded = TRUE,
                        reward = %s,
                        critical_regression = %s,
                        outcome_delay_s = %s,
                        recorded_at = %s,
                        outcome_matured_at = %s
                    WHERE tenant_id = %s AND experiment_id = %s AND assignment_seq = %s
                    RETURNING *
                    """,
                    (
                        reward_val,
                        bool(critical_regression),
                        delay_val,
                        recorded_utc,
                        matured_utc,
                        tenant_id,
                        experiment_id,
                        assignment_seq,
                    ),
                )
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
                    exc,
                    conflict_code="TRIAL_CONFLICT",
                    conflict_message=f"Outcome conflict for assignment_seq={assignment_seq}",
                    validation_code="INVALID_PAWL_OUTCOME",
                    validation_message=(
                        f"Invalid PAWL outcome for experiment {experiment_id!r} "
                        f"assignment_seq={assignment_seq}"
                    ),
                ) from exc

            row = cur.fetchone()
            assert row is not None
            return self._row_to_pawl_trial(row)

    def list_pawl_trials(self, tenant_id: str, experiment_id: str) -> list[dict[str, Any]]:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM pawl_trials
                WHERE tenant_id = %s AND experiment_id = %s
                ORDER BY assignment_seq ASC
                """,
                (tenant_id, experiment_id),
            )
            return [self._row_to_pawl_trial(row) for row in cur.fetchall()]

    def save_pawl_certificate(self, tenant_id: str, cert: PawlCertificateRecord) -> None:
        with self._write_tx() as (_, cur):
            self._insert_pawl_certificate_in_tx(cur, tenant_id, cert)

    def list_pawl_certificates(
        self, tenant_id: str, subject_kind: str, subject_id: str
    ) -> list[PawlCertificateRecord]:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                """
                SELECT *
                FROM pawl_certificates
                WHERE tenant_id = %s AND subject_kind = %s AND subject_id = %s
                ORDER BY issued_at DESC, certificate_id DESC
                """,
                (tenant_id, subject_kind, subject_id),
            )
            return [self._row_to_pawl_certificate(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------
    # Raw Episodic Trace Archive
    # ------------------------------------------------------------------

    def insert_raw_trace(self, trace: RawTraceRecord) -> None:
        with self._write_tx() as (_, cur):
            self._insert_raw_trace_in_tx(cur, trace)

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
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]

        if tool is not None:
            clauses.append("tool = %s")
            params.append(tool)
        if workflow is not None:
            clauses.append("workflow = %s")
            params.append(workflow)
        if result_status is not None:
            clauses.append("result_status = %s")
            params.append(result_status)
        if independent_success is not None:
            clauses.append("independent_success = %s")
            params.append(bool(independent_success))
        if query:
            q_lower = query.lower()
            clauses.append(
                "("
                "STRPOS(LOWER(tool), %s) > 0 "
                "OR STRPOS(LOWER(COALESCE(workflow, '')), %s) > 0 "
                "OR STRPOS(LOWER(result_status), %s) > 0 "
                "OR STRPOS(LOWER(input_shape_json), %s) > 0 "
                "OR STRPOS(LOWER(source_refs_json), %s) > 0 "
                "OR STRPOS(LOWER(observation_json), %s) > 0"
                ")"
            )
            params.extend([q_lower] * 6)

        params.append(limit)
        sql = f"""
            SELECT *
            FROM raw_traces
            WHERE {' AND '.join(clauses)}
            ORDER BY occurred_at DESC, trace_record_id DESC
            LIMIT %s
        """
        with self._read_snapshot() as (_, cur):
            cur.execute(sql, tuple(params))
            return [self._row_to_raw_trace(row) for row in cur.fetchall()]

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
        job_id = f"job-{uuid.uuid4().hex}"
        validated_type = JobType(job_type)
        payload_json = canonical_json(payload)

        with self._write_tx() as (_, cur):
            try:
                if self.use_db_clock_for_leases:
                    cur.execute(
                        """
                        INSERT INTO worker_jobs (
                            job_id, tenant_id, job_type, payload_json, status,
                            attempts, max_attempts, lease_token, lease_expires_at,
                            available_at, last_error, result_json, created_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, 'PENDING', 0, %s, NULL, NULL,
                            clock_timestamp(), NULL, NULL, clock_timestamp(), clock_timestamp()
                        )
                        RETURNING available_at, created_at, updated_at
                        """,
                        (
                            job_id,
                            tenant_id,
                            validated_type.value,
                            payload_json,
                            max_attempts,
                        ),
                    )
                    ret = cur.fetchone()
                    available_at = normalize_utc(ret["available_at"]) if ret is not None else now_utc
                    created_at = normalize_utc(ret["created_at"]) if ret is not None else now_utc
                    updated_at = normalize_utc(ret["updated_at"]) if ret is not None else now_utc
                else:
                    cur.execute(
                        """
                        INSERT INTO worker_jobs (
                            job_id, tenant_id, job_type, payload_json, status,
                            attempts, max_attempts, lease_token, lease_expires_at,
                            available_at, last_error, result_json, created_at, updated_at
                        ) VALUES (%s, %s, %s, %s, 'PENDING', 0, %s, NULL, NULL, %s, NULL, NULL, %s, %s)
                        """,
                        (
                            job_id,
                            tenant_id,
                            validated_type.value,
                            payload_json,
                            max_attempts,
                            now_utc,
                            now_utc,
                            now_utc,
                        ),
                    )
                    available_at = now_utc
                    created_at = now_utc
                    updated_at = now_utc
            except Exception as exc:
                if not _is_pg_db_error(exc):
                    raise
                raise _classify_pg_error(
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
            available_at=available_at,
            last_error=None,
            result=None,
            created_at=created_at,
            updated_at=updated_at,
        )

    def get_job(self, tenant_id: str, job_id: str) -> WorkerJobRecord | None:
        with self._read_snapshot() as (_, cur):
            cur.execute(
                "SELECT * FROM worker_jobs WHERE tenant_id = %s AND job_id = %s",
                (tenant_id, job_id),
            )
            row = cur.fetchone()
            return None if row is None else self._row_to_worker_job(row)

    def lease_next_job_privileged(
        self, now: datetime, lease_seconds: int = 30
    ) -> WorkerJobRecord | None:
        now_utc = normalize_utc(now)
        expires_utc = now_utc + timedelta(seconds=lease_seconds)

        with self._write_tx() as (_, cur):
            # Step 1: Non-blocking park of expired LEASED jobs that already exhausted max_attempts
            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    WITH expired_exhausted AS (
                        SELECT job_id
                        FROM worker_jobs
                        WHERE status = 'LEASED'
                          AND lease_expires_at <= clock_timestamp()
                          AND attempts >= max_attempts
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE worker_jobs w
                    SET status = 'PARKED',
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        last_error = COALESCE(w.last_error, 'lease_exhausted_max_attempts'),
                        updated_at = clock_timestamp()
                    FROM expired_exhausted e
                    WHERE w.job_id = e.job_id
                    RETURNING w.tenant_id, w.job_type, w.payload_json, w.last_error
                    """
                )
            else:
                cur.execute(
                    """
                    WITH expired_exhausted AS (
                        SELECT job_id
                        FROM worker_jobs
                        WHERE status = 'LEASED'
                          AND lease_expires_at <= %s
                          AND attempts >= max_attempts
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE worker_jobs w
                    SET status = 'PARKED',
                        lease_token = NULL,
                        lease_expires_at = NULL,
                        last_error = COALESCE(w.last_error, 'lease_exhausted_max_attempts'),
                        updated_at = %s
                    FROM expired_exhausted e
                    WHERE w.job_id = e.job_id
                    RETURNING w.tenant_id, w.job_type, w.payload_json, w.last_error
                    """,
                    (now_utc, now_utc),
                )
            parked_rows = cur.fetchall()
            for parked in parked_rows:
                if parked.get("job_type") == JobType.EVAL_COHORT.value:
                    cohort_id = extract_cohort_id_from_payload(parked.get("payload_json"))
                    if cohort_id is not None:
                        failed_summary = build_failed_cohort_summary(
                            str(parked.get("last_error") or ""), "PARKED"
                        )
                        cur.execute(
                            """
                            UPDATE eval_cohorts
                            SET status = 'FAILED', summary_json = %s, updated_at = %s
                            WHERE tenant_id = %s AND cohort_id = %s AND status = 'SEALED'
                            """,
                            (
                                canonical_json(failed_summary),
                                now_utc,
                                parked["tenant_id"],
                                cohort_id,
                            ),
                        )

            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    SELECT job_id
                    FROM worker_jobs
                    WHERE (status = 'PENDING' AND available_at <= clock_timestamp() AND attempts < max_attempts)
                       OR (status = 'LEASED' AND lease_expires_at <= clock_timestamp() AND attempts < max_attempts)
                    ORDER BY available_at ASC, created_at ASC, job_id ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                    """
                )
            else:
                cur.execute(
                    """
                    SELECT job_id
                    FROM worker_jobs
                    WHERE (status = 'PENDING' AND available_at <= %s AND attempts < max_attempts)
                       OR (status = 'LEASED' AND lease_expires_at <= %s AND attempts < max_attempts)
                    ORDER BY available_at ASC, created_at ASC, job_id ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                    """,
                    (now_utc, now_utc),
                )

            candidate = cur.fetchone()
            if candidate is None:
                return None

            lease_token = secrets.token_hex(16)
            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    UPDATE worker_jobs
                    SET status = 'LEASED',
                        attempts = attempts + 1,
                        lease_token = %s,
                        lease_expires_at = clock_timestamp() + make_interval(secs => %s),
                        updated_at = clock_timestamp()
                    WHERE job_id = %s
                    RETURNING *
                    """,
                    (lease_token, float(lease_seconds), candidate["job_id"]),
                )
            else:
                cur.execute(
                    """
                    UPDATE worker_jobs
                    SET status = 'LEASED',
                        attempts = attempts + 1,
                        lease_token = %s,
                        lease_expires_at = %s,
                        updated_at = %s
                    WHERE job_id = %s
                    RETURNING *
                    """,
                    (lease_token, expires_utc, now_utc, candidate["job_id"]),
                )
            updated = cur.fetchone()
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
        expires_utc = now_utc + timedelta(seconds=lease_seconds)

        with self._write_tx() as (_, cur):
            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    SELECT job_id
                    FROM worker_jobs
                    WHERE tenant_id = %s
                      AND job_id = %s
                      AND (
                          (status = 'PENDING' AND available_at <= clock_timestamp() AND attempts < max_attempts)
                          OR (status = 'LEASED' AND lease_expires_at <= clock_timestamp() AND attempts < max_attempts)
                      )
                    FOR UPDATE SKIP LOCKED
                    """,
                    (tenant_id, job_id),
                )
            else:
                cur.execute(
                    """
                    SELECT job_id
                    FROM worker_jobs
                    WHERE tenant_id = %s
                      AND job_id = %s
                      AND (
                          (status = 'PENDING' AND available_at <= %s AND attempts < max_attempts)
                          OR (status = 'LEASED' AND lease_expires_at <= %s AND attempts < max_attempts)
                      )
                    FOR UPDATE SKIP LOCKED
                    """,
                    (tenant_id, job_id, now_utc, now_utc),
                )
            candidate = cur.fetchone()
            if candidate is None:
                return None

            lease_token = secrets.token_hex(16)
            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    UPDATE worker_jobs
                    SET status = 'LEASED',
                        attempts = attempts + 1,
                        lease_token = %s,
                        lease_expires_at = clock_timestamp() + make_interval(secs => %s),
                        updated_at = clock_timestamp()
                    WHERE tenant_id = %s AND job_id = %s
                    RETURNING *
                    """,
                    (lease_token, float(lease_seconds), tenant_id, job_id),
                )
            else:
                cur.execute(
                    """
                    UPDATE worker_jobs
                    SET status = 'LEASED',
                        attempts = attempts + 1,
                        lease_token = %s,
                        lease_expires_at = %s,
                        updated_at = %s
                    WHERE tenant_id = %s AND job_id = %s
                    RETURNING *
                    """,
                    (lease_token, expires_utc, now_utc, tenant_id, job_id),
                )
            updated = cur.fetchone()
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
        new_expires_utc = now_utc + timedelta(seconds=lease_seconds)

        with self._write_tx() as (_, cur):
            if self.use_db_clock_for_leases:
                cur.execute(
                    """
                    UPDATE worker_jobs
                    SET lease_expires_at = clock_timestamp() + make_interval(secs => %s),
                        updated_at = clock_timestamp()
                    WHERE tenant_id = %s
                      AND job_id = %s
                      AND status = 'LEASED'
                      AND lease_token = %s
                      AND lease_expires_at > clock_timestamp()
                    """,
                    (float(lease_seconds), tenant_id, job_id, lease_token),
                )
            else:
                cur.execute(
                    """
                    UPDATE worker_jobs
                    SET lease_expires_at = %s,
                        updated_at = %s
                    WHERE tenant_id = %s
                      AND job_id = %s
                      AND status = 'LEASED'
                      AND lease_token = %s
                      AND lease_expires_at > %s
                    """,
                    (new_expires_utc, now_utc, tenant_id, job_id, lease_token, now_utc),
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
        result_json = canonical_json(result)

        try:
            with self._write_tx() as (_, cur):
                # Fenced completion predicate evaluated AFTER row lock acquisition
                if self.use_db_clock_for_leases:
                    cur.execute(
                        """
                        UPDATE worker_jobs
                        SET status = 'COMPLETED',
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            result_json = %s,
                            updated_at = clock_timestamp()
                        WHERE tenant_id = %s
                          AND job_id = %s
                          AND status = 'LEASED'
                          AND lease_token = %s
                          AND lease_expires_at > clock_timestamp()
                        """,
                        (result_json, tenant_id, job_id, lease_token),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE worker_jobs
                        SET status = 'COMPLETED',
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            result_json = %s,
                            updated_at = %s
                        WHERE tenant_id = %s
                          AND job_id = %s
                          AND status = 'LEASED'
                          AND lease_token = %s
                          AND lease_expires_at > %s
                        """,
                        (result_json, now_utc, tenant_id, job_id, lease_token, now_utc),
                    )
                if cur.rowcount == 0:
                    raise _RollbackAndReturn(False)

                if effects.cohort_update is not None:
                    coh = effects.cohort_update
                    coh_status = str(coh.get("status", "COMPLETED"))
                    coh_summary = coh.get("summary")
                    try:
                        cur.execute(
                            """
                            UPDATE eval_cohorts
                            SET status = %s, summary_json = %s, updated_at = %s
                            WHERE tenant_id = %s AND cohort_id = %s
                            """,
                            (
                                coh_status,
                                None if coh_summary is None else canonical_json(coh_summary),
                                now_utc,
                                tenant_id,
                                coh["cohort_id"],
                            ),
                        )
                    except Exception as exc:
                        if not _is_pg_db_error(exc):
                            raise
                        raise _classify_pg_error(
                            exc,
                            conflict_code="COHORT_UPDATE_CONFLICT",
                            conflict_message=f"Conflict updating cohort {coh['cohort_id']!r}",
                            validation_code="INVALID_COHORT",
                            validation_message=f"Invalid cohort update for {coh['cohort_id']!r}",
                        ) from exc

                if effects.pawl_certificate is not None:
                    self._insert_pawl_certificate_in_tx(cur, tenant_id, effects.pawl_certificate)

                has_sys_q = effects.system_quarantine_rule is not None
                has_exp_q = (
                    effects.quarantine_expired_source_id is not None
                    or effects.quarantine_expired_all
                )
                if has_sys_q or has_exp_q:
                    sweep_source_id: str | None = None
                    if has_exp_q:
                        sweep_all = (
                            effects.quarantine_expired_all
                            or effects.quarantine_expired_source_id == "*"
                        )
                        sweep_source_id = (
                            None if sweep_all else effects.quarantine_expired_source_id
                        )

                    # Step 1: Discover candidate + descendant closures unlocked
                    pre_rows: list[dict[str, Any]] = []
                    if has_sys_q:
                        assert effects.system_quarantine_rule is not None
                        sq = effects.system_quarantine_rule
                        pre_rows.extend(
                            self._discover_rule_closure(
                                cur, tenant_id, sq["rule_id"], int(sq["version"])
                            )
                        )
                    if has_exp_q:
                        pre_rows.extend(
                            self._discover_expired_closure(
                                cur, tenant_id, now_utc, source_id=sweep_source_id
                            )
                        )

                    if pre_rows:
                        # Step 2: Acquire ALL involved source_pointers locks ascending
                        involved_sources = {r["source_id"] for r in pre_rows}
                        self._lock_source_pointers_asc(cur, tenant_id, involved_sources)

                        # Step 3: Re-read authoritative closure under source_pointers locks
                        metadata_by_key: dict[tuple[str, int], tuple[str, str, str]] = {}
                        if has_sys_q:
                            assert effects.system_quarantine_rule is not None
                            sq = effects.system_quarantine_rule
                            sys_rows = self._discover_rule_closure(
                                cur, tenant_id, sq["rule_id"], int(sq["version"])
                            )
                            metadata_by_key.update(
                                self._build_closure_metadata(
                                    sys_rows,
                                    root_reason=str(sq.get("reason", "PAWL_CERTIFIED_RETIRE")),
                                    root_review_id=str(
                                        sq.get("review_id", f"system:worker:{job_id}")
                                    ),
                                    reviewer_id=str(sq.get("reviewer_id", "system:worker")),
                                )
                            )
                        if has_exp_q:
                            exp_rows = self._discover_expired_closure(
                                cur, tenant_id, now_utc, source_id=sweep_source_id
                            )
                            exp_meta = self._build_closure_metadata(
                                exp_rows,
                                root_reason="SOURCE_EXPIRED",
                                root_review_id=bound_identifier(
                                    f"system:drift-probe:{job_id}", 128
                                ),
                                reviewer_id="system:worker",
                            )
                            for key, val in exp_meta.items():
                                metadata_by_key.setdefault(key, val)

                        # Step 4: Lock ALL rule_versions in ONE strictly ascending pass
                        self._lock_and_quarantine_closure(
                            cur, tenant_id, metadata_by_key, now_utc=now_utc
                        )

                return True
        except _RollbackAndReturn as sentinel:
            return bool(sentinel.value)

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
        delay = (
            max(
                0.0,
                _require_finite_float(
                    retry_after_s, field_name="retry_after_s", error_code="INVALID_WORKER_JOB"
                ),
            )
            if retry_after_s is not None
            else 0.0
        )

        try:
            with self._write_tx() as (_, cur):
                if self.use_db_clock_for_leases:
                    cur.execute(
                        """
                        SELECT job_type, payload_json, attempts, max_attempts
                        FROM worker_jobs
                        WHERE tenant_id = %s
                          AND job_id = %s
                          AND status = 'LEASED'
                          AND lease_token = %s
                          AND lease_expires_at > clock_timestamp()
                        FOR UPDATE
                        """,
                        (tenant_id, job_id, lease_token),
                    )
                else:
                    cur.execute(
                        """
                        SELECT job_type, payload_json, attempts, max_attempts
                        FROM worker_jobs
                        WHERE tenant_id = %s
                          AND job_id = %s
                          AND status = 'LEASED'
                          AND lease_token = %s
                          AND lease_expires_at > %s
                        FOR UPDATE
                        """,
                        (tenant_id, job_id, lease_token, now_utc),
                    )
                row = cur.fetchone()
                if row is None:
                    raise _RollbackAndReturn(None)

                if permanent_reject:
                    new_status = "REJECTED"
                    effective_delay = 0.0
                elif row["attempts"] >= row["max_attempts"]:
                    new_status = "PARKED"
                    effective_delay = 0.0
                else:
                    new_status = "PENDING"
                    effective_delay = delay

                if self.use_db_clock_for_leases:
                    cur.execute(
                        """
                        UPDATE worker_jobs
                        SET status = %s,
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            available_at = clock_timestamp() + make_interval(secs => %s),
                            last_error = %s,
                            updated_at = clock_timestamp()
                        WHERE tenant_id = %s
                          AND job_id = %s
                          AND status = 'LEASED'
                          AND lease_token = %s
                          AND lease_expires_at > clock_timestamp()
                        """,
                        (
                            new_status,
                            float(effective_delay),
                            error,
                            tenant_id,
                            job_id,
                            lease_token,
                        ),
                    )
                else:
                    new_available_utc = now_utc + timedelta(seconds=effective_delay)
                    cur.execute(
                        """
                        UPDATE worker_jobs
                        SET status = %s,
                            lease_token = NULL,
                            lease_expires_at = NULL,
                            available_at = %s,
                            last_error = %s,
                            updated_at = %s
                        WHERE tenant_id = %s
                          AND job_id = %s
                          AND status = 'LEASED'
                          AND lease_token = %s
                          AND lease_expires_at > %s
                        """,
                        (
                            new_status,
                            new_available_utc,
                            error,
                            now_utc,
                            tenant_id,
                            job_id,
                            lease_token,
                            now_utc,
                        ),
                    )
                if cur.rowcount == 0:
                    raise _RollbackAndReturn(None)

                if (
                    new_status in ("REJECTED", "PARKED")
                    and row.get("job_type") == JobType.EVAL_COHORT.value
                ):
                    cohort_id = extract_cohort_id_from_payload(row.get("payload_json"))
                    if cohort_id is not None:
                        failed_summary = build_failed_cohort_summary(error, new_status)
                        cur.execute(
                            """
                            UPDATE eval_cohorts
                            SET status = 'FAILED', summary_json = %s, updated_at = %s
                            WHERE tenant_id = %s AND cohort_id = %s AND status = 'SEALED'
                            """,
                            (canonical_json(failed_summary), now_utc, tenant_id, cohort_id),
                        )
                return new_status
        except _RollbackAndReturn as sentinel:
            return sentinel.value


__all__ = ["PostgresRepository"]
