"""Unit contract tests for PostgresRepository using a recording DB-API cursor (no psycopg required)."""

from __future__ import annotations

import ast
import inspect
import json
import re
import sys
import unittest
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Self
from unittest import mock

from memvm.core.canonical import canonical_json, sha256_digest
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    ValidationError,
)
from memvm.core.models import (
    EventEnvelope,
    JobStatus,
    PairRecordInput,
    PawlCertificateRecord,
    PawlExperimentRecord,
    RawTraceRecord,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    TransitionRequest,
)
from memvm.storage import postgres as postgres_module
from memvm.storage.postgres import PostgresRepository
from memvm.storage.protocol import (
    JobEffectBatch,
    StorageRepository,
    load_migration_sql,
)


def _noop_inherit(*_args: Any) -> None:
    return None


@dataclass
class _FakeDiag:
    sqlstate: str | None = None
    constraint_name: str | None = None


class _FakePGError(Exception):
    """Synthetic PostgreSQL DB-API exception exposing psycopg3-compatible sqlstate & diag."""

    def __init__(
        self,
        message: str,
        *,
        sqlstate: str | None = None,
        constraint_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = _FakeDiag(sqlstate=sqlstate, constraint_name=constraint_name)


@dataclass
class _QueuedResponse:
    rows: list[dict[str, Any]] | None = None
    rowcount: int = 1
    error: Exception | None = None


class RecordingCursor:
    """In-memory recording cursor mimicking psycopg3 dict_row cursor behavior."""

    def __init__(
        self,
        conn: RecordingConnection,
        handler: Callable[[str, tuple[Any, ...] | None], _QueuedResponse | None] | None = None,
    ) -> None:
        self._conn = conn
        self._handler = handler
        self._rows: list[dict[str, Any]] = []
        self._idx = 0
        self.rowcount: int = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] | None = None) -> RecordingCursor:
        norm_params = None if params is None else tuple(params)
        self._conn.executed.append((sql, norm_params))
        self._rows = []
        self._idx = 0
        self.rowcount = 0

        resp: _QueuedResponse | None = None
        if self._handler is not None:
            resp = self._handler(sql, norm_params)
        elif self._conn.responses:
            resp = self._conn.responses.pop(0)

        if resp is not None:
            if resp.error is not None:
                raise resp.error
            self.rowcount = resp.rowcount
            if resp.rows is not None:
                self._rows = list(resp.rows)
        return self

    def fetchone(self) -> dict[str, Any] | None:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[dict[str, Any]]:
        rest = self._rows[self._idx :]
        self._idx = len(self._rows)
        return rest


class RecordingConnection:
    """In-memory recording connection tracking SQL statements, params, commits, and rollbacks."""

    def __init__(
        self,
        responses: list[_QueuedResponse] | None = None,
        handler: Callable[[str, tuple[Any, ...] | None], _QueuedResponse | None] | None = None,
    ) -> None:
        self.responses: list[_QueuedResponse] = list(responses or [])
        self._handler = handler
        self.executed: list[tuple[str, tuple[Any, ...] | None]] = []
        self.commits: int = 0
        self.rollbacks: int = 0
        self.closed: bool = False

    def cursor(self) -> RecordingCursor:
        return RecordingCursor(self, handler=self._handler)

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1

    def close(self) -> None:
        self.closed = True

    @property
    def statements(self) -> list[str]:
        return [" ".join(sql.split()) for sql, _ in self.executed]


def _make_rule_row(
    *,
    tenant_id: str = "acme",
    rule_id: str = "r-1",
    version: int = 1,
    source_id: str = "src-1",
    source_revision: int = 1,
    state: str = "SHADOW",
    was_activated: bool = False,
    created_by: str = "pub-1",
    scope_path: str = "base",
    parent_rule_id: str | None = None,
    parent_version: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = now or datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
    src_digest = "sha256:" + "a" * 64
    applicability = {
        "source_id": source_id,
        "source_revision": source_revision,
        "source_digest": src_digest,
        "valid_until": "2030-01-01T00:00:00Z",
        "tool": "refund.reserve",
        "currency": "USD",
        "scope_path": scope_path,
        "tool_schema_digest": None,
        "preconditions": [],
    }
    compiled = {
        "rule_id": rule_id,
        "version": version,
        "source_id": source_id,
        "source_revision": source_revision,
        "threshold_minor": 5000,
    }
    return {
        "tenant_id": tenant_id,
        "rule_id": rule_id,
        "version": version,
        "source_id": source_id,
        "source_revision": source_revision,
        "tool": "refund.reserve",
        "currency": "USD",
        "operator": "GTE",
        "action": "SUGGEST_REVIEW",
        "scope_path": scope_path,
        "parent_rule_id": parent_rule_id,
        "parent_version": parent_version,
        "applicability_json": canonical_json(applicability),
        "compiled_json": canonical_json(compiled),
        "compiled_digest": sha256_digest(compiled),
        "state": state,
        "was_activated": was_activated,
        "created_by": created_by,
        "created_at": ts,
        "updated_at": ts,
    }


def _make_source_rev_row(
    *,
    tenant_id: str = "acme",
    source_id: str = "src-1",
    revision: int = 1,
    threshold_minor: int = 5000,
    valid_until: datetime | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = now or datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
    vu = valid_until or datetime(2030, 1, 1, 0, 0, 0, tzinfo=UTC)
    return {
        "tenant_id": tenant_id,
        "source_id": source_id,
        "revision": revision,
        "threshold_minor": threshold_minor,
        "valid_until": vu,
        "metadata_json": "{}",
        "payload_digest": "sha256:" + "a" * 64,
        "created_by": "pub-1",
        "created_at": ts,
    }


class TestPostgresStorageContract(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)

    def test_lazy_import_and_protocol_conformance(self) -> None:
        # 1) Verify via AST that memvm.storage.postgres has ZERO eager top-level psycopg imports
        tree = ast.parse(inspect.getsource(postgres_module))
        eager_imports: list[str] = []

        def _scan_eager(stmts: list[ast.stmt]) -> None:
            for node in stmts:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(node, ast.Import):
                    eager_imports.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    eager_imports.append(node.module)
                for field_name in ("body", "orelse", "finalbody"):
                    child = getattr(node, field_name, None)
                    if isinstance(child, list):
                        _scan_eager(child)
                handlers = getattr(node, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        _scan_eager(handler.body)

        _scan_eager(tree.body)
        self.assertFalse(
            any(mod == "psycopg" or mod.startswith("psycopg.") for mod in eager_imports),
            msg=f"Unexpected top-level psycopg import(s): {eager_imports}",
        )

        with self.assertRaises(ValueError):
            PostgresRepository()

        conn = RecordingConnection()
        repo = PostgresRepository(connection_factory=lambda: conn)
        self.assertIsInstance(repo, StorageRepository)
        self.assertTrue(repo.use_db_clock_for_leases)
        repo.close()
        self.assertFalse(conn.closed)

        # 2) Isolate missing-driver behavior so test passes identically whether or not
        #    psycopg is installed or already imported in sys.modules (e.g. PG17 CI job)
        with mock.patch.dict(sys.modules, {"psycopg": None, "psycopg.rows": None}):
            dsn_repo = PostgresRepository(dsn="postgresql://user:pass@localhost:5432/memvm")
            with self.assertRaises(ImportError):
                dsn_repo.apply_migrations()

    def test_apply_migrations_loads_packaged_postgres_ddl_and_commits(self) -> None:
        conn = RecordingConnection()
        repo = PostgresRepository(connection_factory=lambda: conn)
        repo.apply_migrations()

        self.assertEqual(conn.commits, 1)
        self.assertEqual(conn.rollbacks, 0)
        self.assertEqual(len(conn.executed), 1)
        sql, params = conn.executed[0]
        self.assertEqual(sql, load_migration_sql("postgres", "001_initial.sql"))
        self.assertIsNone(params)

    def test_publish_source_locks_pointer_before_rules(self) -> None:
        closure_rows = [
            {
                "rule_id": "r-child",
                "version": 1,
                "source_id": "child-src",
                "parent_rule_id": "r-parent",
                "parent_version": 1,
                "is_root": False,
            },
            {
                "rule_id": "r-parent",
                "version": 1,
                "source_id": "large-amount",
                "parent_rule_id": None,
                "parent_version": None,
                "is_root": True,
            },
        ]
        conn = RecordingConnection(
            responses=[
                # 1. INSERT INTO source_pointers ... ON CONFLICT DO NOTHING (existing pointer -> 0)
                _QueuedResponse(rowcount=0),
                # 2. Unlocked WITH RECURSIVE discovery of superseded roots + descendants
                _QueuedResponse(rows=closure_rows),
                # 3. Lock source_pointers ascending: 'child-src' FIRST, then 'large-amount'
                _QueuedResponse(rows=[{"current_revision": 1}]),
                _QueuedResponse(rows=[{"current_revision": 1}]),
                # 4. SELECT * FROM source_revisions ... (rev 2 not yet present)
                _QueuedResponse(rows=[]),
                # 5. UPDATE source_pointers ...
                _QueuedResponse(rowcount=1),
                # 6. INSERT INTO source_revisions ...
                _QueuedResponse(rowcount=1),
                # 7. Authoritative unlocked WITH RECURSIVE closure discovery under source lock
                _QueuedResponse(rows=closure_rows),
                # 8. Single ascending FOR UPDATE pass locking ('r-child', 1) then ('r-parent', 1)
                _QueuedResponse(
                    rows=[
                        {"rule_id": "r-child", "version": 1, "state": "SHADOW"},
                        {"rule_id": "r-parent", "version": 1, "state": "ACTIVE"},
                    ]
                ),
                # 9-12. UPDATE rule_versions + INSERT rule_transitions for r-child, then r-parent
                _QueuedResponse(rowcount=1),
                _QueuedResponse(rowcount=1),
                _QueuedResponse(rowcount=1),
                _QueuedResponse(rowcount=1),
            ]
        )
        repo = PostgresRepository(connection_factory=lambda: conn)
        req = SourcePublishRequest(
            revision=2, threshold_minor=8000, valid_until="2030-01-01T00:00:00Z"
        )
        digest = sha256_digest(req.model_dump(mode="json"))

        res = repo.publish_source_atomic("acme", "large-amount", req, digest, "pub-1", self.now)

        self.assertTrue(res.created)
        self.assertEqual(res.revision.revision, 2)
        self.assertEqual(
            [(q["rule_id"], q["version"], q["reason"]) for q in res.quarantined_rules],
            [
                ("r-child", 1, "PARENT_RULE_QUARANTINED"),
                ("r-parent", 1, "SOURCE_REVISION_SUPERSEDED"),
            ],
        )
        self.assertEqual(conn.commits, 1)
        self.assertEqual(conn.rollbacks, 0)

        stmts = conn.statements
        insert_ptr_idx = next(
            i
            for i, s in enumerate(stmts)
            if "INSERT INTO source_pointers" in s and "ON CONFLICT" in s and "DO NOTHING" in s
        )
        ptr_lock_entries = [
            (i, params)
            for i, (sql, params) in enumerate(conn.executed)
            if "FROM source_pointers" in sql and "FOR UPDATE" in sql
        ]
        rv_lock_entries = [
            (i, sql, params)
            for i, (sql, params) in enumerate(conn.executed)
            if "FROM rule_versions" in sql and "FOR UPDATE" in sql
        ]
        # Pointer insert -> ascending source_pointers FOR UPDATE -> single ascending rule_versions FOR UPDATE
        self.assertEqual([p[1][1] for p in ptr_lock_entries], ["child-src", "large-amount"])
        self.assertEqual(len(rv_lock_entries), 1)
        self.assertIn('ORDER BY rule_id COLLATE "C" ASC, version ASC', rv_lock_entries[0][1])
        self.assertLess(insert_ptr_idx, ptr_lock_entries[0][0])
        self.assertLess(ptr_lock_entries[-1][0], rv_lock_entries[0][0])

        # Ensure native datetime (TIMESTAMPTZ) and %s placeholders (never SQLite '?')
        for sql, params in conn.executed:
            self.assertNotIn("?", sql)
            if "INSERT INTO source_revisions" in sql:
                assert params is not None
                self.assertIsInstance(params[4], datetime)  # valid_until
                self.assertIsInstance(params[8], datetime)  # created_at

    def test_publish_source_first_ever_insert_succeeds_without_redundant_update(self) -> None:
        conn = RecordingConnection(
            responses=[
                # 1. INSERT INTO source_pointers ... ON CONFLICT DO NOTHING -> rowcount=1 (created!)
                _QueuedResponse(rowcount=1),
                # 2. SELECT current_revision FROM source_pointers ... FOR UPDATE
                _QueuedResponse(rows=[{"current_revision": 1}]),
                # 3. SELECT * FROM source_revisions ...
                _QueuedResponse(rows=[]),
                # 4. INSERT INTO source_revisions ...
                _QueuedResponse(rowcount=1),
            ]
        )
        repo = PostgresRepository(connection_factory=lambda: conn)
        req = SourcePublishRequest(
            revision=1, threshold_minor=5000, valid_until="2030-01-01T00:00:00Z"
        )
        digest = sha256_digest(req.model_dump(mode="json"))

        res = repo.publish_source_atomic("acme", "brand-new", req, digest, "pub-1", self.now)

        self.assertTrue(res.created)
        self.assertEqual(res.quarantined_rules, [])
        self.assertEqual(conn.commits, 1)
        self.assertFalse(any("UPDATE source_pointers" in s for s in conn.statements))

    def test_quarantine_closure_locks_sources_and_rules_ascending_when_child_lt_parent(self) -> None:
        # Global lock DAG regression test: child ('a', 1) on 'src-a' has parent ('z', 1) on 'src-z'.
        # Both publish_source_atomic('src-z') AND commit_job_result_atomic(system_quarantine_rule='z')
        # MUST discover closure unlocked via WITH RECURSIVE, lock source_pointers in ascending
        # ['src-a', 'src-z'] order, and then lock rule_versions in ONE strictly ascending pass
        # (['a', 'z'], [1, 1]) with ZERO out-of-order BFS FOR UPDATE queries.
        closure_a_child_of_z = [
            {
                "rule_id": "a",
                "version": 1,
                "source_id": "src-a",
                "parent_rule_id": "z",
                "parent_version": 1,
                "is_root": False,
            },
            {
                "rule_id": "z",
                "version": 1,
                "source_id": "src-z",
                "parent_rule_id": None,
                "parent_version": None,
                "is_root": True,
            },
        ]

        # 1) publish_source_atomic on 'src-z'
        conn_pub = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),  # INSERT source_pointers ON CONFLICT DO NOTHING
                _QueuedResponse(rows=closure_a_child_of_z),  # pre-lock WITH RECURSIVE
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-a
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-z
                _QueuedResponse(rows=[]),  # SELECT source_revisions rev 2
                _QueuedResponse(rowcount=1),  # UPDATE source_pointers src-z
                _QueuedResponse(rowcount=1),  # INSERT source_revisions rev 2
                _QueuedResponse(rows=closure_a_child_of_z),  # authoritative WITH RECURSIVE
                _QueuedResponse(
                    rows=[
                        {"rule_id": "a", "version": 1, "state": "ACTIVE"},
                        {"rule_id": "z", "version": 1, "state": "ACTIVE"},
                    ]
                ),  # single ascending UNNEST FOR UPDATE
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions ('a', 1)
                _QueuedResponse(rowcount=1),  # INSERT rule_transitions ('a', 1)
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions ('z', 1)
                _QueuedResponse(rowcount=1),  # INSERT rule_transitions ('z', 1)
            ]
        )
        req = SourcePublishRequest(
            revision=2, threshold_minor=8000, valid_until="2030-01-01T00:00:00Z"
        )
        pub_res = PostgresRepository(connection_factory=lambda: conn_pub).publish_source_atomic(
            "acme", "src-z", req, sha256_digest(req.model_dump(mode="json")), "pub-1", self.now
        )
        self.assertEqual(
            [(q["rule_id"], q["version"], q["reason"]) for q in pub_res.quarantined_rules],
            [
                ("a", 1, "PARENT_RULE_QUARANTINED"),
                ("z", 1, "SOURCE_REVISION_SUPERSEDED"),
            ],
        )

        # 2) commit_job_result_atomic(system_quarantine_rule={'rule_id': 'z', 'version': 1})
        conn_job = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=1),  # fenced UPDATE worker_jobs
                _QueuedResponse(rows=closure_a_child_of_z),  # pre-lock WITH RECURSIVE
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-a
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-z
                _QueuedResponse(rows=closure_a_child_of_z),  # authoritative WITH RECURSIVE
                _QueuedResponse(
                    rows=[
                        {"rule_id": "a", "version": 1, "state": "ACTIVE"},
                        {"rule_id": "z", "version": 1, "state": "ACTIVE"},
                    ]
                ),  # single ascending UNNEST FOR UPDATE
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions ('a', 1)
                _QueuedResponse(rowcount=1),  # INSERT rule_transitions ('a', 1)
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions ('z', 1)
                _QueuedResponse(rowcount=1),  # INSERT rule_transitions ('z', 1)
            ]
        )
        ok_job = PostgresRepository(connection_factory=lambda: conn_job).commit_job_result_atomic(
            "acme",
            "job-1",
            "tok-1",
            {"ok": True},
            JobEffectBatch(system_quarantine_rule={"rule_id": "z", "version": 1}),
            self.now,
        )
        self.assertTrue(ok_job)

        # 3) commit_job_result_atomic(quarantine_expired_all=True) with ('a', 1) child of ('z', 1)
        conn_exp = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=1),  # fenced UPDATE worker_jobs
                _QueuedResponse(rows=closure_a_child_of_z),  # pre-lock WITH RECURSIVE expired
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-a
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-z
                _QueuedResponse(rows=closure_a_child_of_z),  # authoritative WITH RECURSIVE expired
                _QueuedResponse(
                    rows=[
                        {"rule_id": "a", "version": 1, "state": "ACTIVE"},
                        {"rule_id": "z", "version": 1, "state": "ACTIVE"},
                    ]
                ),  # single ascending UNNEST FOR UPDATE
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions ('a', 1)
                _QueuedResponse(rowcount=1),  # INSERT rule_transitions ('a', 1)
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions ('z', 1)
                _QueuedResponse(rowcount=1),  # INSERT rule_transitions ('z', 1)
            ]
        )
        ok_exp = PostgresRepository(connection_factory=lambda: conn_exp).commit_job_result_atomic(
            "acme",
            "job-exp",
            "tok-exp",
            {"ok": True},
            JobEffectBatch(quarantine_expired_all=True),
            self.now,
        )
        self.assertTrue(ok_exp)

        # Assert exact global lock order across ALL THREE quarantine entrypoints
        for label, conn in (
            ("publish_source_atomic", conn_pub),
            ("commit_job_system_quarantine", conn_job),
            ("commit_job_expired_sweep", conn_exp),
        ):
            with self.subTest(entrypoint=label):
                recursive_queries = [
                    (i, sql)
                    for i, (sql, _) in enumerate(conn.executed)
                    if "WITH RECURSIVE" in sql
                ]
                ptr_locks = [
                    (i, params)
                    for i, (sql, params) in enumerate(conn.executed)
                    if "FROM source_pointers" in sql and "FOR UPDATE" in sql
                ]
                rv_locks = [
                    (i, sql, params)
                    for i, (sql, params) in enumerate(conn.executed)
                    if "FROM rule_versions" in sql and "FOR UPDATE" in sql
                ]
                # WITH RECURSIVE discovery NEVER takes row locks
                self.assertEqual(len(recursive_queries), 2)
                for _, rsql in recursive_queries:
                    self.assertNotIn("FOR UPDATE", rsql)
                # source_pointers locked strictly ascending: ['src-a', 'src-z']
                self.assertEqual([p[1][1] for p in ptr_locks], ["src-a", "src-z"])
                # Single ascending rule_versions FOR UPDATE pass strictly AFTER all source_pointers locks
                self.assertEqual(len(rv_locks), 1)
                rv_idx, rv_sql, rv_params = rv_locks[0]
                self.assertGreater(rv_idx, ptr_locks[-1][0])
                self.assertIn("UNNEST(%s::text[], %s::bigint[])", rv_sql)
                self.assertIn('ORDER BY rule_id COLLATE "C" ASC, version ASC', rv_sql)
                assert rv_params is not None
                self.assertEqual(rv_params[1], ["a", "z"])
                self.assertEqual(rv_params[2], [1, 1])

                # UPDATE rule_versions also executes in ascending ('a', 1) -> ('z', 1) order
                updated_rules = [
                    (params[2], params[3])
                    for sql, params in conn.executed
                    if "UPDATE rule_versions" in sql and params is not None
                ]
                self.assertEqual(updated_rules, [("a", 1), ("z", 1)])

    def test_fenced_job_completion_uses_clock_timestamp_and_rolls_back_on_zero_rows(self) -> None:
        # 1) Default use_db_clock_for_leases=True with rowcount=0 -> rollback & zero effects
        conn = RecordingConnection(responses=[_QueuedResponse(rowcount=0)])
        repo = PostgresRepository(connection_factory=lambda: conn, use_db_clock_for_leases=True)
        cert = PawlCertificateRecord(
            tenant_id="acme",
            certificate_id="cert-stale",
            experiment_id="exp-1",
            subject_kind="SKILL",
            subject_id="skill-1",
            subject_revision_digest="sha256:" + "1" * 64,
            decision="PROBATION",
            diagnostic_code="UNDERPOWERED",
            sample_count=0,
            resolved_prefix_seq=0,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            alpha=0.05,
            error_scope="PER_EXPERIMENT",
            method="WSR_EB",
            retirement_recommended=False,
            issued_at=self.now,
        )
        effects = JobEffectBatch(
            cohort_update={"cohort_id": "coh-1", "status": "COMPLETED", "summary": {"ok": True}},
            pawl_certificate=cert,
            system_quarantine_rule={"rule_id": "r-1", "version": 1},
            quarantine_expired_all=True,
        )

        ok = repo.commit_job_result_atomic(
            "acme", "job-1", "tok-expired", {"ok": True}, effects, self.now
        )

        self.assertFalse(ok)
        self.assertEqual(conn.commits, 0)
        self.assertEqual(conn.rollbacks, 1)
        self.assertEqual(len(conn.executed), 1)
        stmt = conn.statements[0]
        self.assertIn("UPDATE worker_jobs", stmt)
        self.assertIn("lease_token = NULL", stmt)
        self.assertIn("lease_expires_at = NULL", stmt)
        self.assertIn(
            "WHERE tenant_id = %s AND job_id = %s AND status = 'LEASED' "
            "AND lease_token = %s AND lease_expires_at > clock_timestamp()",
            stmt,
        )

        # 2) use_db_clock_for_leases=False compares lease_expires_at > %s with explicit now
        conn_fake_clock = RecordingConnection(responses=[_QueuedResponse(rowcount=0)])
        repo_fake_clock = PostgresRepository(
            connection_factory=lambda: conn_fake_clock, use_db_clock_for_leases=False
        )
        ok_fake = repo_fake_clock.commit_job_result_atomic(
            "acme", "job-1", "tok-expired", {"ok": True}, JobEffectBatch(), self.now
        )
        self.assertFalse(ok_fake)
        self.assertEqual(conn_fake_clock.rollbacks, 1)
        self.assertEqual(conn_fake_clock.commits, 0)
        self.assertIn(
            "WHERE tenant_id = %s AND job_id = %s AND status = 'LEASED' "
            "AND lease_token = %s AND lease_expires_at > %s",
            conn_fake_clock.statements[0],
        )
        self.assertNotIn("clock_timestamp()", conn_fake_clock.statements[0])
        self.assertEqual(conn_fake_clock.executed[0][1][-1], self.now)

        # 3) rowcount=1 commits fenced update + all JobEffectBatch effects atomically
        sys_closure = [
            {
                "rule_id": "r-1",
                "version": 1,
                "source_id": "src-1",
                "parent_rule_id": None,
                "parent_version": None,
                "is_root": True,
            }
        ]
        conn_ok = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=1),  # fenced UPDATE worker_jobs
                _QueuedResponse(rowcount=1),  # UPDATE eval_cohorts
                _QueuedResponse(rowcount=1),  # INSERT INTO pawl_certificates
                _QueuedResponse(rows=sys_closure),  # pre-lock WITH RECURSIVE (system_quarantine_rule)
                _QueuedResponse(rows=[]),  # pre-lock WITH RECURSIVE (expired sweep)
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-1
                _QueuedResponse(rows=sys_closure),  # authoritative WITH RECURSIVE (sys)
                _QueuedResponse(rows=[]),  # authoritative WITH RECURSIVE (expired sweep)
                _QueuedResponse(rows=[{"rule_id": "r-1", "version": 1, "state": "ACTIVE"}]),
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions
                _QueuedResponse(rowcount=1),  # INSERT INTO rule_transitions
            ]
        )
        repo_ok = PostgresRepository(connection_factory=lambda: conn_ok)
        self.assertTrue(
            repo_ok.commit_job_result_atomic(
                "acme", "job-1", "tok-live", {"ok": True}, effects, self.now
            )
        )
        self.assertEqual(conn_ok.commits, 1)
        self.assertEqual(conn_ok.rollbacks, 0)
        self.assertTrue(any("UPDATE eval_cohorts" in s for s in conn_ok.statements))
        self.assertTrue(any("INSERT INTO pawl_certificates" in s for s in conn_ok.statements))
        self.assertTrue(any("FROM source_pointers" in s and "FOR UPDATE" in s for s in conn_ok.statements))
        self.assertTrue(any("UNNEST(%s::text[], %s::bigint[])" in s and "FOR UPDATE" in s for s in conn_ok.statements))

    def test_worker_lease_uses_for_update_skip_locked(self) -> None:
        leased_row = {
            "job_id": "job-1",
            "tenant_id": "acme",
            "job_type": "EVAL_COHORT",
            "payload_json": '{"cohort_id":"c1"}',
            "status": "LEASED",
            "attempts": 1,
            "max_attempts": 10,
            "lease_token": "tok-abc",
            "lease_expires_at": self.now + timedelta(seconds=30),
            "available_at": self.now,
            "last_error": None,
            "result_json": None,
            "created_at": self.now,
            "updated_at": self.now,
        }
        conn = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),  # park expired exhausted jobs
                _QueuedResponse(rows=[{"job_id": "job-1"}]),  # claim SELECT ... FOR UPDATE SKIP LOCKED
                _QueuedResponse(rows=[leased_row], rowcount=1),  # UPDATE ... RETURNING *
            ]
        )
        repo = PostgresRepository(connection_factory=lambda: conn, use_db_clock_for_leases=True)
        job = repo.lease_next_job_privileged(self.now, lease_seconds=30)

        self.assertIsNotNone(job)
        assert job is not None
        self.assertEqual(job.job_id, "job-1")
        self.assertEqual(job.status, JobStatus.LEASED)
        self.assertEqual(conn.commits, 1)
        self.assertEqual(conn.rollbacks, 0)

        claim_sql = next(
            s
            for s in conn.statements
            if s.startswith("SELECT") and "FROM worker_jobs" in s and "FOR UPDATE SKIP LOCKED" in s
        )
        self.assertIn("LIMIT 1 FOR UPDATE SKIP LOCKED", claim_sql)
        self.assertIn("clock_timestamp()", claim_sql)

        # renew_job_lease uses clock_timestamp() when True and explicit %s when False
        conn_renew = RecordingConnection(responses=[_QueuedResponse(rowcount=1)])
        repo_renew = PostgresRepository(
            connection_factory=lambda: conn_renew, use_db_clock_for_leases=True
        )
        self.assertTrue(repo_renew.renew_job_lease("acme", "job-1", "tok-abc", self.now, 30))
        self.assertIn(
            "WHERE tenant_id = %s AND job_id = %s AND status = 'LEASED' "
            "AND lease_token = %s AND lease_expires_at > clock_timestamp()",
            conn_renew.statements[0],
        )

        # fail_job rolls back when lease lost/expired
        conn_fail = RecordingConnection(responses=[_QueuedResponse(rows=[])])
        repo_fail = PostgresRepository(
            connection_factory=lambda: conn_fail, use_db_clock_for_leases=True
        )
        self.assertIsNone(
            repo_fail.fail_job("acme", "job-1", "tok-expired", "boom", 5.0, False, self.now)
        )
        self.assertEqual(conn_fail.rollbacks, 1)
        self.assertEqual(conn_fail.commits, 0)
        self.assertIn("lease_expires_at > clock_timestamp()", conn_fail.statements[0])
        self.assertIn("FOR UPDATE", conn_fail.statements[0])

        # fail_job valid release clears lease_token & lease_expires_at
        conn_fail_ok = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"attempts": 2, "max_attempts": 10}]),
                _QueuedResponse(rowcount=1),
            ]
        )
        repo_fail_ok = PostgresRepository(
            connection_factory=lambda: conn_fail_ok, use_db_clock_for_leases=False
        )
        status = repo_fail_ok.fail_job("acme", "job-1", "tok-live", "timeout", 4.0, False, self.now)
        self.assertEqual(status, "PENDING")
        self.assertEqual(conn_fail_ok.commits, 1)
        self.assertIn("lease_token = NULL, lease_expires_at = NULL", conn_fail_ok.statements[1])
        self.assertIn("lease_expires_at > %s", conn_fail_ok.statements[1])

    def test_evaluation_snapshot_uses_repeatable_read_read_only(self) -> None:
        rule_row = _make_rule_row(state="ACTIVE", was_activated=True, now=self.now)
        joined_row = {
            **rule_row,
            "current_revision": 1,
            "sr_revision": 1,
            "sr_threshold_minor": 5000,
            "sr_valid_until": datetime(2030, 1, 1, 0, 0, 0, tzinfo=UTC),
            "sr_metadata_json": "{}",
            "sr_payload_digest": "sha256:" + "a" * 64,
            "sr_created_by": "pub-1",
            "sr_created_at": self.now,
        }

        conn_direct = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),  # SET TRANSACTION ...
                _QueuedResponse(rows=[joined_row]),
            ]
        )
        repo_direct = PostgresRepository(connection_factory=lambda: conn_direct)
        snap = repo_direct.get_active_rule_snapshot("acme", "r-1")
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap.current_revision, 1)
        self.assertEqual(snap.rule.state, RuleState.ACTIVE)
        self.assertEqual(
            conn_direct.statements[0],
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
        )
        self.assertEqual(conn_direct.commits, 1)
        self.assertFalse(
            any(
                re.match(r"^(INSERT|UPDATE|DELETE)\b", s, flags=re.IGNORECASE)
                for s in conn_direct.statements
            )
        )

        conn_scoped = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),  # SET TRANSACTION ...
                _QueuedResponse(rows=[joined_row]),
            ]
        )
        repo_scoped = PostgresRepository(connection_factory=lambda: conn_scoped)
        cands = repo_scoped.list_routing_candidates_snapshot("acme", "refund.reserve", "USD")
        self.assertEqual(len(cands), 1)
        self.assertEqual(
            conn_scoped.statements[0],
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
        )
        self.assertIn("was_activated = TRUE", conn_scoped.statements[1])
        self.assertEqual(conn_scoped.commits, 1)

    def test_compile_and_transition_lock_source_pointers_ascending_before_rule_versions(self) -> None:
        # 1) compile_rule_atomic: child uses src-z, parent uses src-a -> locks src-a BEFORE src-z,
        #    and locks BOTH source_pointers BEFORE locking rule_versions FOR UPDATE!
        parent_row = _make_rule_row(
            rule_id="r-parent",
            version=1,
            source_id="src-a",
            state="ACTIVE",
            was_activated=True,
            now=self.now,
        )
        parent_sr = _make_source_rev_row(source_id="src-a", revision=1, threshold_minor=5000, now=self.now)
        child_sr = _make_source_rev_row(source_id="src-z", revision=1, threshold_minor=4000, now=self.now)

        conn_compile = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"source_id": "src-a"}]),  # unlocked parent peek
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-a
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-z
                _QueuedResponse(rows=[parent_row]),  # lock parent rule_versions FOR UPDATE
                _QueuedResponse(rows=[parent_sr]),  # select parent source_revisions
                _QueuedResponse(rows=[child_sr]),  # select child source_revisions
                _QueuedResponse(rows=[]),  # select existing child rule_versions
                _QueuedResponse(rowcount=1),  # INSERT INTO rule_versions ON CONFLICT DO NOTHING
            ]
        )
        repo_compile = PostgresRepository(connection_factory=lambda: conn_compile)
        ri = RuleInput(
            source_id="src-z",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base/tool:refund.reserve",
            parent_rule_id="r-parent",
            parent_version=1,
        )
        rec, created = repo_compile.compile_rule_atomic(
            "acme", "r-child", 1, ri, "pub-1", self.now, _noop_inherit
        )
        self.assertTrue(created)
        self.assertEqual(rec.state, RuleState.SHADOW)

        ptr_locks = [
            (i, params)
            for i, (sql, params) in enumerate(conn_compile.executed)
            if "FROM source_pointers" in sql and "FOR UPDATE" in sql
        ]
        rv_locks = [
            (i, params)
            for i, (sql, params) in enumerate(conn_compile.executed)
            if "FROM rule_versions" in sql and "FOR UPDATE" in sql
        ]
        self.assertEqual([p[1][1] for p in ptr_locks], ["src-a", "src-z"])
        self.assertEqual(len(rv_locks), 1)
        self.assertLess(ptr_locks[-1][0], rv_locks[0][0])

        # 2) apply_transition_atomic: child (r-z, 1) with src-z, parent (r-a, 1) with src-a
        #    -> source_pointers locked in ascending [src-a, src-z] strictly before
        #    rule_versions locked in ascending [(r-a, 1), (r-z, 1)]!
        child_row = _make_rule_row(
            rule_id="r-z",
            version=1,
            source_id="src-z",
            state="SHADOW",
            scope_path="base/tool:refund.reserve",
            parent_rule_id="r-a",
            parent_version=1,
            now=self.now,
        )
        parent_row_a = _make_rule_row(
            rule_id="r-a",
            version=1,
            source_id="src-a",
            state="ACTIVE",
            was_activated=True,
            scope_path="base",
            now=self.now,
        )
        conn_tx = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[]),  # initial idempotency check
                _QueuedResponse(
                    rows=[
                        {
                            "source_id": "src-z",
                            "parent_rule_id": "r-a",
                            "parent_version": 1,
                            "created_by": "pub-1",
                        }
                    ]
                ),  # unlocked candidate peek
                _QueuedResponse(rows=[{"source_id": "src-a"}]),  # unlocked parent source peek
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-a
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-z
                _QueuedResponse(rows=[parent_row_a]),  # lock rule_versions (r-a, 1) FOR UPDATE
                _QueuedResponse(rows=[child_row]),  # lock rule_versions (r-z, 1) FOR UPDATE
                _QueuedResponse(rows=[]),  # post-lock idempotency re-check
                _QueuedResponse(rows=[child_sr]),  # candidate source_revision
                _QueuedResponse(rows=[]),  # other_active check
                _QueuedResponse(rows=[parent_sr]),  # parent source_revision
                _QueuedResponse(rows=[]),  # critical regression check
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions
                _QueuedResponse(rowcount=1),  # INSERT INTO rule_transitions
            ]
        )
        repo_tx = PostgresRepository(connection_factory=lambda: conn_tx)
        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        tr_digest = sha256_digest(tr.model_dump(mode="json"))

        seen_validator_args: list[Any] = []

        def _capture_validator(c_in: Any, c_thr: int, p_rec: Any, p_thr: int) -> None:
            seen_validator_args.append((c_in, c_thr, p_rec, p_thr))

        updated, tx_rec, created_tx = repo_tx.apply_transition_atomic(
            "acme",
            "r-z",
            1,
            "tx-1",
            tr,
            tr_digest,
            "rev-1",
            self.now,
            _capture_validator,
        )
        self.assertTrue(created_tx)
        self.assertEqual(updated.state, RuleState.ACTIVE)
        self.assertTrue(updated.was_activated)
        self.assertEqual(tx_rec.to_state, RuleState.ACTIVE)
        self.assertEqual(len(seen_validator_args), 1)
        self.assertIsInstance(seen_validator_args[0][0], RuleInput)

        tx_ptr_locks = [
            (i, params)
            for i, (sql, params) in enumerate(conn_tx.executed)
            if "FROM source_pointers" in sql and "FOR UPDATE" in sql
        ]
        tx_rv_locks = [
            (i, params)
            for i, (sql, params) in enumerate(conn_tx.executed)
            if "FROM rule_versions" in sql and "FOR UPDATE" in sql
        ]
        self.assertEqual([p[1][1] for p in tx_ptr_locks], ["src-a", "src-z"])
        self.assertEqual([(p[1][1], p[1][2]) for p in tx_rv_locks], [("r-a", 1), ("r-z", 1)])
        self.assertLess(tx_ptr_locks[-1][0], tx_rv_locks[0][0])

    def test_sqlstate_error_mapping_and_finite_float_guard(self) -> None:
        # 1) 23505 on uq_rule_versions_single_active -> ACTIVE_VERSION_EXISTS
        rule_row = _make_rule_row(rule_id="r-1", version=2, source_id="src-1", now=self.now)
        sr_row = _make_source_rev_row(source_id="src-1", revision=1, now=self.now)
        conn_active = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[]),  # idempotency
                _QueuedResponse(
                    rows=[
                        {
                            "source_id": "src-1",
                            "parent_rule_id": None,
                            "parent_version": None,
                            "created_by": "pub-1",
                        }
                    ]
                ),
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers
                _QueuedResponse(rows=[rule_row]),  # lock rule_versions
                _QueuedResponse(rows=[]),  # post-lock idempotency
                _QueuedResponse(rows=[sr_row]),  # source_revisions
                _QueuedResponse(rows=[]),  # other_active
                _QueuedResponse(rows=[]),  # critical regressions
                _QueuedResponse(
                    error=_FakePGError(
                        'duplicate key value violates unique constraint "uq_rule_versions_single_active"',
                        sqlstate="23505",
                        constraint_name="uq_rule_versions_single_active",
                    )
                ),
            ]
        )
        repo_active = PostgresRepository(connection_factory=lambda: conn_active)
        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        with self.assertRaises(ConflictError) as ctx:
            repo_active.apply_transition_atomic(
                "acme",
                "r-1",
                2,
                "tx-race",
                tr,
                sha256_digest(tr.model_dump(mode="json")),
                "rev-1",
                self.now,
                _noop_inherit,
            )
        self.assertEqual(ctx.exception.code, "ACTIVE_VERSION_EXISTS")
        self.assertEqual(conn_active.rollbacks, 1)

        # 2) 23505 on event_inbox PK vs sequence constraint
        ev = EventEnvelope(
            v=1,
            tenant_id="acme",
            producer="case_adapter",
            stream_id="s-1",
            seq=1,
            event_id="evt-1",
            run_id="run-1",
            occurred_at=self.now,
            type="tool.observed",
            data={"tool": "orders.read"},
        )
        ev_digest = sha256_digest(ev.model_dump(mode="json"))

        conn_ev_pk = RecordingConnection(
            responses=[
                _QueuedResponse(
                    error=_FakePGError(
                        'duplicate key value violates unique constraint "event_inbox_pkey"',
                        sqlstate="23505",
                        constraint_name="event_inbox_pkey",
                    )
                )
            ]
        )
        with self.assertRaises(ConflictError) as ctx:
            PostgresRepository(connection_factory=lambda: conn_ev_pk).ingest_event_atomic(
                ev, ev_digest, None, self.now
            )
        self.assertEqual(ctx.exception.code, "EVENT_KEY_COLLISION")

        conn_ev_seq = RecordingConnection(
            responses=[
                _QueuedResponse(
                    error=_FakePGError(
                        'duplicate key value violates unique constraint "event_inbox_tenant_id_producer_stream_id_seq_key"',
                        sqlstate="23505",
                        constraint_name="event_inbox_tenant_id_producer_stream_id_seq_key",
                    )
                )
            ]
        )
        with self.assertRaises(ConflictError) as ctx:
            PostgresRepository(connection_factory=lambda: conn_ev_seq).ingest_event_atomic(
                ev, ev_digest, None, self.now
            )
        self.assertEqual(ctx.exception.code, "SEQUENCE_CONFLICT")

        # 3) 23514 (CheckViolation) & 23502 (NotNullViolation) -> ValidationError, 23505 -> ConflictError
        base_cohort = {
            "cohort_id": "coh-1",
            "rule_id": "r-1",
            "candidate_version": 1,
            "use_case": "refunds",
            "model_revision": "m1",
            "tool_set": ["refund.reserve"],
            "source_id": "src-1",
            "source_revision": 1,
            "target_population": "all",
            "created_by": "rev-1",
            "created_at": self.now,
        }
        for sqlstate, expected_exc, expected_code in (
            ("23514", ValidationError, "INVALID_COHORT"),
            ("23502", ValidationError, "INVALID_COHORT"),
            ("23505", ConflictError, "COHORT_ALREADY_EXISTS"),
        ):
            c = RecordingConnection(
                responses=[_QueuedResponse(error=_FakePGError("err", sqlstate=sqlstate))]
            )
            with self.assertRaises(expected_exc) as ctx:
                PostgresRepository(connection_factory=lambda conn=c: conn).create_cohort(
                    "acme", base_cohort
                )
            self.assertEqual(ctx.exception.code, expected_code)
            self.assertEqual(c.rollbacks, 1)

        # 4) Non-finite floats rejected BEFORE any DB query executes
        conn_nan = RecordingConnection()
        repo_nan = PostgresRepository(connection_factory=lambda: conn_nan)
        with self.assertRaises(ValidationError) as ctx:
            repo_nan.create_cohort("acme", {**base_cohort, "decision_threshold": float("nan")})
        self.assertEqual(ctx.exception.code, "INVALID_COHORT")
        self.assertEqual(conn_nan.executed, [])

        with self.assertRaises(ValidationError) as ctx:
            repo_nan.record_pawl_assignment(
                "acme",
                "exp-1",
                {
                    "assignment_seq": 1,
                    "trial_id": "t1",
                    "baseline_score": float("inf"),
                    "assigned_at": self.now,
                },
            )
        self.assertEqual(ctx.exception.code, "INVALID_PAWL_TRIAL")
        self.assertEqual(conn_nan.executed, [])

        with self.assertRaises(ValidationError) as ctx:
            repo_nan.record_pawl_outcome(
                "acme", "exp-1", 1, float("nan"), False, 0.0, self.now, self.now
            )
        self.assertEqual(ctx.exception.code, "INVALID_PAWL_OUTCOME")
        self.assertEqual(conn_nan.executed, [])

        # 5) 23514 on record_pawl_outcome -> ValidationError("INVALID_PAWL_OUTCOME")
        conn_out_chk = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"?column?": 1}]),  # exp exists
                _QueuedResponse(rows=[{"outcome_recorded": False}]),  # trial locked
                _QueuedResponse(
                    error=_FakePGError("check violation", sqlstate="23514")
                ),
            ]
        )
        with self.assertRaises(ValidationError) as ctx:
            PostgresRepository(connection_factory=lambda: conn_out_chk).record_pawl_outcome(
                "acme", "exp-1", 1, 1.5, False, 0.0, self.now, self.now
            )
        self.assertEqual(ctx.exception.code, "INVALID_PAWL_OUTCOME")
        self.assertEqual(conn_out_chk.rollbacks, 1)

    def test_ruling5_single_audit_contract_and_bounded_identifiers(self) -> None:
        long_rule = "r" * 128
        long_tx = "t" * 128
        conns: list[RecordingConnection] = []

        def _factory() -> RecordingConnection:
            if not conns:
                c = RecordingConnection(
                    responses=[
                        _QueuedResponse(rows=[]),  # idempotency
                        _QueuedResponse(
                            rows=[
                                {
                                    "source_id": "src-1",
                                    "parent_rule_id": None,
                                    "parent_version": None,
                                    "created_by": "author-1",
                                }
                            ]
                        ),
                    ]
                )
            else:
                c = RecordingConnection(responses=[_QueuedResponse(rowcount=1)])
            conns.append(c)
            return c

        repo = PostgresRepository(connection_factory=_factory)
        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        with self.assertRaises(ForbiddenError) as ctx:
            repo.apply_transition_atomic(
                "acme",
                long_rule,
                1,
                long_tx,
                tr,
                sha256_digest(tr.model_dump(mode="json")),
                "author-1",
                self.now,
                _noop_inherit,
            )

        self.assertEqual(ctx.exception.code, "SELF_APPROVAL_FORBIDDEN")
        self.assertFalse(ctx.exception.security_event)
        # Business tx rolled back on conn[0]; independent audit tx committed on conn[1]
        self.assertEqual(len(conns), 2)
        self.assertEqual(conns[0].rollbacks, 1)
        self.assertEqual(conns[0].commits, 0)
        self.assertEqual(conns[1].commits, 1)
        self.assertEqual(conns[1].rollbacks, 0)
        audit_sql, audit_params = conns[1].executed[0]
        self.assertIn("INSERT INTO security_rejections", audit_sql)
        assert audit_params is not None
        endpoint = audit_params[4]
        self.assertLessEqual(len(endpoint), 256)
        self.assertTrue(endpoint.startswith("/v1/rules/"))

        # Storage-raised TENANT_MISMATCH errors keep security_event=True and do NOT persist audit rows
        conn_tm = RecordingConnection(responses=[_QueuedResponse(rowcount=1)])
        repo_tm = PostgresRepository(connection_factory=lambda: conn_tm)
        ev = EventEnvelope(
            v=1,
            tenant_id="acme",
            producer="case_adapter",
            stream_id="s-1",
            seq=1,
            event_id="evt-tm",
            run_id="run-1",
            occurred_at=self.now,
            type="tool.observed",
            data={"tool": "orders.read"},
        )
        bad_trace = RawTraceRecord(
            tenant_id="other",
            trace_record_id="tr-tm",
            run_id="run-1",
            tool="orders.read",
            occurred_at=self.now,
        )
        with self.assertRaises(ForbiddenError) as ctx:
            repo_tm.ingest_event_atomic(ev, sha256_digest(ev.model_dump(mode="json")), bad_trace, self.now)
        self.assertEqual(ctx.exception.code, "TENANT_MISMATCH")
        self.assertTrue(ctx.exception.security_event)
        self.assertEqual(conn_tm.rollbacks, 1)
        self.assertFalse(any("security_rejections" in s for s in conn_tm.statements))

        bad_exp = PawlExperimentRecord(
            tenant_id="other",
            experiment_id="exp-tm",
            subject_kind="SKILL",
            subject_id="skill-tm",
            subject_revision_digest="sha256:" + "3" * 64,
            mode="PAIRED",
            evaluator_version="v1",
            assignment_policy="paired",
            q_min=0.10,
            scale_bound=1.0,
            alpha=0.05,
            min_samples=20,
            authorized=False,
            created_by="rev-1",
            created_at=self.now,
        )
        with self.assertRaises(ForbiddenError) as ctx:
            repo_tm.register_pawl_experiment("acme", bad_exp)
        self.assertEqual(ctx.exception.code, "TENANT_MISMATCH")
        self.assertTrue(ctx.exception.security_event)

        bad_cert = PawlCertificateRecord(
            tenant_id="other",
            certificate_id="cert-tm",
            experiment_id="exp-tm",
            subject_kind="SKILL",
            subject_id="skill-tm",
            subject_revision_digest="sha256:" + "3" * 64,
            decision="PROBATION",
            diagnostic_code="UNDERPOWERED",
            sample_count=0,
            resolved_prefix_seq=0,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            alpha=0.05,
            error_scope="PER_EXPERIMENT",
            method="WSR_EB",
            retirement_recommended=False,
            issued_at=self.now,
        )
        with self.assertRaises(ForbiddenError) as ctx:
            repo_tm.save_pawl_certificate("acme", bad_cert)
        self.assertEqual(ctx.exception.code, "TENANT_MISMATCH")
        self.assertTrue(ctx.exception.security_event)

        # System quarantine bounds overlong review_id/reviewer_id/reason
        long_closure = [
            {
                "rule_id": long_rule,
                "version": 1,
                "source_id": "src-long",
                "parent_rule_id": None,
                "parent_version": None,
                "is_root": True,
            }
        ]
        conn_long = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=1),  # fenced UPDATE worker_jobs
                _QueuedResponse(rows=long_closure),  # pre-lock WITH RECURSIVE
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock source_pointers src-long
                _QueuedResponse(rows=long_closure),  # authoritative WITH RECURSIVE
                _QueuedResponse(rows=[{"rule_id": long_rule, "version": 1, "state": "ACTIVE"}]),
                _QueuedResponse(rowcount=1),  # UPDATE rule_versions
                _QueuedResponse(rowcount=1),  # INSERT INTO rule_transitions
            ]
        )
        repo_long = PostgresRepository(connection_factory=lambda: conn_long)
        self.assertTrue(
            repo_long.commit_job_result_atomic(
                "acme",
                "job-1",
                "tok-1",
                {"ok": True},
                JobEffectBatch(
                    system_quarantine_rule={
                        "rule_id": long_rule,
                        "version": 1,
                        "review_id": "x" * 200,
                        "reviewer_id": "y" * 200,
                        "reason": "z" * 600,
                    }
                ),
                self.now,
            )
        )
        _, tx_params = next(
            (sql, params)
            for sql, params in conn_long.executed
            if "INSERT INTO rule_transitions" in sql
        )
        assert tx_params is not None
        self.assertLessEqual(len(tx_params[3]), 128)  # transition_id
        self.assertLessEqual(len(tx_params[5]), 128)  # review_id
        self.assertLessEqual(len(tx_params[6]), 128)  # reviewer_id
        self.assertLessEqual(len(tx_params[7]), 512)  # reason

    def test_event_inbox_on_conflict_do_nothing_dedup_and_search_raw_traces_strpos(self) -> None:
        ev = EventEnvelope(
            v=1,
            tenant_id="acme",
            producer="case_adapter",
            stream_id="s-1",
            seq=1,
            event_id="evt-1",
            run_id="run-1",
            occurred_at=self.now,
            type="tool.observed",
            data={"tool": "orders.read"},
        )
        digest = sha256_digest(ev.model_dump(mode="json"))
        trace = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-1",
            run_id="run-1",
            tool="orders.read",
            occurred_at=self.now,
        )

        # ACCEPTED -> inserts event_inbox (ON CONFLICT DO NOTHING) + raw_traces
        conn_acc = RecordingConnection(
            responses=[_QueuedResponse(rowcount=1), _QueuedResponse(rowcount=1)]
        )
        res_acc = PostgresRepository(connection_factory=lambda: conn_acc).ingest_event_atomic(
            ev, digest, trace, self.now
        )
        self.assertEqual(res_acc.status, "ACCEPTED")
        self.assertIn("ON CONFLICT DO NOTHING", conn_acc.statements[0])
        self.assertIn("INSERT INTO raw_traces", conn_acc.statements[1])

        # DUPLICATE -> rowcount=0 + re-SELECT matching digest -> zero raw_traces write
        conn_dup = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),
                _QueuedResponse(rows=[{"canonical_digest": digest}]),
            ]
        )
        res_dup = PostgresRepository(connection_factory=lambda: conn_dup).ingest_event_atomic(
            ev, digest, trace, self.now
        )
        self.assertEqual(res_dup.status, "DUPLICATE")
        self.assertFalse(any("raw_traces" in s for s in conn_dup.statements))

        # EVENT_KEY_COLLISION -> rowcount=0 + different digest
        conn_col = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),
                _QueuedResponse(rows=[{"canonical_digest": "sha256:" + "f" * 64}]),
            ]
        )
        with self.assertRaises(ConflictError) as ctx:
            PostgresRepository(connection_factory=lambda: conn_col).ingest_event_atomic(
                ev, digest, trace, self.now
            )
        self.assertEqual(ctx.exception.code, "EVENT_KEY_COLLISION")

        # SEQUENCE_CONFLICT -> rowcount=0 + no row for event_id
        conn_seq = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),
                _QueuedResponse(rows=[]),
            ]
        )
        with self.assertRaises(ConflictError) as ctx:
            PostgresRepository(connection_factory=lambda: conn_seq).ingest_event_atomic(
                ev, digest, trace, self.now
            )
        self.assertEqual(ctx.exception.code, "SEQUENCE_CONFLICT")

        # search_raw_traces uses PostgreSQL STRPOS (not SQLite INSTR) and Python bool
        conn_search = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),  # SET TRANSACTION
                _QueuedResponse(rows=[]),
            ]
        )
        PostgresRepository(connection_factory=lambda: conn_search).search_raw_traces(
            "acme",
            tool="orders.read",
            workflow="wf-1",
            result_status="OK",
            independent_success=True,
            query="Needle",
            limit=25,
        )
        sql, params = conn_search.executed[1]
        self.assertIn("STRPOS(LOWER(", sql)
        self.assertNotIn("INSTR(", sql)
        assert params is not None
        self.assertIs(params[4], True)

    def test_cohort_pawl_and_locking_contracts(self) -> None:
        # add_pairs locks eval_cohorts FOR UPDATE
        conn_pairs = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"status": "FROZEN"}]),
                _QueuedResponse(rowcount=1),
            ]
        )
        pair = PairRecordInput(
            pair_id="p-1",
            case_id="c-1",
            split="EVAL",
            split_group="g-1",
            branch_order="WITH_FIRST",
            inputs_equivalent=True,
            with_advice_correct=True,
            without_advice_correct=False,
            oracle_type="FIXED_EXPECTED",
        )
        added = PostgresRepository(connection_factory=lambda: conn_pairs).add_pairs(
            "acme", "coh-1", [pair], self.now
        )
        self.assertEqual(added, 1)
        self.assertIn("FROM eval_cohorts", conn_pairs.statements[0])
        self.assertIn("FOR UPDATE", conn_pairs.statements[0])

        # finalize_cohort_atomic locks eval_cohorts FOR UPDATE, verifies sample_count, seals, and enqueues job
        conn_fin = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"status": "FROZEN", "sample_count": 1}]),
                _QueuedResponse(rows=[{"cnt": 1}]),
                _QueuedResponse(rowcount=1),
                _QueuedResponse(rowcount=1),
            ]
        )
        job = PostgresRepository(connection_factory=lambda: conn_fin).finalize_cohort_atomic(
            "acme", "coh-1", self.now
        )
        self.assertEqual(job.status, JobStatus.PENDING)
        self.assertIn("FOR UPDATE", conn_fin.statements[0])
        self.assertIn("SELECT COUNT(*) AS cnt FROM mem_pairs", conn_fin.statements[1])
        self.assertIn("UPDATE eval_cohorts SET status = 'SEALED'", conn_fin.statements[2])
        self.assertIn("INSERT INTO worker_jobs", conn_fin.statements[3])

        # finalize_cohort_atomic rejects under-filled cohorts with COHORT_SAMPLE_COUNT_MISMATCH
        conn_mismatch = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"status": "FROZEN", "sample_count": 100}]),
                _QueuedResponse(rows=[{"cnt": 20}]),
            ]
        )
        with self.assertRaises(ConflictError) as ctx_mm:
            PostgresRepository(connection_factory=lambda: conn_mismatch).finalize_cohort_atomic(
                "acme", "coh-1", self.now
            )
        self.assertEqual(ctx_mm.exception.code, "COHORT_SAMPLE_COUNT_MISMATCH")

        # add_pairs maps 23505 on uq_mem_pairs_cohort_case -> DUPLICATE_CASE_ID
        conn_dup_case = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"status": "FROZEN"}]),
                _QueuedResponse(
                    error=_FakePGError(
                        'duplicate key value violates unique constraint "uq_mem_pairs_cohort_case"',
                        sqlstate="23505",
                        constraint_name="uq_mem_pairs_cohort_case",
                    )
                ),
            ]
        )
        with self.assertRaises(ConflictError) as ctx_dc:
            PostgresRepository(connection_factory=lambda: conn_dup_case).add_pairs(
                "acme", "coh-1", [pair], self.now
            )
        self.assertEqual(ctx_dc.exception.code, "DUPLICATE_CASE_ID")

    def test_all_remaining_read_write_methods_and_deserializers(self) -> None:
        sr_row = _make_source_rev_row(now=self.now)
        rule_row = _make_rule_row(state="ACTIVE", was_activated=True, now=self.now)
        tx_row = {
            "tenant_id": "acme",
            "rule_id": "r-1",
            "version": 1,
            "transition_id": "tx-1",
            "from_state": "SHADOW",
            "to_state": "ACTIVE",
            "review_id": "rev-1",
            "reviewer_id": "reviewer-1",
            "reason": "ok",
            "request_digest": "sha256:" + "b" * 64,
            "created_at": self.now,
        }
        rej_row = {
            "rejection_id": "rej-1",
            "auth_tenant_id": "acme",
            "auth_subject": "sub-1",
            "reason_code": "TENANT_MISMATCH",
            "endpoint": "/v1/events",
            "occurred_at": self.now,
            "sanitized_context_json": '{"field":"tenant_id"}',
        }
        coh_row = {
            "tenant_id": "acme",
            "cohort_id": "coh-1",
            "rule_id": "r-1",
            "candidate_version": 1,
            "use_case": "refunds",
            "model_revision": "m1",
            "tool_set_json": '["refund.reserve"]',
            "source_id": "src-1",
            "source_revision": 1,
            "target_population": "all",
            "sample_count": 100,
            "decision_threshold": 0.05,
            "min_pairs": 20,
            "status": "FROZEN",
            "summary_json": None,
            "created_by": "rev-1",
            "created_at": self.now,
            "updated_at": self.now,
        }
        pair_row = {
            "tenant_id": "acme",
            "cohort_id": "coh-1",
            "pair_id": "p-1",
            "case_id": "c-1",
            "split": "EVAL",
            "split_group": "g-1",
            "branch_order": "WITH_FIRST",
            "inputs_equivalent": True,
            "with_advice_correct": True,
            "without_advice_correct": False,
            "critical_regression": False,
            "exclusion_reason": None,
            "extra_reviews": 1,
            "cost_delta_minor": 100,
            "latency_delta_ms": 5,
            "oracle_type": "FIXED_EXPECTED",
            "recorded_at": self.now,
        }
        exp_row = {
            "tenant_id": "acme",
            "experiment_id": "exp-1",
            "subject_kind": "SKILL",
            "subject_id": "skill-1",
            "subject_revision_digest": "sha256:" + "c" * 64,
            "mode": "PAIRED",
            "evaluator_version": "v1",
            "assignment_policy": "paired",
            "q_min": 0.1,
            "scale_bound": 1.0,
            "alpha": 0.05,
            "error_scope": "PER_EXPERIMENT",
            "min_samples": 20,
            "authorized": True,
            "created_by": "rev-1",
            "created_at": self.now,
        }
        trial_row = {
            "tenant_id": "acme",
            "experiment_id": "exp-1",
            "assignment_seq": 1,
            "trial_id": "tr-1",
            "eligible": True,
            "withholding_prob": 0.2,
            "withheld": False,
            "baseline_score": 0.5,
            "assigned_at": self.now,
            "outcome_recorded": True,
            "reward": 0.9,
            "critical_regression": False,
            "outcome_delay_s": 1.0,
            "recorded_at": self.now,
            "outcome_matured_at": self.now + timedelta(seconds=1),
        }
        cert_row = {
            "tenant_id": "acme",
            "certificate_id": "cert-1",
            "experiment_id": "exp-1",
            "subject_kind": "SKILL",
            "subject_id": "skill-1",
            "subject_revision_digest": "sha256:" + "c" * 64,
            "decision": "PROBATION",
            "diagnostic_code": "UNDERPOWERED",
            "sample_count": 1,
            "resolved_prefix_seq": 1,
            "pending_count": 0,
            "unresolved_gaps": 0,
            "ineligible_count": 0,
            "critical_regressions": 0,
            "mean_lift": 0.2,
            "lcb": -0.1,
            "ucb": 0.5,
            "alpha": 0.05,
            "error_scope": "PER_EXPERIMENT",
            "method": "WSR_EB",
            "retirement_recommended": False,
            "issued_at": self.now,
        }
        job_row = {
            "job_id": "job-read-1",
            "tenant_id": "acme",
            "job_type": "DRIFT_PROBE",
            "payload_json": '{"source_id":"src-1"}',
            "status": "PENDING",
            "attempts": 0,
            "max_attempts": 10,
            "lease_token": None,
            "lease_expires_at": None,
            "available_at": self.now,
            "last_error": None,
            "result_json": None,
            "created_at": self.now,
            "updated_at": self.now,
        }

        def _run_read(
            rows: list[dict[str, Any]], fn: Callable[[PostgresRepository], Any]
        ) -> tuple[Any, RecordingConnection]:
            c = RecordingConnection(
                responses=[_QueuedResponse(rowcount=0), _QueuedResponse(rows=rows)]
            )
            res = fn(PostgresRepository(connection_factory=lambda: c))
            self.assertEqual(
                c.statements[0],
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
            )
            self.assertEqual(c.commits, 1)
            return res, c

        src_res, _ = _run_read([{**sr_row, "current_revision": 1}], lambda r: r.get_source("acme", "src-1"))
        self.assertEqual(src_res[0], 1)
        self.assertEqual(src_res[1].threshold_minor, 5000)

        rev_res, _ = _run_read([sr_row], lambda r: r.get_source_revision("acme", "src-1", 1))
        self.assertEqual(rev_res.revision, 1)

        rv_res, _ = _run_read([rule_row], lambda r: r.get_rule_version("acme", "r-1", 1))
        self.assertEqual(rv_res.state, RuleState.ACTIVE)

        txs_res, _ = _run_read([tx_row], lambda r: r.list_rule_transitions("acme", "r-1", 1))
        self.assertEqual(len(txs_res), 1)
        self.assertEqual(txs_res[0].transition_id, "tx-1")

        rejs_res, _ = _run_read([rej_row], lambda r: r.list_security_rejections("acme"))
        self.assertEqual(rejs_res[0].reason_code, "TENANT_MISMATCH")

        coh_res, _ = _run_read([coh_row], lambda r: r.get_cohort("acme", "coh-1"))
        self.assertEqual(coh_res["tool_set"], ["refund.reserve"])

        pairs_res, _ = _run_read([pair_row], lambda r: r.list_pairs("acme", "coh-1"))
        self.assertEqual(pairs_res[0]["pair_id"], "p-1")

        r_pairs_res, _ = _run_read([pair_row], lambda r: r.list_pairs_for_rule("acme", "r-1", 1))
        self.assertEqual(len(r_pairs_res), 1)

        exp_res, _ = _run_read([exp_row], lambda r: r.get_pawl_experiment("acme", "exp-1"))
        self.assertEqual(exp_res.experiment_id, "exp-1")

        trials_res, _ = _run_read([trial_row], lambda r: r.list_pawl_trials("acme", "exp-1"))
        self.assertEqual(trials_res[0]["reward"], 0.9)

        certs_res, _ = _run_read([cert_row], lambda r: r.list_pawl_certificates("acme", "SKILL", "skill-1"))
        self.assertEqual(certs_res[0].certificate_id, "cert-1")

        job_res, _ = _run_read([job_row], lambda r: r.get_job("acme", "job-read-1"))
        self.assertEqual(job_res.job_id, "job-read-1")

        # Write paths: register_pawl_experiment, record_pawl_assignment, record_pawl_outcome,
        # save_pawl_certificate, insert_raw_trace, enqueue_job, renew_job_lease (FakeClock mode)
        conn_w = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=1),  # register_pawl_experiment
                _QueuedResponse(rows=[{"?column?": 1}]),  # exp check
                _QueuedResponse(rows=[trial_row], rowcount=1),  # record_pawl_assignment
                _QueuedResponse(rows=[{"?column?": 1}]),  # exp check
                _QueuedResponse(rows=[{"outcome_recorded": False}]),  # lock trial FOR UPDATE
                _QueuedResponse(rows=[trial_row], rowcount=1),  # update outcome RETURNING *
                _QueuedResponse(rowcount=1),  # save_pawl_certificate
                _QueuedResponse(rowcount=1),  # insert_raw_trace
                _QueuedResponse(rowcount=1),  # enqueue_job
                _QueuedResponse(rowcount=1),  # renew_job_lease (use_db_clock_for_leases=False)
            ]
        )
        repo_w = PostgresRepository(
            connection_factory=lambda: conn_w, use_db_clock_for_leases=False
        )
        exp_obj = PawlExperimentRecord(
            tenant_id="acme",
            experiment_id="exp-1",
            subject_kind="SKILL",
            subject_id="skill-1",
            subject_revision_digest="sha256:" + "c" * 64,
            mode="PAIRED",
            evaluator_version="v1",
            assignment_policy="paired",
            q_min=0.1,
            scale_bound=1.0,
            alpha=0.05,
            min_samples=20,
            authorized=True,
            created_by="rev-1",
            created_at=self.now,
        )
        self.assertEqual(repo_w.register_pawl_experiment("acme", exp_obj).experiment_id, "exp-1")
        assigned = repo_w.record_pawl_assignment(
            "acme",
            "exp-1",
            {
                "assignment_seq": 1,
                "trial_id": "tr-1",
                "baseline_score": 0.5,
                "assigned_at": self.now,
            },
        )
        self.assertEqual(assigned["trial_id"], "tr-1")
        out = repo_w.record_pawl_outcome(
            "acme", "exp-1", 1, 0.9, False, 1.0, self.now, self.now + timedelta(seconds=1)
        )
        self.assertTrue(out["outcome_recorded"])
        repo_w.save_pawl_certificate(
            "acme",
            PawlCertificateRecord(
                tenant_id="acme",
                certificate_id="cert-1",
                experiment_id="exp-1",
                subject_kind="SKILL",
                subject_id="skill-1",
                subject_revision_digest="sha256:" + "c" * 64,
                decision="PROBATION",
                diagnostic_code="UNDERPOWERED",
                sample_count=1,
                resolved_prefix_seq=1,
                pending_count=0,
                unresolved_gaps=0,
                ineligible_count=0,
                critical_regressions=0,
                mean_lift=0.2,
                lcb=-0.1,
                ucb=0.5,
                alpha=0.05,
                error_scope="PER_EXPERIMENT",
                method="WSR_EB",
                retirement_recommended=False,
                issued_at=self.now,
            ),
        )
        repo_w.insert_raw_trace(
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-ins-1",
                run_id="run-1",
                tool="orders.read",
                occurred_at=self.now,
            )
        )
        enq = repo_w.enqueue_job("acme", "DRIFT_PROBE", {"source_id": "src-1"}, self.now)
        self.assertEqual(enq.status, JobStatus.PENDING)
        self.assertTrue(repo_w.renew_job_lease("acme", enq.job_id, "tok-1", self.now, 30))
        self.assertIn("lease_expires_at > %s", conn_w.statements[-1])
        self.assertNotIn("clock_timestamp()", conn_w.statements[-1])

        # Verify DSN-owned connection pool reuses idle connections and closes them on repo.close()
        opened: list[RecordingConnection] = []
        pool_repo = PostgresRepository(dsn="postgresql://stub")

        def _fake_open() -> RecordingConnection:
            c = RecordingConnection(
                responses=[
                    _QueuedResponse(rowcount=0),
                    _QueuedResponse(rows=[]),
                    _QueuedResponse(rowcount=0),
                    _QueuedResponse(rows=[]),
                ]
            )
            opened.append(c)
            return c

        pool_repo._open_dsn_connection = _fake_open  # type: ignore[method-assign]
        with pool_repo as managed:
            self.assertIsNone(managed.get_source("acme", "missing-1"))
            self.assertIsNone(managed.get_source("acme", "missing-2"))
            self.assertEqual(len(opened), 1)
            self.assertFalse(opened[0].closed)
        self.assertTrue(opened[0].closed)

    def test_enqueue_and_finalize_use_db_clock_timestamp_and_returning(self) -> None:
        db_ts = self.now + timedelta(seconds=42)

        # 1) enqueue_job with use_db_clock_for_leases=True uses clock_timestamp() & RETURNING
        conn_enq = RecordingConnection(
            responses=[
                _QueuedResponse(
                    rows=[{"available_at": db_ts, "created_at": db_ts, "updated_at": db_ts}]
                )
            ]
        )
        repo_db = PostgresRepository(
            connection_factory=lambda: conn_enq, use_db_clock_for_leases=True
        )
        enq = repo_db.enqueue_job("acme", "DRIFT_PROBE", {"source_id": "*"}, self.now)
        self.assertIn("clock_timestamp()", conn_enq.statements[0])
        self.assertIn("RETURNING available_at, created_at, updated_at", conn_enq.statements[0])
        self.assertEqual(enq.available_at, db_ts)
        self.assertEqual(enq.created_at, db_ts)
        self.assertEqual(enq.updated_at, db_ts)

        # 2) finalize_cohort_atomic with use_db_clock_for_leases=True uses clock_timestamp() & RETURNING
        conn_fin = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"status": "FROZEN", "sample_count": 1}]),
                _QueuedResponse(rows=[{"cnt": 1}]),
                _QueuedResponse(rowcount=1),
                _QueuedResponse(
                    rows=[{"available_at": db_ts, "created_at": db_ts, "updated_at": db_ts}]
                ),
            ]
        )
        repo_fin = PostgresRepository(
            connection_factory=lambda: conn_fin, use_db_clock_for_leases=True
        )
        fin_job = repo_fin.finalize_cohort_atomic("acme", "coh-dbclk", self.now)
        self.assertIn("clock_timestamp()", conn_fin.statements[3])
        self.assertIn("RETURNING available_at, created_at, updated_at", conn_fin.statements[3])
        self.assertEqual(fin_job.available_at, db_ts)
        self.assertEqual(fin_job.created_at, db_ts)
        self.assertEqual(fin_job.updated_at, db_ts)

        # 3) finalize_cohort_atomic with use_db_clock_for_leases=False binds explicit now_utc
        conn_fin_fake = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"status": "FROZEN", "sample_count": 1}]),
                _QueuedResponse(rows=[{"cnt": 1}]),
                _QueuedResponse(rowcount=1),
                _QueuedResponse(rowcount=1),
            ]
        )
        repo_fin_fake = PostgresRepository(
            connection_factory=lambda: conn_fin_fake, use_db_clock_for_leases=False
        )
        fin_fake = repo_fin_fake.finalize_cohort_atomic("acme", "coh-fakeclk", self.now)
        self.assertNotIn("clock_timestamp()", conn_fin_fake.statements[3])
        self.assertEqual(fin_fake.available_at, self.now)

    def test_fail_job_eval_cohort_marks_sealed_cohort_failed_and_fences_expired_lease(self) -> None:
        # 1) Permanent reject on EVAL_COHORT updates eval_cohorts to FAILED in same transaction
        conn_rej = RecordingConnection(
            responses=[
                _QueuedResponse(
                    rows=[
                        {
                            "job_type": "EVAL_COHORT",
                            "payload_json": '{"cohort_id":"coh-leak"}',
                            "attempts": 1,
                            "max_attempts": 10,
                        }
                    ]
                ),
                _QueuedResponse(rowcount=1),  # UPDATE worker_jobs
                _QueuedResponse(rowcount=1),  # UPDATE eval_cohorts
            ]
        )
        repo_rej = PostgresRepository(
            connection_factory=lambda: conn_rej, use_db_clock_for_leases=True
        )
        status_rej = repo_rej.fail_job(
            "acme",
            "job-eval-1",
            "tok-live",
            "SPLIT_LEAKAGE_DETECTED: Leakage across splits",
            None,
            True,
            self.now,
        )
        self.assertEqual(status_rej, "REJECTED")
        self.assertEqual(conn_rej.commits, 1)
        self.assertEqual(len(conn_rej.statements), 3)
        self.assertIn("UPDATE eval_cohorts SET status = 'FAILED'", conn_rej.statements[2])
        self.assertIn("AND status = 'SEALED'", conn_rej.statements[2])
        summary_param = conn_rej.executed[2][1]
        assert summary_param is not None
        self.assertEqual(
            json.loads(summary_param[0]),
            {"error_code": "SPLIT_LEAKAGE_DETECTED", "message": "Leakage across splits"},
        )

        # 2) 10-attempt PARKED EVAL_COHORT updates eval_cohorts to FAILED without leaking raw error text
        conn_park = RecordingConnection(
            responses=[
                _QueuedResponse(
                    rows=[
                        {
                            "job_type": "EVAL_COHORT",
                            "payload_json": '{"cohort_id":"coh-park"}',
                            "attempts": 10,
                            "max_attempts": 10,
                        }
                    ]
                ),
                _QueuedResponse(rowcount=1),
                _QueuedResponse(rowcount=1),
            ]
        )
        repo_park = PostgresRepository(
            connection_factory=lambda: conn_park, use_db_clock_for_leases=True
        )
        status_park = repo_park.fail_job(
            "acme",
            "job-eval-2",
            "tok-live",
            "RuntimeError: password=pg-secret-123",
            5.0,
            False,
            self.now,
        )
        self.assertEqual(status_park, "PARKED")
        self.assertEqual(conn_park.commits, 1)
        self.assertIn("UPDATE eval_cohorts SET status = 'FAILED'", conn_park.statements[2])
        park_summary = json.loads(conn_park.executed[2][1][0])  # type: ignore[index]
        self.assertEqual(park_summary["error_code"], "EVAL_COHORT_PARKED")
        self.assertNotIn("pg-secret-123", str(park_summary))

        # 3) Expired lease (UPDATE rowcount=0) rolls back and NEVER touches eval_cohorts
        conn_lost = RecordingConnection(
            responses=[
                _QueuedResponse(
                    rows=[
                        {
                            "job_type": "EVAL_COHORT",
                            "payload_json": '{"cohort_id":"coh-lost"}',
                            "attempts": 10,
                            "max_attempts": 10,
                        }
                    ]
                ),
                _QueuedResponse(rowcount=0),  # lease expired between SELECT and UPDATE
            ]
        )
        repo_lost = PostgresRepository(
            connection_factory=lambda: conn_lost, use_db_clock_for_leases=True
        )
        self.assertIsNone(
            repo_lost.fail_job("acme", "job-eval-3", "tok-expired", "boom", 0.0, True, self.now)
        )
        self.assertEqual(conn_lost.rollbacks, 1)
        self.assertEqual(conn_lost.commits, 0)
        self.assertFalse(any("UPDATE eval_cohorts" in s for s in conn_lost.statements))

    def test_lease_job_for_tenant_and_pool_closed_broken_guards(self) -> None:
        # 1) lease_job_for_tenant filters strictly by tenant_id & job_id with FOR UPDATE SKIP LOCKED
        leased_row = {
            "job_id": "job-target-1",
            "tenant_id": "acme",
            "job_type": "EVAL_COHORT",
            "payload_json": '{"cohort_id":"coh-1"}',
            "status": "LEASED",
            "attempts": 1,
            "max_attempts": 10,
            "lease_token": "tok-1",
            "lease_expires_at": self.now + timedelta(seconds=30),
            "available_at": self.now,
            "last_error": None,
            "result_json": None,
            "created_at": self.now,
            "updated_at": self.now,
        }
        conn_t = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"job_id": "job-target-1"}]),
                _QueuedResponse(rows=[leased_row]),
            ]
        )
        repo_t = PostgresRepository(
            connection_factory=lambda: conn_t, use_db_clock_for_leases=True
        )
        claimed = repo_t.lease_job_for_tenant("acme", "job-target-1", self.now, 30)
        assert claimed is not None
        self.assertEqual(claimed.job_id, "job-target-1")
        self.assertIn("WHERE tenant_id = %s AND job_id = %s", conn_t.statements[0])
        self.assertIn("FOR UPDATE SKIP LOCKED", conn_t.statements[0])
        self.assertIn("clock_timestamp()", conn_t.statements[0])

        # 2) Closed repository raises RuntimeError on subsequent operations
        repo_t.close()
        with self.assertRaisesRegex(RuntimeError, "PostgresRepository is closed"):
            repo_t.get_job("acme", "job-target-1")

        # 3) Pooled connections with broken=True are discarded in both _acquire_connection & _release_connection
        broken_pooled = RecordingConnection()
        broken_pooled.broken = True  # type: ignore[attr-defined]
        healthy_fresh = RecordingConnection(
            responses=[
                _QueuedResponse(rowcount=0),
                _QueuedResponse(rows=[]),
            ]
        )
        opened: list[RecordingConnection] = []
        pool_repo = PostgresRepository(dsn="postgresql://stub")
        pool_repo._pool.put_nowait(broken_pooled)

        def _open_next() -> RecordingConnection:
            opened.append(healthy_fresh)
            return healthy_fresh

        pool_repo._open_dsn_connection = _open_next  # type: ignore[method-assign]
        self.assertIsNone(pool_repo.get_source("acme", "missing"))
        self.assertTrue(broken_pooled.closed)
        self.assertEqual(len(opened), 1)

        # Acquiring, marking broken, and releasing discards & closes conn without returning it to pool
        conn_out, owned = pool_repo._acquire_connection()
        self.assertIs(conn_out, healthy_fresh)
        self.assertTrue(owned)
        conn_out.broken = True
        pool_repo._release_connection(conn_out, owned=owned)
        self.assertTrue(healthy_fresh.closed)
        self.assertTrue(pool_repo._pool.empty())
        pool_repo.close()

    def test_snapshot_resolves_ancestor_chain_effective_valid_until_and_staleness(self) -> None:
        exp_parent = self.now + timedelta(seconds=30)
        exp_child = self.now + timedelta(hours=1)
        child_row = {
            **_make_rule_row(
                rule_id="r-child",
                version=1,
                source_id="src-child",
                state="ACTIVE",
                was_activated=True,
                scope_path="base/tool:refund.reserve/workflow:vip",
                parent_rule_id="r-parent",
                parent_version=1,
                now=self.now,
            ),
            "current_revision": 1,
            "sr_revision": 1,
            "sr_threshold_minor": 3000,
            "sr_valid_until": exp_child,
            "sr_metadata_json": "{}",
            "sr_payload_digest": "sha256:" + ("c" * 64),
            "sr_created_by": "pub-1",
            "sr_created_at": self.now,
        }
        ancestor_rows = [
            {
                "rule_id": "r-parent",
                "version": 1,
                "parent_rule_id": None,
                "parent_version": None,
                "state": "ACTIVE",
                "source_revision": 1,
                "current_revision": 1,
                "sr_valid_until": exp_parent,
                "depth": 1,
            }
        ]
        conn_fresh = RecordingConnection(
            responses=[
                _QueuedResponse(),  # SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY
                _QueuedResponse(rows=[child_row]),
                _QueuedResponse(rows=ancestor_rows),
            ]
        )
        repo_fresh = PostgresRepository(connection_factory=lambda: conn_fresh)
        snap = repo_fresh.get_active_rule_snapshot("acme", "r-child")
        assert snap is not None
        self.assertFalse(snap.ancestor_stale)
        self.assertEqual(snap.effective_valid_until, exp_parent)
        self.assertTrue(any("WITH RECURSIVE chain" in sql for sql in conn_fresh.statements))

        # Inactive ancestor marks ancestor_stale=True inside the same REPEATABLE READ READ ONLY snapshot
        retired_ancestor = [{**ancestor_rows[0], "state": "RETIRED"}]
        conn_stale = RecordingConnection(
            responses=[
                _QueuedResponse(),  # SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY
                _QueuedResponse(rows=[child_row]),
                _QueuedResponse(rows=retired_ancestor),
            ]
        )
        repo_stale = PostgresRepository(connection_factory=lambda: conn_stale)
        cands = repo_stale.list_routing_candidates_snapshot("acme", "refund.reserve", "USD")
        self.assertEqual(len(cands), 1)
        self.assertTrue(cands[0].ancestor_stale)
        self.assertEqual(cands[0].effective_valid_until, exp_parent)

        # Multi-hop grandparent (r-a, src-a) -> parent (r-m, src-m) -> child (r-z, src-z)
        # compile_rule_atomic locks source_pointers ascending [src-a, src-m, src-z] before
        # locking ancestor rule_versions ascending [(r-a, 1), (r-m, 1)]
        gp_row = _make_rule_row(
            rule_id="r-a",
            version=1,
            source_id="src-a",
            state="ACTIVE",
            was_activated=True,
            scope_path="base",
            now=self.now,
        )
        mid_row = _make_rule_row(
            rule_id="r-m",
            version=1,
            source_id="src-m",
            state="ACTIVE",
            was_activated=True,
            scope_path="base/tool:refund.reserve",
            parent_rule_id="r-a",
            parent_version=1,
            now=self.now,
        )
        gp_sr = _make_source_rev_row(source_id="src-a", revision=1, threshold_minor=5000, now=self.now)
        mid_sr = _make_source_rev_row(source_id="src-m", revision=1, threshold_minor=3000, now=self.now)
        leaf_sr = _make_source_rev_row(source_id="src-z", revision=1, threshold_minor=2000, now=self.now)
        conn_2hop = RecordingConnection(
            responses=[
                _QueuedResponse(rows=[{"source_id": "src-m", "parent_rule_id": "r-a", "parent_version": 1}]),
                _QueuedResponse(rows=[{"source_id": "src-a", "parent_rule_id": None, "parent_version": None}]),
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock src-a
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock src-m
                _QueuedResponse(rows=[{"current_revision": 1}]),  # lock src-z
                _QueuedResponse(rows=[gp_row]),  # lock (r-a, 1)
                _QueuedResponse(rows=[mid_row]),  # lock (r-m, 1)
                _QueuedResponse(rows=[mid_sr]),  # depth 0 ancestor sr (r-m)
                _QueuedResponse(rows=[gp_sr]),  # depth 1 ancestor sr (r-a)
                _QueuedResponse(rows=[leaf_sr]),  # leaf sr (src-z)
                _QueuedResponse(rows=[]),  # existing check
                _QueuedResponse(rowcount=1),  # INSERT
            ]
        )
        repo_2hop = PostgresRepository(connection_factory=lambda: conn_2hop)
        ri_2hop = RuleInput(
            source_id="src-z",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base/tool:refund.reserve/workflow:vip",
            parent_rule_id="r-m",
            parent_version=1,
        )
        rec_2hop, created_2hop = repo_2hop.compile_rule_atomic(
            "acme", "r-z", 1, ri_2hop, "pub-1", self.now, _noop_inherit
        )
        self.assertTrue(created_2hop)
        self.assertEqual(rec_2hop.state, RuleState.SHADOW)
        p_locks = [
            (i, params)
            for i, (sql, params) in enumerate(conn_2hop.executed)
            if "FROM source_pointers" in sql and "FOR UPDATE" in sql
        ]
        r_locks = [
            (i, params)
            for i, (sql, params) in enumerate(conn_2hop.executed)
            if "FROM rule_versions" in sql and "FOR UPDATE" in sql
        ]
        self.assertEqual([p[1][1] for p in p_locks], ["src-a", "src-m", "src-z"])
        self.assertEqual([(p[1][1], p[1][2]) for p in r_locks], [("r-a", 1), ("r-m", 1)])
        self.assertLess(p_locks[-1][0], r_locks[0][0])


if __name__ == "__main__":
    unittest.main()
