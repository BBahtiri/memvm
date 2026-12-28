"""Tests for packaged 13-table migrations, storage protocol, clocks, and SQLite adapter."""

from __future__ import annotations

import importlib.resources
import re
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from memvm.core.canonical import format_sqlite_utc, sha256_digest
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from memvm.core.models import (
    EventEnvelope,
    JobStatus,
    PairRecordInput,
    PawlCertificateRecord,
    PawlExperimentRecord,
    PreconditionClause,
    RawTraceRecord,
    RuleInput,
    SourcePublishRequest,
    TransitionRequest,
)
from memvm.storage.protocol import (
    FakeClock,
    JobEffectBatch,
    StorageRepository,
    SystemClock,
)
from memvm.storage.sqlite import SQLiteRepository


def _noop_inherit(*_args):
    return None


EXPECTED_TABLES = frozenset(
    {
        "source_pointers",
        "source_revisions",
        "rule_versions",
        "rule_transitions",
        "event_inbox",
        "security_rejections",
        "eval_cohorts",
        "mem_pairs",
        "pawl_experiments",
        "pawl_trials",
        "pawl_certificates",
        "raw_traces",
        "worker_jobs",
    }
)


class TestSQLiteStorage(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "memvm.db"
        self.repo = SQLiteRepository(self.db_path)
        self.repo.apply_migrations()
        self.now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)

    def tearDown(self):
        self.repo.close()
        self.tmpdir.cleanup()

    def _publish_source(
        self,
        tenant_id: str,
        source_id: str,
        revision: int = 1,
        threshold_minor: int = 5000,
        valid_until: datetime | str = "2030-01-01T00:00:00Z",
        actor: str = "pub-1",
        now: datetime | None = None,
    ):
        req = SourcePublishRequest(
            revision=revision,
            threshold_minor=threshold_minor,
            valid_until=valid_until,
        )
        digest = sha256_digest(req.model_dump(mode="json"))
        return self.repo.publish_source_atomic(
            tenant_id, source_id, req, digest, actor, now or self.now
        )

    def test_packaged_migrations_contain_all_13_tables_and_indexes_for_both_dialects(self):
        for dialect in ("sqlite", "postgres"):
            sql_resource = importlib.resources.files("memvm.storage").joinpath(
                "migrations", dialect, "001_initial.sql"
            )
            sql_text = sql_resource.read_text(encoding="utf-8")
            tables = set(
                re.findall(
                    r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_]+)",
                    sql_text,
                    flags=re.IGNORECASE,
                )
            )
            self.assertEqual(tables, EXPECTED_TABLES, msg=f"Table mismatch for dialect={dialect}")
            for index_name in (
                "uq_rule_versions_single_active",
                "idx_rule_versions_source_live",
                "idx_rule_versions_parent",
                "idx_rule_versions_routing",
            ):
                self.assertIn(index_name, sql_text, msg=f"Missing {index_name} in {dialect}")

        # Verify SQLite materialized all 13 physical tables and migrations are idempotent
        self.repo.apply_migrations()
        rows = self.repo._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        self.assertEqual({row["name"] for row in rows}, EXPECTED_TABLES)

    def test_clocks_normalize_and_advance(self):
        sys_now = SystemClock().now()
        self.assertEqual(sys_now.tzinfo, UTC)

        clock = FakeClock(self.now)
        self.assertEqual(clock.now(), self.now)
        clock.advance(1.5)
        self.assertEqual(clock.now(), self.now + timedelta(seconds=1, microseconds=500_000))
        clock.advance_us(250)
        self.assertEqual(clock.now(), self.now + timedelta(seconds=1, microseconds=500_250))

    def test_source_drift_sibling_own_digest_and_deep_backup_restore(self):
        req1 = SourcePublishRequest(
            revision=1, threshold_minor=5000, valid_until="2030-01-01T00:00:00Z"
        )
        d1 = sha256_digest(req1.model_dump(mode="json"))
        self.repo.publish_source_atomic("acme", "large-amount", req1, d1, "pub-1", self.now)

        req_sib = SourcePublishRequest(
            revision=1, threshold_minor=2000, valid_until="2030-01-01T00:00:00Z"
        )
        d_sib = sha256_digest(req_sib.model_dump(mode="json"))
        self.repo.publish_source_atomic("acme", "sibling-src", req_sib, d_sib, "pub-1", self.now)

        ri_main = RuleInput(
            source_id="large-amount",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            action="SUGGEST_REVIEW",
        )
        ri_sib = RuleInput(
            source_id="sibling-src",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            action="SUGGEST_REVIEW",
        )
        r_main, _ = self.repo.compile_rule_atomic(
            "acme", "r-main", 1, ri_main, "pub-1", self.now, _noop_inherit
        )
        r_sib, _ = self.repo.compile_rule_atomic(
            "acme", "r-sib", 1, ri_sib, "pub-1", self.now, _noop_inherit
        )
        self.assertEqual(r_main.applicability.source_digest, d1)
        self.assertEqual(r_sib.applicability.source_digest, d_sib)

        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        td = sha256_digest(tr.model_dump(mode="json"))
        self.repo.apply_transition_atomic(
            "acme", "r-main", 1, "tm-1", tr, td, "rev-1", self.now, _noop_inherit
        )
        self.repo.apply_transition_atomic(
            "acme", "r-sib", 1, "ts-1", tr, td, "rev-1", self.now, _noop_inherit
        )

        # Advance main source -> r-main quarantined, active sibling untouched
        req2 = SourcePublishRequest(
            revision=2, threshold_minor=8000, valid_until="2030-01-01T00:00:00Z"
        )
        res2 = self.repo.publish_source_atomic(
            "acme",
            "large-amount",
            req2,
            sha256_digest(req2.model_dump(mode="json")),
            "pub-1",
            self.now,
        )
        self.assertEqual(
            [(q["rule_id"], q["version"]) for q in res2.quarantined_rules], [("r-main", 1)]
        )
        self.assertEqual(self.repo.get_rule_version("acme", "r-main", 1).state, "QUARANTINED")
        self.assertTrue(self.repo.get_rule_version("acme", "r-main", 1).was_activated)
        self.assertEqual(self.repo.get_rule_version("acme", "r-sib", 1).state, "ACTIVE")

        # Ingest an event, backup, restore into separate DB and reconcile all tables + replay DUPLICATE
        ev = EventEnvelope(
            v=1,
            tenant_id="acme",
            producer="case_adapter",
            stream_id="case-9",
            seq=1,
            event_id="evt-1",
            run_id="run-1",
            occurred_at="2026-12-26T12:00:00Z",
            type="tool.observed",
            data={"tool": "orders.read"},
        )
        ev_d = sha256_digest(ev.model_dump(mode="json"))
        self.assertEqual(self.repo.ingest_event_atomic(ev, ev_d, None, self.now).status, "ACCEPTED")

        backup_path = Path(self.tmpdir.name) / "restored.db"
        self.repo.backup_to(str(backup_path))
        restored = SQLiteRepository(backup_path)
        try:
            self.assertEqual(restored.get_source("acme", "large-amount")[0], 2)
            self.assertEqual(restored.get_rule_version("acme", "r-main", 1).state, "QUARANTINED")
            self.assertEqual(len(restored.list_rule_transitions("acme", "r-main", 1)), 2)
            self.assertEqual(restored.get_active_rule_snapshot("acme", "r-sib").rule.version, 1)
            self.assertIsNone(restored.get_active_rule_snapshot("acme", "r-main"))
            self.assertEqual(restored.ingest_event_atomic(ev, ev_d, None, self.now).status, "DUPLICATE")
        finally:
            restored.close()

    def test_fenced_worker_timeline_pre_and_post_reclaim_rolls_back_effects(self):
        cert = PawlCertificateRecord(
            certificate_id="c-1",
            experiment_id="exp-1",
            subject_kind="SKILL",
            subject_id="s1",
            subject_revision_digest="sha256:" + "0" * 64,
            decision="PROBATION",
            diagnostic_code="UNDERPOWERED",
            sample_count=0,
            resolved_prefix_seq=0,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            mean_lift=None,
            lcb=None,
            ucb=None,
            alpha=0.05,
            error_scope="PER_EXPERIMENT",
            method="WSR_EB",
            retirement_recommended=False,
            issued_at=self.now,
        )
        # 0s: Worker A obtains 30s lease; 30s (pre-reclaim): complete/renew/fail all denied, zero persisted cert!
        for action in ("complete", "renew", "fail"):
            job = self.repo.enqueue_job("acme", "PAWL_CHECK", {"experiment_id": "exp-1"}, self.now)
            a = self.repo.lease_next_job_privileged(self.now, lease_seconds=30)
            t30 = self.now + timedelta(seconds=30)
            if action == "complete":
                ok = self.repo.commit_job_result_atomic(
                    "acme",
                    job.job_id,
                    a.lease_token,
                    {"ok": True},
                    JobEffectBatch(pawl_certificate=cert),
                    t30,
                )
                self.assertFalse(ok)
                self.assertEqual(self.repo.list_pawl_certificates("acme", "SKILL", "s1"), [])
            elif action == "renew":
                self.assertFalse(
                    self.repo.renew_job_lease("acme", job.job_id, a.lease_token, t30, 30)
                )
            else:
                self.assertIsNone(
                    self.repo.fail_job("acme", job.job_id, a.lease_token, "err", 5.0, False, t30)
                )

        # 31s: B reclaims; A's delayed completion rejected; 32s: B completes twice -> single effect
        t31 = self.now + timedelta(seconds=31)
        t32 = self.now + timedelta(seconds=32)
        with tempfile.TemporaryDirectory() as tmp2:
            r2 = SQLiteRepository(Path(tmp2) / "t.db")
            r2.apply_migrations()
            try:
                j = r2.enqueue_job("acme", "PAWL_CHECK", {"experiment_id": "exp-1"}, self.now)
                la = r2.lease_next_job_privileged(self.now, lease_seconds=30)
                lb = r2.lease_next_job_privileged(t31, lease_seconds=30)
                self.assertNotEqual(la.lease_token, lb.lease_token)
                self.assertFalse(
                    r2.commit_job_result_atomic(
                        "acme",
                        j.job_id,
                        la.lease_token,
                        {},
                        JobEffectBatch(pawl_certificate=cert),
                        t31,
                    )
                )
                self.assertEqual(r2.list_pawl_certificates("acme", "SKILL", "s1"), [])
                self.assertTrue(
                    r2.commit_job_result_atomic(
                        "acme",
                        j.job_id,
                        lb.lease_token,
                        {"done": True},
                        JobEffectBatch(pawl_certificate=cert),
                        t32,
                    )
                )
                self.assertFalse(
                    r2.commit_job_result_atomic(
                        "acme",
                        j.job_id,
                        lb.lease_token,
                        {"done": True},
                        JobEffectBatch(pawl_certificate=cert),
                        t32,
                    )
                )
                self.assertEqual(len(r2.list_pawl_certificates("acme", "SKILL", "s1")), 1)
                self.assertIsNone(r2.get_job("acme", j.job_id).lease_token)
            finally:
                r2.close()

    def test_source_idempotency_conflicts_and_recursive_parent_child_drift_cascade(self):
        # Publish rev 1, idempotent retry returns created=False
        res1 = self._publish_source("acme", "src-parent", revision=1, threshold_minor=5000)
        self.assertTrue(res1.created)
        res1_dup = self._publish_source("acme", "src-parent", revision=1, threshold_minor=5000)
        self.assertFalse(res1_dup.created)
        self.assertEqual(res1_dup.quarantined_rules, [])

        # Same revision with different payload -> 409 REVISION_PAYLOAD_MISMATCH
        with self.assertRaises(ConflictError) as ctx:
            self._publish_source("acme", "src-parent", revision=1, threshold_minor=6000)
        self.assertEqual(ctx.exception.code, "REVISION_PAYLOAD_MISMATCH")

        # Publish rev 2 then try rev 1 (already exists with same payload -> idempotent) vs rev 2 -> idempotent
        # Publish rev 3 then try rev 2 (never published, <= current) -> NON_MONOTONIC_REVISION
        self._publish_source("acme", "src-child", revision=2, threshold_minor=4000)
        with self.assertRaises(ConflictError) as ctx:
            self._publish_source("acme", "src-child", revision=1, threshold_minor=4000)
        self.assertEqual(ctx.exception.code, "NON_MONOTONIC_REVISION")

        # Build parent -> child -> grandchild chain across distinct sources, plus unrelated sibling
        self._publish_source("acme", "src-grandchild", revision=1, threshold_minor=3000)
        self._publish_source("acme", "src-unrelated", revision=1, threshold_minor=1000)

        p_in = RuleInput(
            source_id="src-parent",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base",
        )
        c_in = RuleInput(
            source_id="src-child",
            source_revision=2,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base/tool:refund.reserve",
            parent_rule_id="r-parent",
            parent_version=1,
        )
        gc_in = RuleInput(
            source_id="src-grandchild",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base/tool:refund.reserve/workflow:vip",
            parent_rule_id="r-child",
            parent_version=1,
        )
        sib_in = RuleInput(
            source_id="src-unrelated",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base",
        )
        self.repo.compile_rule_atomic("acme", "r-parent", 1, p_in, "pub-1", self.now, _noop_inherit)
        self.repo.compile_rule_atomic("acme", "r-child", 1, c_in, "pub-1", self.now, _noop_inherit)
        self.repo.compile_rule_atomic(
            "acme", "r-grandchild", 1, gc_in, "pub-1", self.now, _noop_inherit
        )
        self.repo.compile_rule_atomic("acme", "r-sib", 1, sib_in, "pub-1", self.now, _noop_inherit)

        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        td = sha256_digest(tr.model_dump(mode="json"))
        self.repo.apply_transition_atomic("acme", "r-parent", 1, "t1", tr, td, "rev-1", self.now, _noop_inherit)
        self.repo.apply_transition_atomic("acme", "r-child", 1, "t2", tr, td, "rev-1", self.now, _noop_inherit)
        # Keep grandchild in SHADOW (never activated!) to verify was_activated stays False
        self.repo.apply_transition_atomic("acme", "r-sib", 1, "t3", tr, td, "rev-1", self.now, _noop_inherit)

        # Advance src-parent -> cascades through r-parent -> r-child -> r-grandchild; r-sib untouched
        res2 = self._publish_source("acme", "src-parent", revision=2, threshold_minor=9000)
        quarantined = {(q["rule_id"], q["version"]): q["reason"] for q in res2.quarantined_rules}
        self.assertEqual(
            quarantined,
            {
                ("r-parent", 1): "SOURCE_REVISION_SUPERSEDED",
                ("r-child", 1): "PARENT_RULE_QUARANTINED",
                ("r-grandchild", 1): "PARENT_RULE_QUARANTINED",
            },
        )
        self.assertTrue(self.repo.get_rule_version("acme", "r-parent", 1).was_activated)
        self.assertTrue(self.repo.get_rule_version("acme", "r-child", 1).was_activated)
        self.assertFalse(self.repo.get_rule_version("acme", "r-grandchild", 1).was_activated)
        self.assertEqual(self.repo.get_rule_version("acme", "r-sib", 1).state, "ACTIVE")

        # Routing snapshot retains activated quarantined rules (r-parent, r-child) and ACTIVE r-sib,
        # but EXCLUDES never-activated quarantined r-grandchild!
        routing = self.repo.list_routing_candidates_snapshot("acme", "refund.reserve", "USD")
        routing_ids = {(c.rule.rule_id, c.rule.state.value, c.rule.was_activated) for c in routing}
        self.assertEqual(
            routing_ids,
            {
                ("r-parent", "QUARANTINED", True),
                ("r-child", "QUARANTINED", True),
                ("r-sib", "ACTIVE", True),
            },
        )

        # Once r-child is explicitly RETIRED, it leaves the routing snapshot
        tr_retire = TransitionRequest(
            expected_state="QUARANTINED", target_state="RETIRED", review_id="rev-2"
        )
        self.repo.apply_transition_atomic(
            "acme",
            "r-child",
            1,
            "t-retire-child",
            tr_retire,
            sha256_digest(tr_retire.model_dump(mode="json")),
            "rev-2",
            self.now,
            _noop_inherit,
        )
        routing_after = self.repo.list_routing_candidates_snapshot("acme", "refund.reserve", "USD")
        self.assertNotIn("r-child", {c.rule.rule_id for c in routing_after})

    def test_compile_validation_and_transition_gates_including_ruling3_and_self_approval_audit(self):
        # Missing source -> SOURCE_NOT_FOUND
        ri = RuleInput(
            source_id="missing",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
        )
        with self.assertRaises(NotFoundError) as ctx:
            self.repo.compile_rule_atomic("acme", "r1", 1, ri, "pub-1", self.now, _noop_inherit)
        self.assertEqual(ctx.exception.code, "SOURCE_NOT_FOUND")

        # Expired source -> EXPIRED_SOURCE (422)
        self._publish_source("acme", "exp-src", revision=1, valid_until=self.now)
        ri_exp = RuleInput(
            source_id="exp-src",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
        )
        with self.assertRaises(ValidationError) as ctx:
            self.repo.compile_rule_atomic("acme", "r-exp", 1, ri_exp, "pub-1", self.now, _noop_inherit)
        self.assertEqual(ctx.exception.code, "EXPIRED_SOURCE")

        # Stale source -> STALE_SOURCE (409)
        self._publish_source("acme", "live-src", revision=1, threshold_minor=5000)
        self._publish_source("acme", "live-src", revision=2, threshold_minor=6000)
        ri_stale = RuleInput(
            source_id="live-src",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
        )
        with self.assertRaises(ConflictError) as ctx:
            self.repo.compile_rule_atomic("acme", "r-stale", 1, ri_stale, "pub-1", self.now, _noop_inherit)
        self.assertEqual(ctx.exception.code, "STALE_SOURCE")

        # Compile v1 & v2 on current rev 2; verify idempotency and VERSION_PAYLOAD_MISMATCH
        ri_v1 = RuleInput(
            source_id="live-src",
            source_revision=2,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            preconditions=[PreconditionClause(field="vip", operator="EQ", value=True)],
            tool_schema_digest="sha256:" + "a" * 64,
        )
        r1, created = self.repo.compile_rule_atomic("acme", "r1", 1, ri_v1, "pub-1", self.now, _noop_inherit)
        self.assertTrue(created)
        r1_dup, created2 = self.repo.compile_rule_atomic(
            "acme", "r1", 1, ri_v1, "pub-1", self.now, _noop_inherit
        )
        self.assertFalse(created2)
        self.assertEqual(r1.compiled_digest, r1_dup.compiled_digest)

        ri_v1_diff = ri_v1.model_copy(update={"operator": "GT"})
        with self.assertRaises(ConflictError) as ctx:
            self.repo.compile_rule_atomic("acme", "r1", 1, ri_v1_diff, "pub-1", self.now, _noop_inherit)
        self.assertEqual(ctx.exception.code, "VERSION_PAYLOAD_MISMATCH")

        # Self-approval -> 403 SELF_APPROVAL_FORBIDDEN + rollback-surviving security_rejections row
        tr_act = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-self")
        td_act = sha256_digest(tr_act.model_dump(mode="json"))
        with self.assertRaises(ForbiddenError) as ctx:
            self.repo.apply_transition_atomic(
                "acme", "r1", 1, "t-self", tr_act, td_act, "pub-1", self.now, _noop_inherit
            )
        self.assertEqual(ctx.exception.code, "SELF_APPROVAL_FORBIDDEN")
        self.assertFalse(ctx.exception.security_event)
        self.assertEqual(self.repo.get_rule_version("acme", "r1", 1).state, "SHADOW")
        rejections = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejections), 1)
        self.assertEqual(rejections[0].reason_code, "SELF_APPROVAL_FORBIDDEN")
        self.assertEqual(rejections[0].auth_subject, "pub-1")

        # Promote v1 validly; test idempotency & TRANSITION_KEY_REUSE
        updated, t_rec, t_created = self.repo.apply_transition_atomic(
            "acme", "r1", 1, "t-prom-1", tr_act, td_act, "rev-1", self.now, _noop_inherit
        )
        self.assertTrue(t_created)
        self.assertEqual(updated.state, "ACTIVE")
        self.assertTrue(updated.was_activated)

        _, t_rec_dup, t_created_dup = self.repo.apply_transition_atomic(
            "acme", "r1", 1, "t-prom-1", tr_act, td_act, "rev-1", self.now, _noop_inherit
        )
        self.assertFalse(t_created_dup)
        self.assertEqual(t_rec_dup.transition_id, t_rec.transition_id)

        tr_other = TransitionRequest(expected_state="ACTIVE", target_state="RETIRED", review_id="rev-2")
        with self.assertRaises(ConflictError) as ctx:
            self.repo.apply_transition_atomic(
                "acme",
                "r1",
                1,
                "t-prom-1",
                tr_other,
                sha256_digest(tr_other.model_dump(mode="json")),
                "rev-2",
                self.now,
                _noop_inherit,
            )
        self.assertEqual(ctx.exception.code, "TRANSITION_KEY_REUSE")

        # Second ACTIVE version for same rule_id -> ACTIVE_VERSION_EXISTS
        self.repo.compile_rule_atomic("acme", "r1", 2, ri_v1, "pub-1", self.now, _noop_inherit)
        with self.assertRaises(ConflictError) as ctx:
            self.repo.apply_transition_atomic(
                "acme", "r1", 2, "t-prom-2", tr_act, td_act, "rev-1", self.now, _noop_inherit
            )
        self.assertEqual(ctx.exception.code, "ACTIVE_VERSION_EXISTS")

        # Ruling 3: child promotion reconstructs RuleInput (including preconditions & tool_schema_digest)
        # and passes it to validate_inheritance(RuleInput, child_threshold, parent_record, parent_threshold)
        self._publish_source("acme", "child-src", revision=1, threshold_minor=4000)
        child_ri = RuleInput(
            source_id="child-src",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base/tool:refund.reserve",
            parent_rule_id="r1",
            parent_version=1,
            tool_schema_digest="sha256:" + "b" * 64,
            preconditions=[PreconditionClause(field="vip", operator="EQ", value=True)],
        )
        self.repo.compile_rule_atomic("acme", "r-child", 1, child_ri, "pub-1", self.now, _noop_inherit)

        captured_calls = []

        def _capture_inherit(child_input, child_threshold, parent_rec, parent_threshold):
            captured_calls.append((child_input, child_threshold, parent_rec, parent_threshold))

        self.repo.apply_transition_atomic(
            "acme", "r-child", 1, "t-child-act", tr_act, td_act, "rev-1", self.now, _capture_inherit
        )
        self.assertEqual(len(captured_calls), 1)
        got_input, got_c_thresh, got_parent, got_p_thresh = captured_calls[0]
        self.assertIsInstance(got_input, RuleInput)
        self.assertEqual(got_input.tool_schema_digest, "sha256:" + "b" * 64)
        self.assertEqual(len(got_input.preconditions), 1)
        self.assertEqual(got_c_thresh, 4000)
        self.assertEqual(got_parent.rule_id, "r1")
        self.assertEqual(got_p_thresh, 6000)

    def test_critical_regression_and_pawl_opt_in_promotion_gates(self):
        self._publish_source("acme", "s-gate", revision=1, threshold_minor=5000)
        ri = RuleInput(
            source_id="s-gate",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
        )
        self.repo.compile_rule_atomic("acme", "r-crit", 1, ri, "pub-1", self.now, _noop_inherit)
        self.repo.compile_rule_atomic("acme", "r-pawl", 1, ri, "pub-1", self.now, _noop_inherit)

        # Create unfinalized (FROZEN) cohort for r-crit v1 with an EXCLUDED EVAL critical regression pair
        self.repo.create_cohort(
            "acme",
            {
                "cohort_id": "coh-1",
                "rule_id": "r-crit",
                "candidate_version": 1,
                "use_case": "refunds",
                "model_revision": "m1",
                "tool_set": ["refund.reserve"],
                "source_id": "s-gate",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 20,
                "decision_threshold": 0.05,
                "min_pairs": 10,
                "created_by": "rev-1",
                "created_at": self.now,
            },
        )
        self.repo.add_pairs(
            "acme",
            "coh-1",
            [
                PairRecordInput(
                    pair_id="p-excl-crit",
                    case_id="c-1",
                    split="EVAL",
                    split_group="g-1",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=False,
                    with_advice_correct=False,
                    without_advice_correct=True,
                    critical_regression=True,
                    exclusion_reason="INPUT_MISMATCH",
                )
            ],
            self.now,
        )

        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        td = sha256_digest(tr.model_dump(mode="json"))
        with self.assertRaises(ConflictError) as ctx:
            self.repo.apply_transition_atomic(
                "acme", "r-crit", 1, "t-crit", tr, td, "rev-1", self.now, _noop_inherit
            )
        self.assertEqual(ctx.exception.code, "CRITICAL_REGRESSION_BLOCKED")

        # PAWL CERTIFIED_RETIRE gate: default False allows promotion; True blocks with CERTIFIED_RETIREMENT_OVERRIDE
        cert = PawlCertificateRecord(
            certificate_id="cert-ret-1",
            experiment_id="exp-rule-1",
            subject_kind="RULE",
            subject_id="r-pawl:v1",
            subject_revision_digest="sha256:" + "1" * 64,
            decision="CERTIFIED_RETIRE",
            diagnostic_code=None,
            sample_count=40,
            resolved_prefix_seq=40,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            mean_lift=-0.5,
            lcb=-0.7,
            ucb=-0.3,
            alpha=0.05,
            error_scope="PER_EXPERIMENT",
            method="WSR_EB",
            retirement_recommended=True,
            issued_at=self.now,
        )
        self.repo.save_pawl_certificate("acme", cert)

        with self.assertRaises(ConflictError) as ctx:
            self.repo.apply_transition_atomic(
                "acme",
                "r-pawl",
                1,
                "t-pawl-blocked",
                tr,
                td,
                "rev-1",
                self.now,
                _noop_inherit,
                enforce_pawl_retirement_gate=True,
            )
        self.assertEqual(ctx.exception.code, "CERTIFIED_RETIREMENT_OVERRIDE")

        # Default diagnostic-only (enforce_pawl_retirement_gate=False) succeeds
        rec, _, _ = self.repo.apply_transition_atomic(
            "acme",
            "r-pawl",
            1,
            "t-pawl-ok",
            tr,
            td,
            "rev-1",
            self.now,
            _noop_inherit,
            enforce_pawl_retirement_gate=False,
        )
        self.assertEqual(rec.state, "ACTIVE")

    def test_events_out_of_order_3_1_2_collisions_and_trace_search(self):
        events = []
        for seq, eid in ((3, "e3"), (1, "e1"), (2, "e2")):
            ev = EventEnvelope(
                v=1,
                tenant_id="acme",
                producer="case_adapter",
                stream_id="s-1",
                seq=seq,
                event_id=eid,
                run_id=f"run-{seq}",
                occurred_at=self.now + timedelta(seconds=seq),
                type="tool.observed",
                data={"tool": "orders.read", "note": f"item_{seq}%"},
            )
            tr = RawTraceRecord(
                tenant_id="acme",
                trace_record_id=f"tr-{eid}",
                run_id=ev.run_id,
                workflow="wf-alpha" if seq != 2 else "wf-beta",
                tool="orders.read",
                observation={"note": f"item_{seq}%"},
                result_status="OK",
                independent_success=seq == 1,
                retrieval_mode="COMPILED_RULE" if seq == 1 else "UNKNOWN",
                occurred_at=ev.occurred_at,
            )
            events.append((ev, sha256_digest(ev.model_dump(mode="json")), tr))

        for ev, d, tr in events:
            res = self.repo.ingest_event_atomic(ev, d, tr, self.now)
            self.assertEqual(res.status, "ACCEPTED")

        # Replay seq=2 -> DUPLICATE, zero extra trace rows
        ev2, d2, tr2 = events[2]
        self.assertEqual(self.repo.ingest_event_atomic(ev2, d2, tr2, self.now).status, "DUPLICATE")
        self.assertEqual(len(self.repo.search_raw_traces("acme")), 3)

        # Same event_id, different digest -> EVENT_KEY_COLLISION
        with self.assertRaises(ConflictError) as ctx:
            self.repo.ingest_event_atomic(ev2, "sha256:" + "f" * 64, None, self.now)
        self.assertEqual(ctx.exception.code, "EVENT_KEY_COLLISION")

        # Different event_id, same (stream_id, seq=2) -> SEQUENCE_CONFLICT
        ev_seq_conflict = ev2.model_copy(update={"event_id": "e2-other"})
        with self.assertRaises(ConflictError) as ctx:
            self.repo.ingest_event_atomic(
                ev_seq_conflict,
                sha256_digest(ev_seq_conflict.model_dump(mode="json")),
                None,
                self.now,
            )
        self.assertEqual(ctx.exception.code, "SEQUENCE_CONFLICT")

        # Deterministic search with filters, literal '%' query, and tenant isolation
        self.assertEqual(len(self.repo.search_raw_traces("acme", workflow="wf-beta")), 1)
        self.assertEqual(len(self.repo.search_raw_traces("acme", independent_success=True)), 1)
        self.assertEqual(len(self.repo.search_raw_traces("acme", query="ITEM_3%")), 1)
        self.assertEqual(self.repo.search_raw_traces("other-tenant"), [])

    def test_cohorts_seal_atomic_pawl_two_step_and_microsecond_drift_probe_fencing(self):
        # Cohort create -> add_pairs -> finalize_cohort_atomic -> post-seal add_pairs rejected
        self.repo.create_cohort(
            "acme",
            {
                "cohort_id": "c-seal",
                "rule_id": "r-1",
                "candidate_version": 1,
                "use_case": "refunds",
                "model_revision": "m1",
                "tool_set": ["refund.reserve"],
                "source_id": "s1",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 1,
                "min_pairs": 1,
                "created_by": "rev-1",
                "created_at": self.now,
            },
        )
        p1 = PairRecordInput(
            pair_id="p1",
            case_id="case-1",
            split="EVAL",
            split_group="g1",
            branch_order="WITH_FIRST",
            inputs_equivalent=True,
            with_advice_correct=True,
            without_advice_correct=False,
        )
        self.assertEqual(self.repo.add_pairs("acme", "c-seal", [p1], self.now), 1)
        job = self.repo.finalize_cohort_atomic("acme", "c-seal", self.now)
        self.assertEqual(job.job_type, "EVAL_COHORT")
        self.assertEqual(self.repo.get_cohort("acme", "c-seal")["status"], "SEALED")
        self.assertEqual(len(self.repo.list_pairs_for_rule("acme", "r-1", 1)), 1)

        with self.assertRaises(ConflictError) as ctx:
            self.repo.add_pairs("acme", "c-seal", [p1.model_copy(update={"pair_id": "p2"})], self.now)
        self.assertEqual(ctx.exception.code, "COHORT_SEALED")

        # Complete EVAL_COHORT atomically via commit_job_result_atomic
        leased = self.repo.lease_next_job_privileged(self.now, lease_seconds=30)
        self.assertEqual(leased.job_id, job.job_id)
        ok = self.repo.commit_job_result_atomic(
            "acme",
            job.job_id,
            leased.lease_token,
            {"recommendation": "RECOMMEND_PROMOTE"},
            JobEffectBatch(
                cohort_update={
                    "cohort_id": "c-seal",
                    "status": "COMPLETED",
                    "summary": {"valid_pairs": 1, "paired_difference": 1.0},
                }
            ),
            self.now + timedelta(seconds=1),
        )
        self.assertTrue(ok)
        coh_done = self.repo.get_cohort("acme", "c-seal")
        self.assertEqual(coh_done["status"], "COMPLETED")
        self.assertEqual(coh_done["summary"]["valid_pairs"], 1)

        # PAWL experiment registration + two-step assignment/outcome
        exp = PawlExperimentRecord(
            tenant_id="acme",
            experiment_id="exp-ipw",
            subject_kind="SKILL",
            subject_id="skill-x",
            subject_revision_digest="sha256:" + "2" * 64,
            mode="IPW_WITHHOLDING",
            evaluator_version="v1",
            assignment_policy="bernoulli",
            q_min=0.10,
            scale_bound=10.0,
            alpha=0.05,
            min_samples=20,
            authorized=True,
            created_by="rev-1",
            created_at=self.now,
        )
        self.repo.register_pawl_experiment("acme", exp)
        self.assertIsNotNone(self.repo.get_pawl_experiment("acme", "exp-ipw"))
        self.assertIsNone(self.repo.get_pawl_experiment("other", "exp-ipw"))

        # Outcome before assignment -> ASSIGNMENT_REQUIRED
        with self.assertRaises(ConflictError) as ctx:
            self.repo.record_pawl_outcome(
                "acme", "exp-ipw", 1, 1.0, False, 0.0, self.now, self.now
            )
        self.assertEqual(ctx.exception.code, "ASSIGNMENT_REQUIRED")

        self.repo.record_pawl_assignment(
            "acme",
            "exp-ipw",
            {
                "assignment_seq": 1,
                "trial_id": "tr-1",
                "eligible": True,
                "withholding_prob": 0.2,
                "withheld": False,
                "baseline_score": 0.5,
                "assigned_at": self.now,
            },
        )
        updated_trial = self.repo.record_pawl_outcome(
            "acme",
            "exp-ipw",
            1,
            0.9,
            False,
            5.0,
            self.now + timedelta(seconds=1),
            self.now + timedelta(seconds=6),
        )
        self.assertTrue(updated_trial["outcome_recorded"])
        self.assertEqual(updated_trial["reward"], 0.9)
        self.assertEqual(len(self.repo.list_pawl_trials("acme", "exp-ipw")), 1)

        # Microsecond boundary test for DRIFT_PROBE quarantine_expired_source_id
        # Proves fixed-width 27-char SQLite UTC text compares exact microseconds cleanly
        expiry = datetime(2026, 12, 26, 12, 5, 0, 500_000, tzinfo=UTC)
        self._publish_source("acme", "micro-src", revision=1, threshold_minor=1000, valid_until=expiry)
        ri_m = RuleInput(
            source_id="micro-src",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
        )
        self.repo.compile_rule_atomic("acme", "r-micro", 1, ri_m, "pub-1", self.now, _noop_inherit)
        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        self.repo.apply_transition_atomic(
            "acme",
            "r-micro",
            1,
            "t-micro",
            tr,
            sha256_digest(tr.model_dump(mode="json")),
            "rev-1",
            self.now,
            _noop_inherit,
        )

        # 1 microsecond before expiry: NOT quarantined
        t_before = expiry - timedelta(microseconds=1)
        j_before = self.repo.enqueue_job("acme", "DRIFT_PROBE", {"source_id": "micro-src"}, t_before)
        l_before = self.repo.lease_next_job_privileged(t_before, lease_seconds=30)
        self.assertTrue(
            self.repo.commit_job_result_atomic(
                "acme",
                j_before.job_id,
                l_before.lease_token,
                {"checked": True},
                JobEffectBatch(quarantine_expired_source_id="micro-src"),
                t_before,
            )
        )
        self.assertEqual(self.repo.get_rule_version("acme", "r-micro", 1).state, "ACTIVE")

        # Exactly at expiry (with .500000Z vs .500000Z): IS quarantined atomically
        j_at = self.repo.enqueue_job("acme", "DRIFT_PROBE", {"source_id": "micro-src"}, expiry)
        l_at = self.repo.lease_next_job_privileged(expiry, lease_seconds=30)
        self.assertTrue(
            self.repo.commit_job_result_atomic(
                "acme",
                j_at.job_id,
                l_at.lease_token,
                {"checked": True},
                JobEffectBatch(quarantine_expired_source_id="micro-src"),
                expiry,
            )
        )
        self.assertEqual(self.repo.get_rule_version("acme", "r-micro", 1).state, "QUARANTINED")

        # Check raw SQLite column encoding is exact 27-char format_sqlite_utc
        raw_vu = self.repo._conn.execute(
            "SELECT valid_until FROM source_revisions WHERE tenant_id = 'acme' AND source_id = 'micro-src'"
        ).fetchone()["valid_until"]
        self.assertEqual(raw_vu, format_sqlite_utc(expiry))
        self.assertEqual(len(raw_vu), 27)

    def test_worker_fail_backoff_parking_and_permanent_reject(self):
        j1 = self.repo.enqueue_job("acme", "DRIFT_PROBE", {}, self.now, max_attempts=2)
        l1 = self.repo.lease_next_job_privileged(self.now, lease_seconds=30)
        self.assertEqual(l1.attempts, 1)
        s1 = self.repo.fail_job(
            "acme", j1.job_id, l1.lease_token, "transient", 10.0, False, self.now + timedelta(seconds=1)
        )
        self.assertEqual(s1, "PENDING")
        j1_after = self.repo.get_job("acme", j1.job_id)
        self.assertIsNone(j1_after.lease_token)
        self.assertIsNone(j1_after.lease_expires_at)

        # Not claimable before backoff expires
        self.assertIsNone(self.repo.lease_next_job_privileged(self.now + timedelta(seconds=5)))

        # Claimable after backoff -> attempt 2 -> fails -> PARKED
        l2 = self.repo.lease_next_job_privileged(self.now + timedelta(seconds=12))
        self.assertEqual(l2.attempts, 2)
        s2 = self.repo.fail_job(
            "acme", j1.job_id, l2.lease_token, "still-failing", 10.0, False, self.now + timedelta(seconds=13)
        )
        self.assertEqual(s2, "PARKED")

        # Permanent reject -> REJECTED immediately
        j2 = self.repo.enqueue_job("acme", "DRIFT_PROBE", {}, self.now, max_attempts=10)
        l3 = self.repo.lease_next_job_privileged(self.now + timedelta(seconds=20))
        s3 = self.repo.fail_job(
            "acme", j2.job_id, l3.lease_token, "bad payload", None, True, self.now + timedelta(seconds=21)
        )
        self.assertEqual(s3, "REJECTED")

    def test_protocol_conformance_system_quarantine_fencing_train_split_and_tenant_isolation(self):
        self.assertIsInstance(self.repo, StorageRepository)

        self._publish_source("acme", "s-iso", revision=1, threshold_minor=5000)
        ri = RuleInput(
            source_id="s-iso",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
        )
        self.repo.compile_rule_atomic("acme", "r-iso", 1, ri, "pub-1", self.now, _noop_inherit)

        # TRAIN split critical_regression does NOT block promotion (only EVAL/HOLDOUT block)
        self.repo.create_cohort(
            "acme",
            {
                "cohort_id": "coh-train",
                "rule_id": "r-iso",
                "candidate_version": 1,
                "use_case": "refunds",
                "model_revision": "m1",
                "tool_set": ["refund.reserve"],
                "source_id": "s-iso",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 1,
                "min_pairs": 1,
                "created_by": "rev-1",
                "created_at": self.now,
            },
        )
        self.repo.add_pairs(
            "acme",
            "coh-train",
            [
                PairRecordInput(
                    pair_id="p-train-crit",
                    case_id="c-train",
                    split="TRAIN",
                    split_group="g-train",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=False,
                    without_advice_correct=True,
                    critical_regression=True,
                ),
                PairRecordInput(
                    pair_id="p-eval-ok",
                    case_id="c-eval-ok",
                    split="EVAL",
                    split_group="g-eval-ok",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=True,
                    without_advice_correct=False,
                    critical_regression=False,
                ),
            ],
            self.now,
        )

        tr_act = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        td_act = sha256_digest(tr_act.model_dump(mode="json"))
        self.repo.apply_transition_atomic(
            "acme", "r-iso", 1, "t-act", tr_act, td_act, "rev-1", self.now, _noop_inherit
        )
        self.assertEqual(self.repo.get_rule_version("acme", "r-iso", 1).state, "ACTIVE")

        # Expired lease rolls back BOTH system_quarantine_rule AND cohort_update
        coh_job = self.repo.finalize_cohort_atomic("acme", "coh-train", self.now)
        leased_coh = self.repo.lease_next_job_privileged(self.now, lease_seconds=30)
        self.assertEqual(leased_coh.job_id, coh_job.job_id)
        t30 = self.now + timedelta(seconds=30)
        self.assertFalse(
            self.repo.commit_job_result_atomic(
                "acme",
                coh_job.job_id,
                leased_coh.lease_token,
                {"ok": True},
                JobEffectBatch(
                    cohort_update={"cohort_id": "coh-train", "status": "COMPLETED", "summary": {"x": 1}},
                    system_quarantine_rule={"rule_id": "r-iso", "version": 1},
                ),
                t30,
            )
        )
        self.assertEqual(self.repo.get_cohort("acme", "coh-train")["status"], "SEALED")
        self.assertIsNone(self.repo.get_cohort("acme", "coh-train")["summary"])
        self.assertEqual(self.repo.get_rule_version("acme", "r-iso", 1).state, "ACTIVE")

        # Valid lease commits system_quarantine_rule atomically
        reclaimed = self.repo.lease_next_job_privileged(self.now + timedelta(seconds=31), lease_seconds=30)
        self.assertTrue(
            self.repo.commit_job_result_atomic(
                "acme",
                coh_job.job_id,
                reclaimed.lease_token,
                {"ok": True},
                JobEffectBatch(
                    cohort_update={"cohort_id": "coh-train", "status": "COMPLETED", "summary": {"x": 1}},
                    system_quarantine_rule={"rule_id": "r-iso", "version": 1, "reason": "PAWL_CERTIFIED_RETIRE"},
                ),
                self.now + timedelta(seconds=32),
            )
        )
        r_after = self.repo.get_rule_version("acme", "r-iso", 1)
        self.assertEqual(r_after.state, "QUARANTINED")
        self.assertTrue(r_after.was_activated)

        # Invalid state edge QUARANTINED -> ACTIVE rejected with INVALID_TRANSITION
        tr_bad = TransitionRequest(expected_state="QUARANTINED", target_state="ACTIVE", review_id="rev-2")
        with self.assertRaises(ConflictError) as ctx:
            self.repo.apply_transition_atomic(
                "acme",
                "r-iso",
                1,
                "t-bad-edge",
                tr_bad,
                sha256_digest(tr_bad.model_dump(mode="json")),
                "rev-2",
                self.now,
                _noop_inherit,
            )
        self.assertEqual(ctx.exception.code, "INVALID_TRANSITION")

        # Strict tenant isolation across read queries (foreign tenant sees nothing)
        self.assertIsNone(self.repo.get_source("other", "s-iso"))
        self.assertIsNone(self.repo.get_source_revision("other", "s-iso", 1))
        self.assertIsNone(self.repo.get_rule_version("other", "r-iso", 1))
        self.assertEqual(self.repo.list_rule_transitions("other", "r-iso", 1), [])
        self.assertIsNone(self.repo.get_active_rule_snapshot("other", "r-iso"))
        self.assertEqual(
            self.repo.list_routing_candidates_snapshot("other", "refund.reserve", "USD"), []
        )
        self.assertIsNone(self.repo.get_cohort("other", "coh-train"))
        self.assertEqual(self.repo.list_pairs("other", "coh-train"), [])
        self.assertEqual(self.repo.list_pairs_for_rule("other", "r-iso", 1), [])
        self.assertIsNone(self.repo.get_job("other", coh_job.job_id))
        self.assertEqual(self.repo.list_security_rejections("other"), [])

    def test_long_128_char_identifiers_drift_cascade_and_self_approval_do_not_overflow(self):
        long_src = "s" * 128
        long_child_src = "c" * 128
        long_parent_rule = "p" * 128
        long_child_rule = "r" * 128
        long_tx_id = "t" * 128

        self._publish_source("acme", long_src, revision=1, threshold_minor=5000)
        self._publish_source("acme", long_child_src, revision=1, threshold_minor=4000)

        p_in = RuleInput(
            source_id=long_src,
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base",
        )
        c_in = RuleInput(
            source_id=long_child_src,
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator="GTE",
            scope_path="base/tool:refund.reserve",
            parent_rule_id=long_parent_rule,
            parent_version=1,
        )
        self.repo.compile_rule_atomic("acme", long_parent_rule, 1, p_in, "pub-1", self.now, _noop_inherit)
        self.repo.compile_rule_atomic("acme", long_child_rule, 1, c_in, "pub-1", self.now, _noop_inherit)

        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        td = sha256_digest(tr.model_dump(mode="json"))

        # Self-approval with 128-char rule_id + 128-char transition_id -> endpoint bounded to <= 256
        with self.assertRaises(ForbiddenError) as ctx:
            self.repo.apply_transition_atomic(
                "acme", long_parent_rule, 1, long_tx_id, tr, td, "pub-1", self.now, _noop_inherit
            )
        self.assertEqual(ctx.exception.code, "SELF_APPROVAL_FORBIDDEN")
        self.assertFalse(ctx.exception.security_event)
        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 1)
        self.assertLessEqual(len(rejs[0].endpoint), 256)
        self.assertTrue(rejs[0].endpoint.startswith("/v1/rules/"))

        # Validly promote both parent and child, then drift long_src -> rev 2
        self.repo.apply_transition_atomic(
            "acme", long_parent_rule, 1, "t-p-act", tr, td, "rev-1", self.now, _noop_inherit
        )
        self.repo.apply_transition_atomic(
            "acme", long_child_rule, 1, "t-c-act", tr, td, "rev-1", self.now, _noop_inherit
        )
        res2 = self._publish_source("acme", long_src, revision=2, threshold_minor=8000)
        self.assertEqual(
            {(q["rule_id"], q["version"]) for q in res2.quarantined_rules},
            {(long_parent_rule, 1), (long_child_rule, 1)},
        )

        # list_rule_transitions must deserialize cleanly via TransitionRecord without max_length failure
        parent_txs = self.repo.list_rule_transitions("acme", long_parent_rule, 1)
        child_txs = self.repo.list_rule_transitions("acme", long_child_rule, 1)
        self.assertEqual(len(parent_txs), 2)
        self.assertEqual(len(child_txs), 2)
        for tx in parent_txs + child_txs:
            self.assertLessEqual(len(tx.review_id), 128)
            self.assertLessEqual(len(tx.transition_id), 128)

        # Also verify system_quarantine_rule with overlong review_id/reason bounds cleanly
        self._publish_source("acme", "short-src", revision=1, threshold_minor=3000)
        self.repo.compile_rule_atomic(
            "acme",
            "r-sys-long",
            1,
            RuleInput(
                source_id="short-src",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
            ),
            "pub-1",
            self.now,
            _noop_inherit,
        )
        self.repo.apply_transition_atomic(
            "acme", "r-sys-long", 1, "t-sl-act", tr, td, "rev-1", self.now, _noop_inherit
        )
        job = self.repo.enqueue_job("acme", "PAWL_CHECK", {}, self.now)
        leased = self.repo.lease_next_job_privileged(self.now, lease_seconds=30)
        self.assertTrue(
            self.repo.commit_job_result_atomic(
                "acme",
                job.job_id,
                leased.lease_token,
                {"ok": True},
                JobEffectBatch(
                    system_quarantine_rule={
                        "rule_id": "r-sys-long",
                        "version": 1,
                        "review_id": "x" * 200,
                        "reviewer_id": "y" * 200,
                        "reason": "z" * 600,
                    }
                ),
                self.now + timedelta(seconds=1),
            )
        )
        sys_txs = self.repo.list_rule_transitions("acme", "r-sys-long", 1)
        self.assertEqual(len(sys_txs), 2)
        self.assertLessEqual(len(sys_txs[1].review_id), 128)
        self.assertLessEqual(len(sys_txs[1].reviewer_id), 128)
        self.assertLessEqual(len(sys_txs[1].reason), 512)

    def test_security_event_single_audit_contract_ruling5(self):
        # 1) Storage-raised TENANT_MISMATCH errors do NOT persist in storage & set security_event=True
        ev = EventEnvelope(
            v=1,
            tenant_id="acme",
            producer="case_adapter",
            stream_id="s-r5",
            seq=1,
            event_id="evt-r5",
            run_id="run-r5",
            occurred_at=self.now,
            type="tool.observed",
            data={"tool": "orders.read"},
        )
        bad_trace = RawTraceRecord(
            tenant_id="other",
            trace_record_id="tr-r5",
            run_id="run-r5",
            tool="orders.read",
            occurred_at=self.now,
        )
        with self.assertRaises(ForbiddenError) as ctx:
            self.repo.ingest_event_atomic(
                ev, sha256_digest(ev.model_dump(mode="json")), bad_trace, self.now
            )
        self.assertEqual(ctx.exception.code, "TENANT_MISMATCH")
        self.assertTrue(ctx.exception.security_event)
        self.assertEqual(self.repo.list_security_rejections("acme"), [])
        self.assertEqual(self.repo.list_security_rejections("other"), [])

        bad_exp = PawlExperimentRecord(
            tenant_id="other",
            experiment_id="exp-r5",
            subject_kind="SKILL",
            subject_id="skill-r5",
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
            self.repo.register_pawl_experiment("acme", bad_exp)
        self.assertEqual(ctx.exception.code, "TENANT_MISMATCH")
        self.assertTrue(ctx.exception.security_event)
        self.assertEqual(self.repo.list_security_rejections("acme"), [])

        bad_cert = PawlCertificateRecord(
            tenant_id="other",
            certificate_id="cert-r5",
            experiment_id="exp-r5",
            subject_kind="SKILL",
            subject_id="skill-r5",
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
            self.repo.save_pawl_certificate("acme", bad_cert)
        self.assertEqual(ctx.exception.code, "TENANT_MISMATCH")
        self.assertTrue(ctx.exception.security_event)
        self.assertEqual(self.repo.list_security_rejections("acme"), [])

        # 2) apply_transition_atomic SELF_APPROVAL_FORBIDDEN persists 1 row & sets security_event=False
        self._publish_source("acme", "src-r5", revision=1, threshold_minor=5000)
        self.repo.compile_rule_atomic(
            "acme",
            "rule-r5",
            1,
            RuleInput(
                source_id="src-r5",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
            ),
            "author-1",
            self.now,
            _noop_inherit,
        )
        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-r5")
        with self.assertRaises(ForbiddenError) as ctx:
            self.repo.apply_transition_atomic(
                "acme",
                "rule-r5",
                1,
                "tx-r5",
                tr,
                sha256_digest(tr.model_dump(mode="json")),
                "author-1",
                self.now,
                _noop_inherit,
            )
        self.assertEqual(ctx.exception.code, "SELF_APPROVAL_FORBIDDEN")
        self.assertFalse(ctx.exception.security_event)
        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 1)
        self.assertEqual(rejs[0].reason_code, "SELF_APPROVAL_FORBIDDEN")

    def test_sqlite_check_constraints_raise_validation_error_and_pk_raises_conflict(self):
        # create_cohort: CHECK failures -> ValidationError; duplicate PK -> ConflictError
        base_cohort = {
            "cohort_id": "coh-chk",
            "rule_id": "r-chk",
            "candidate_version": 1,
            "use_case": "refunds",
            "model_revision": "m1",
            "tool_set": ["refund.reserve"],
            "source_id": "s1",
            "source_revision": 1,
            "target_population": "all",
            "created_by": "rev-1",
            "created_at": self.now,
        }
        for bad_overrides in (
            {"status": "BOGUS"},
            {"sample_count": 0},
            {"min_pairs": 0},
            {"candidate_version": 0},
        ):
            with self.subTest(cohort_override=bad_overrides):
                with self.assertRaises(ValidationError) as ctx:
                    self.repo.create_cohort("acme", {**base_cohort, **bad_overrides})
                self.assertEqual(ctx.exception.code, "INVALID_COHORT")

        self.repo.create_cohort("acme", base_cohort)
        with self.assertRaises(ConflictError) as ctx:
            self.repo.create_cohort("acme", base_cohort)
        self.assertEqual(ctx.exception.code, "COHORT_ALREADY_EXISTS")

        # Register PAWL experiment for trial/outcome CHECK vs PK tests
        exp = PawlExperimentRecord(
            tenant_id="acme",
            experiment_id="exp-chk",
            subject_kind="SKILL",
            subject_id="skill-chk",
            subject_revision_digest="sha256:" + "4" * 64,
            mode="IPW_WITHHOLDING",
            evaluator_version="v1",
            assignment_policy="bernoulli",
            q_min=0.10,
            scale_bound=10.0,
            alpha=0.05,
            min_samples=20,
            authorized=True,
            created_by="rev-1",
            created_at=self.now,
        )
        self.repo.register_pawl_experiment("acme", exp)

        base_trial = {
            "assignment_seq": 1,
            "trial_id": "tr-chk-1",
            "eligible": True,
            "withholding_prob": 0.2,
            "withheld": False,
            "baseline_score": 0.5,
            "assigned_at": self.now,
        }
        for bad_trial in (
            {"assignment_seq": 0},
            {"withholding_prob": 1.5},
            {"baseline_score": -0.1},
            {"reward": 1.5},
            {"outcome_delay_s": -1.0},
            {"reward": float("nan")},
        ):
            with self.subTest(trial_override=bad_trial):
                with self.assertRaises(ValidationError) as ctx:
                    self.repo.record_pawl_assignment("acme", "exp-chk", {**base_trial, **bad_trial})
                self.assertEqual(ctx.exception.code, "INVALID_PAWL_TRIAL")

        # Valid assignment followed by duplicate PK -> ConflictError
        self.repo.record_pawl_assignment("acme", "exp-chk", base_trial)
        with self.assertRaises(ConflictError) as ctx:
            self.repo.record_pawl_assignment("acme", "exp-chk", base_trial)
        self.assertEqual(ctx.exception.code, "TRIAL_CONFLICT")

        # record_pawl_outcome: CHECK violations & NaN -> ValidationError (never raw IntegrityError!)
        for bad_reward, bad_delay in ((1.5, 0.0), (-0.1, 0.0), (0.5, -1.0), (float("nan"), 0.0)):
            with self.subTest(reward=bad_reward, delay=bad_delay):
                with self.assertRaises(ValidationError) as ctx:
                    self.repo.record_pawl_outcome(
                        "acme",
                        "exp-chk",
                        1,
                        bad_reward,
                        False,
                        bad_delay,
                        self.now,
                        self.now,
                    )
                self.assertEqual(ctx.exception.code, "INVALID_PAWL_OUTCOME")

        # Trial remained clean/unrecorded after failed CHECK updates; valid outcome now succeeds
        trials = self.repo.list_pawl_trials("acme", "exp-chk")
        self.assertFalse(trials[0]["outcome_recorded"])
        ok_trial = self.repo.record_pawl_outcome(
            "acme", "exp-chk", 1, 0.8, False, 2.0, self.now, self.now + timedelta(seconds=2)
        )
        self.assertTrue(ok_trial["outcome_recorded"])
        self.assertEqual(ok_trial["reward"], 0.8)

        # enqueue_job: CHECK max_attempts >= 1 -> ValidationError
        with self.assertRaises(ValidationError) as ctx:
            self.repo.enqueue_job("acme", "DRIFT_PROBE", {}, self.now, max_attempts=0)
        self.assertEqual(ctx.exception.code, "INVALID_WORKER_JOB")

    def test_fail_job_eval_cohort_failed_transition_fencing_and_lease_job_for_tenant(self) -> None:
        # 1) Create and seal two cohorts; test fenced failure after lease expiry leaves cohort SEALED
        for cid in ("coh-rej", "coh-park", "coh-expired"):
            self.repo.create_cohort(
                "acme",
                {
                    "cohort_id": cid,
                    "rule_id": "r-1",
                    "candidate_version": 1,
                    "use_case": "uc",
                    "model_revision": "m1",
                    "tool_set": ["refund.reserve"],
                    "source_id": "src-1",
                    "source_revision": 1,
                    "target_population": "all",
                    "sample_count": 1,
                    "decision_threshold": 0.05,
                    "min_pairs": 1,
                    "created_by": "rev-1",
                    "created_at": self.now,
                    "updated_at": self.now,
                },
            )
            self.repo.add_pairs(
                "acme",
                cid,
                [
                    PairRecordInput(
                        pair_id=f"p-{cid}-1",
                        case_id=f"c-{cid}-1",
                        split="EVAL",
                        split_group=f"g-{cid}-1",
                        branch_order="WITH_FIRST",
                        inputs_equivalent=True,
                        with_advice_correct=True,
                        without_advice_correct=False,
                    )
                ],
                self.now,
            )

        job_rej = self.repo.finalize_cohort_atomic("acme", "coh-rej", self.now)
        job_park = self.repo.finalize_cohort_atomic("acme", "coh-park", self.now)
        job_exp = self.repo.finalize_cohort_atomic("acme", "coh-expired", self.now)
        other_job = self.repo.enqueue_job("beta", "DRIFT_PROBE", {"source_id": "*"}, self.now)

        # Wrong tenant cannot claim acme's job via lease_job_for_tenant
        self.assertIsNone(self.repo.lease_job_for_tenant("beta", job_rej.job_id, self.now, 30))

        # Targeted tenant lease claims ONLY job_rej while leaving other tenants' jobs PENDING
        leased_rej = self.repo.lease_job_for_tenant("acme", job_rej.job_id, self.now, 30)
        assert leased_rej is not None and leased_rej.lease_token is not None
        self.assertEqual(leased_rej.job_id, job_rej.job_id)
        other_still = self.repo.get_job("beta", other_job.job_id)
        assert other_still is not None
        self.assertEqual(other_still.status, JobStatus.PENDING)

        # Permanent reject transitions SEALED cohort -> FAILED atomically with sanitized error_code
        st_rej = self.repo.fail_job(
            "acme",
            job_rej.job_id,
            leased_rej.lease_token,
            "SPLIT_LEAKAGE_DETECTED: Split leakage across TRAIN and EVAL",
            None,
            True,
            self.now + timedelta(seconds=1),
        )
        self.assertEqual(st_rej, "REJECTED")
        coh_rej = self.repo.get_cohort("acme", "coh-rej")
        assert coh_rej is not None
        self.assertEqual(coh_rej["status"], "FAILED")
        self.assertEqual(coh_rej["summary"]["error_code"], "SPLIT_LEAKAGE_DETECTED")

        # Expired lease on fail_job rolls back and leaves cohort SEALED
        leased_exp = self.repo.lease_job_for_tenant("acme", job_exp.job_id, self.now, 10)
        assert leased_exp is not None and leased_exp.lease_token is not None
        st_exp = self.repo.fail_job(
            "acme",
            job_exp.job_id,
            leased_exp.lease_token,
            "SPLIT_LEAKAGE_DETECTED: late worker",
            None,
            True,
            self.now + timedelta(seconds=10),
        )
        self.assertIsNone(st_exp)
        coh_exp = self.repo.get_cohort("acme", "coh-expired")
        assert coh_exp is not None
        self.assertEqual(coh_exp["status"], "SEALED")
        self.assertIsNone(coh_exp["summary"])

        # Exhausting max_attempts (10) parks EVAL_COHORT and atomically transitions cohort -> FAILED
        t = self.now
        for attempt in range(1, 11):
            leased_p = self.repo.lease_job_for_tenant("acme", job_park.job_id, t, 30)
            assert leased_p is not None and leased_p.lease_token is not None
            st_p = self.repo.fail_job(
                "acme",
                job_park.job_id,
                leased_p.lease_token,
                f"RuntimeError: password=secret-leak-{attempt}",
                0.0,
                False,
                t + timedelta(seconds=1),
            )
            t = t + timedelta(seconds=2)
            coh_p = self.repo.get_cohort("acme", "coh-park")
            assert coh_p is not None
            if attempt < 10:
                self.assertEqual(st_p, "PENDING")
                self.assertEqual(coh_p["status"], "SEALED")
            else:
                self.assertEqual(st_p, "PARKED")
                self.assertEqual(coh_p["status"], "FAILED")
                self.assertEqual(coh_p["summary"]["error_code"], "EVAL_COHORT_PARKED")
                self.assertNotIn("secret-leak", str(coh_p["summary"]))


if __name__ == "__main__":
    unittest.main()
