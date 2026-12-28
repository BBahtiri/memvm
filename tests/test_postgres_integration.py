"""Two-connection PostgreSQL 17 concurrency barrier integration suite.

Mandatory in release CI (GitHub Actions PostgreSQL 17 service) when
``MEMVM_TEST_POSTGRES_DSN`` is set; skipped cleanly in offline unit runs.
"""

from __future__ import annotations

import os
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

from memvm.core.canonical import sha256_digest
from memvm.core.errors import ConflictError
from memvm.core.evaluator import RuleEvaluator
from memvm.core.models import (
    EvaluationDecision,
    EvaluationReason,
    EvaluationRequest,
    EventEnvelope,
    JobStatus,
    RawTraceRecord,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    TransitionRequest,
)
from memvm.storage.postgres import PostgresRepository
from memvm.storage.protocol import FakeClock, JobEffectBatch


def _noop_inherit(*_args: Any) -> None:
    return None


@unittest.skipUnless(
    os.environ.get("MEMVM_TEST_POSTGRES_DSN"),
    "MEMVM_TEST_POSTGRES_DSN not set",
)
class TestPostgresConcurrencyIntegration(unittest.TestCase):
    """Exercises all 6 real two-connection PostgreSQL 17 concurrency races with threading.Barrier(2)."""

    def setUp(self) -> None:
        self.dsn = os.environ["MEMVM_TEST_POSTGRES_DSN"]
        self.repo1 = PostgresRepository(dsn=self.dsn, use_db_clock_for_leases=True)
        self.repo2 = PostgresRepository(dsn=self.dsn, use_db_clock_for_leases=True)
        self.repo1.apply_migrations()
        self.tenant_id = f"pg-race-{uuid.uuid4().hex[:12]}"
        self.now = datetime.now(UTC)

    def tearDown(self) -> None:
        self.repo1.close()
        self.repo2.close()

    def _publish(
        self,
        repo: PostgresRepository,
        source_id: str,
        revision: int,
        threshold_minor: int = 5000,
        actor: str = "pub-1",
        valid_until: datetime | None = None,
    ) -> Any:
        req = SourcePublishRequest(
            revision=revision,
            threshold_minor=threshold_minor,
            valid_until=valid_until or self.now + timedelta(days=365),
        )
        digest = sha256_digest(req.model_dump(mode="json"))
        return repo.publish_source_atomic(self.tenant_id, source_id, req, digest, actor, self.now)

    def test_race_1_first_ever_source_publication(self) -> None:
        # Subcase A: Identical first-ever publication -> exactly one created=True, one created=False
        source_same = f"src-first-same-{uuid.uuid4().hex[:8]}"
        req = SourcePublishRequest(
            revision=1,
            threshold_minor=5000,
            valid_until=self.now + timedelta(days=365),
        )
        digest = sha256_digest(req.model_dump(mode="json"))
        barrier = threading.Barrier(2, timeout=15)

        def _worker(repo: PostgresRepository, actor: str) -> Any:
            barrier.wait()
            return repo.publish_source_atomic(
                self.tenant_id, source_same, req, digest, actor, self.now
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_worker, self.repo1, "pub-1")
            f2 = pool.submit(_worker, self.repo2, "pub-2")
            r1, r2 = f1.result(), f2.result()

        self.assertEqual(sorted([r1.created, r2.created]), [False, True])
        self.assertEqual(r1.revision.payload_digest, digest)
        self.assertEqual(r2.revision.payload_digest, digest)
        fetched = self.repo1.get_source(self.tenant_id, source_same)
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched[0], 1)

        # Subcase B: Conflicting first-ever publication -> one succeeds, one raises REVISION_PAYLOAD_MISMATCH
        source_diff = f"src-first-diff-{uuid.uuid4().hex[:8]}"
        req_a = SourcePublishRequest(
            revision=1, threshold_minor=5000, valid_until=self.now + timedelta(days=365)
        )
        req_b = SourcePublishRequest(
            revision=1, threshold_minor=9000, valid_until=self.now + timedelta(days=365)
        )
        barrier_b = threading.Barrier(2, timeout=15)

        def _worker_diff(repo: PostgresRepository, r: SourcePublishRequest, actor: str) -> Any:
            barrier_b.wait()
            try:
                return (
                    "OK",
                    repo.publish_source_atomic(
                        self.tenant_id,
                        source_diff,
                        r,
                        sha256_digest(r.model_dump(mode="json")),
                        actor,
                        self.now,
                    ),
                )
            except ConflictError as exc:
                return ("CONFLICT", exc.code)

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_worker_diff, self.repo1, req_a, "pub-a")
            fb = pool.submit(_worker_diff, self.repo2, req_b, "pub-b")
            outcomes = [fa.result(), fb.result()]

        ok_outcomes = [o for o in outcomes if o[0] == "OK"]
        err_outcomes = [o for o in outcomes if o[0] == "CONFLICT"]
        self.assertEqual(len(ok_outcomes), 1)
        self.assertEqual(len(err_outcomes), 1)
        self.assertEqual(err_outcomes[0][1], "REVISION_PAYLOAD_MISMATCH")

    def test_race_2_competing_rule_promotions_active_version_exists(self) -> None:
        # Exercise BOTH distinct sources (partial unique index uq_rule_versions_single_active)
        # and shared source (source_pointers FOR UPDATE lock).
        for label, use_distinct_sources in (("distinct_sources", True), ("shared_source", False)):
            with self.subTest(mode=label):
                src1 = f"src-p1-{uuid.uuid4().hex[:8]}"
                src2 = f"src-p2-{uuid.uuid4().hex[:8]}" if use_distinct_sources else src1
                self._publish(self.repo1, src1, revision=1, threshold_minor=5000)
                if use_distinct_sources:
                    self._publish(self.repo1, src2, revision=1, threshold_minor=6000)

                rule_id = f"rule-promo-{uuid.uuid4().hex[:8]}"
                self.repo1.compile_rule_atomic(
                    self.tenant_id,
                    rule_id,
                    1,
                    RuleInput(
                        source_id=src1,
                        source_revision=1,
                        tool="refund.reserve",
                        currency="USD",
                        operator="GTE",
                    ),
                    "pub-1",
                    self.now,
                    _noop_inherit,
                )
                self.repo1.compile_rule_atomic(
                    self.tenant_id,
                    rule_id,
                    2,
                    RuleInput(
                        source_id=src2,
                        source_revision=1,
                        tool="refund.reserve",
                        currency="USD",
                        operator="GTE",
                    ),
                    "pub-1",
                    self.now,
                    _noop_inherit,
                )

                tr1 = TransitionRequest(
                    expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1"
                )
                tr2 = TransitionRequest(
                    expected_state="SHADOW", target_state="ACTIVE", review_id="rev-2"
                )
                barrier = threading.Barrier(2, timeout=15)

                def _promote(
                    repo: PostgresRepository,
                    target_rule_id: str,
                    ver: int,
                    tx_id: str,
                    req: TransitionRequest,
                    reviewer: str,
                    sync: threading.Barrier,
                ) -> tuple[str, Any]:
                    sync.wait()
                    try:
                        rec, _tx, created = repo.apply_transition_atomic(
                            self.tenant_id,
                            target_rule_id,
                            ver,
                            tx_id,
                            req,
                            sha256_digest(req.model_dump(mode="json")),
                            reviewer,
                            self.now,
                            _noop_inherit,
                        )
                        return ("OK", (rec.version, rec.state, rec.was_activated, created))
                    except ConflictError as exc:
                        return ("CONFLICT", exc.code)

                with ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(
                        _promote, self.repo1, rule_id, 1, "tx-v1", tr1, "reviewer-1", barrier
                    )
                    f2 = pool.submit(
                        _promote, self.repo2, rule_id, 2, "tx-v2", tr2, "reviewer-2", barrier
                    )
                    outcomes = [f1.result(), f2.result()]

                ok_outcomes = [o for o in outcomes if o[0] == "OK"]
                err_outcomes = [o for o in outcomes if o[0] == "CONFLICT"]
                self.assertEqual(len(ok_outcomes), 1)
                self.assertEqual(len(err_outcomes), 1)
                self.assertEqual(err_outcomes[0][1], "ACTIVE_VERSION_EXISTS")

                snap = self.repo1.get_active_rule_snapshot(self.tenant_id, rule_id)
                self.assertIsNotNone(snap)
                assert snap is not None
                self.assertEqual(snap.rule.version, ok_outcomes[0][1][0])
                self.assertTrue(snap.rule.was_activated)

    def test_race_3_compile_rev1_vs_publish_rev2_zero_unquarantined_shadow(self) -> None:
        for idx in range(5):
            source_id = f"src-r3-{idx}-{uuid.uuid4().hex[:8]}"
            rule_id = f"rule-r3-{idx}-{uuid.uuid4().hex[:8]}"
            self._publish(self.repo1, source_id, revision=1, threshold_minor=5000)

            ri = RuleInput(
                source_id=source_id,
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
            )
            req2 = SourcePublishRequest(
                revision=2,
                threshold_minor=8000,
                valid_until=self.now + timedelta(days=365),
            )
            digest2 = sha256_digest(req2.model_dump(mode="json"))
            barrier = threading.Barrier(2, timeout=15)

            def _compile(
                target_rule_id: str,
                rule_input: RuleInput,
                sync: threading.Barrier,
            ) -> tuple[str, Any]:
                sync.wait()
                try:
                    rec, created = self.repo1.compile_rule_atomic(
                        self.tenant_id,
                        target_rule_id,
                        1,
                        rule_input,
                        "pub-1",
                        self.now,
                        _noop_inherit,
                    )
                    return ("COMPILED", (rec.rule_id, rec.version, created))
                except ConflictError as exc:
                    return ("STALE", exc.code)

            def _publish_rev2(
                target_source_id: str,
                pub_req: SourcePublishRequest,
                pub_digest: str,
                sync: threading.Barrier,
            ) -> Any:
                sync.wait()
                return self.repo2.publish_source_atomic(
                    self.tenant_id, target_source_id, pub_req, pub_digest, "pub-2", self.now
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_comp = pool.submit(_compile, rule_id, ri, barrier)
                f_pub = pool.submit(_publish_rev2, source_id, req2, digest2, barrier)
                comp_outcome = f_comp.result()
                pub_res = f_pub.result()

            self.assertTrue(pub_res.created)
            self.assertEqual(pub_res.revision.revision, 2)

            stored = self.repo1.get_rule_version(self.tenant_id, rule_id, 1)
            if comp_outcome[0] == "STALE":
                self.assertEqual(comp_outcome[1], "STALE_SOURCE")
                self.assertIsNone(stored)
            else:
                self.assertIsNotNone(stored)
                assert stored is not None
                self.assertEqual(
                    stored.state,
                    RuleState.QUARANTINED,
                    msg="Rev 1 rule compiled concurrently with rev 2 publish MUST NOT survive unquarantined",
                )
                self.assertIn(
                    (rule_id, 1),
                    {(q["rule_id"], q["version"]) for q in pub_res.quarantined_rules},
                )

    def test_race_4_concurrent_duplicate_event_delivery(self) -> None:
        event_id = f"evt-dup-{uuid.uuid4().hex[:12]}"
        ev = EventEnvelope(
            v=1,
            tenant_id=self.tenant_id,
            producer="case_adapter",
            stream_id=f"stream-{uuid.uuid4().hex[:8]}",
            seq=1,
            event_id=event_id,
            run_id="run-race-4",
            occurred_at=self.now,
            type="tool.observed",
            data={"tool": "orders.read", "status": "ok"},
        )
        digest = sha256_digest(ev.model_dump(mode="json"))
        trace = RawTraceRecord(
            tenant_id=self.tenant_id,
            trace_record_id=f"tr-{event_id}",
            run_id="run-race-4",
            tool="orders.read",
            result_status="OK",
            occurred_at=self.now,
        )
        barrier = threading.Barrier(2, timeout=15)

        def _ingest(repo: PostgresRepository) -> Any:
            barrier.wait()
            return repo.ingest_event_atomic(ev, digest, trace, self.now)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_ingest, self.repo1)
            f2 = pool.submit(_ingest, self.repo2)
            r1, r2 = f1.result(), f2.result()

        self.assertEqual(sorted([r1.status, r2.status]), ["ACCEPTED", "DUPLICATE"])
        self.assertEqual(r1.event_id, event_id)
        self.assertEqual(r2.event_id, event_id)

        traces = self.repo1.search_raw_traces(self.tenant_id, tool="orders.read")
        matching = [t for t in traces if t.trace_record_id == trace.trace_record_id]
        self.assertEqual(len(matching), 1)

    def test_race_5_repeatable_read_snapshot_vs_revision_advance(self) -> None:
        source_id = f"src-snap-{uuid.uuid4().hex[:8]}"
        rule_id = f"rule-snap-{uuid.uuid4().hex[:8]}"
        self._publish(self.repo1, source_id, revision=1, threshold_minor=5000)
        self.repo1.compile_rule_atomic(
            self.tenant_id,
            rule_id,
            1,
            RuleInput(
                source_id=source_id,
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
            ),
            "pub-1",
            self.now,
            _noop_inherit,
        )
        tr = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        self.repo1.apply_transition_atomic(
            self.tenant_id,
            rule_id,
            1,
            "tx-snap-act",
            tr,
            sha256_digest(tr.model_dump(mode="json")),
            "reviewer-1",
            self.now,
            _noop_inherit,
        )

        snapshot_taken = threading.Barrier(2, timeout=15)
        publish_done = threading.Barrier(2, timeout=15)

        def _reader() -> tuple[tuple[int, str], tuple[int, str]]:
            with self.repo1._read_snapshot() as (_, cur):
                cur.execute(
                    """
                    SELECT sp.current_revision, rv.state
                    FROM source_pointers sp
                    JOIN rule_versions rv
                      ON rv.tenant_id = sp.tenant_id
                     AND rv.source_id = sp.source_id
                    WHERE sp.tenant_id = %s AND sp.source_id = %s AND rv.rule_id = %s AND rv.version = 1
                    """,
                    (self.tenant_id, source_id, rule_id),
                )
                first = cur.fetchone()
                assert first is not None
                before = (first["current_revision"], first["state"])

                snapshot_taken.wait()
                publish_done.wait()

                cur.execute(
                    """
                    SELECT sp.current_revision, rv.state
                    FROM source_pointers sp
                    JOIN rule_versions rv
                      ON rv.tenant_id = sp.tenant_id
                     AND rv.source_id = sp.source_id
                    WHERE sp.tenant_id = %s AND sp.source_id = %s AND rv.rule_id = %s AND rv.version = 1
                    """,
                    (self.tenant_id, source_id, rule_id),
                )
                second = cur.fetchone()
                assert second is not None
                after_in_same_snapshot = (second["current_revision"], second["state"])
                return before, after_in_same_snapshot

        def _writer() -> Any:
            snapshot_taken.wait()
            res = self._publish(self.repo2, source_id, revision=2, threshold_minor=8000)
            publish_done.wait()
            return res

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_read = pool.submit(_reader)
            f_write = pool.submit(_writer)
            before, after_same = f_read.result()
            pub_res = f_write.result()

        self.assertEqual(pub_res.revision.revision, 2)
        self.assertEqual(before, (1, "ACTIVE"))
        self.assertEqual(after_same, (1, "ACTIVE"))

        # Fresh snapshot immediately observes rev 2 and quarantined rev 1 rule
        fresh_src = self.repo1.get_source(self.tenant_id, source_id)
        self.assertIsNotNone(fresh_src)
        assert fresh_src is not None
        self.assertEqual(fresh_src[0], 2)
        self.assertEqual(fresh_src[1].threshold_minor, 8000)
        self.assertIsNone(self.repo1.get_active_rule_snapshot(self.tenant_id, rule_id))
        fresh_rule = self.repo1.get_rule_version(self.tenant_id, rule_id, 1)
        self.assertIsNotNone(fresh_rule)
        assert fresh_rule is not None
        self.assertEqual(fresh_rule.state, RuleState.QUARANTINED)

    def test_race_6_two_workers_racing_lease_next_job_privileged(self) -> None:
        # Clear any stale jobs from prior test runs so only our single job is claimable
        with self.repo1._write_tx() as (_, cur):
            cur.execute("DELETE FROM worker_jobs")

        enqueued = self.repo1.enqueue_job(
            self.tenant_id,
            "DRIFT_PROBE",
            {"source_id": "*"},
            datetime.now(UTC) - timedelta(seconds=1),
        )
        barrier = threading.Barrier(2, timeout=15)

        def _claim(repo: PostgresRepository) -> Any:
            barrier.wait()
            return repo.lease_next_job_privileged(datetime.now(UTC), lease_seconds=30)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_claim, self.repo1)
            f2 = pool.submit(_claim, self.repo2)
            j1, j2 = f1.result(), f2.result()

        winners = [j for j in (j1, j2) if j is not None]
        self.assertEqual(len(winners), 1)
        winner = winners[0]
        self.assertEqual(winner.job_id, enqueued.job_id)
        self.assertEqual(winner.status, JobStatus.LEASED)
        self.assertEqual(winner.attempts, 1)
        self.assertIsNotNone(winner.lease_token)
        assert winner.lease_token is not None

        # Wrong token fenced completion fails and rolls back cleanly; valid token commits
        self.assertFalse(
            self.repo2.commit_job_result_atomic(
                self.tenant_id,
                winner.job_id,
                "wrong-token",
                {"ok": False},
                JobEffectBatch(),
                datetime.now(UTC),
            )
        )
        self.assertTrue(
            self.repo1.commit_job_result_atomic(
                self.tenant_id,
                winner.job_id,
                winner.lease_token,
                {"ok": True},
                JobEffectBatch(),
                datetime.now(UTC),
            )
        )
        completed = self.repo1.get_job(self.tenant_id, winner.job_id)
        self.assertIsNotNone(completed)
        assert completed is not None
        self.assertEqual(completed.status, JobStatus.COMPLETED)
        self.assertIsNone(completed.lease_token)
        self.assertIsNone(completed.lease_expires_at)

    def test_gate_m01_postgres_microsecond_expiry_and_live_drift_sibling(self) -> None:
        """Verify M-01 microsecond TIMESTAMPTZ expiry and live drift 5000 -> 8000 with sibling survival."""
        src_main = f"src-m01-main-{uuid.uuid4().hex[:8]}"
        src_sib = f"src-m01-sib-{uuid.uuid4().hex[:8]}"
        rule_main = f"rule-m01-main-{uuid.uuid4().hex[:8]}"
        rule_sib = f"rule-m01-sib-{uuid.uuid4().hex[:8]}"

        valid_until = datetime(2027, 6, 15, 12, 0, 0, 500_000, tzinfo=UTC)
        far_future = valid_until + timedelta(days=365)

        req_main_v1 = SourcePublishRequest(
            revision=1, threshold_minor=5000, valid_until=valid_until
        )
        self.repo1.publish_source_atomic(
            self.tenant_id,
            src_main,
            req_main_v1,
            sha256_digest(req_main_v1.model_dump(mode="json")),
            "pub-1",
            self.now,
        )
        req_sib_v1 = SourcePublishRequest(
            revision=1, threshold_minor=3000, valid_until=far_future
        )
        self.repo1.publish_source_atomic(
            self.tenant_id,
            src_sib,
            req_sib_v1,
            sha256_digest(req_sib_v1.model_dump(mode="json")),
            "pub-1",
            self.now,
        )

        # Compile and activate main rule (rev 1, threshold 5000) and independent sibling rule (threshold 3000)
        self.repo1.compile_rule_atomic(
            self.tenant_id,
            rule_main,
            1,
            RuleInput(
                source_id=src_main,
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
                scope_path="base",
            ),
            "pub-1",
            self.now,
            _noop_inherit,
        )
        self.repo1.compile_rule_atomic(
            self.tenant_id,
            rule_sib,
            1,
            RuleInput(
                source_id=src_sib,
                source_revision=1,
                tool="orders.cancel",
                currency="USD",
                operator="GTE",
                scope_path="base",
            ),
            "pub-1",
            self.now,
            _noop_inherit,
        )
        tr_act = TransitionRequest(
            expected_state="SHADOW", target_state="ACTIVE", review_id="rev-m01-act"
        )
        tr_digest = sha256_digest(tr_act.model_dump(mode="json"))
        self.repo1.apply_transition_atomic(
            self.tenant_id,
            rule_main,
            1,
            "tx-m01-main-v1",
            tr_act,
            tr_digest,
            "reviewer-1",
            self.now,
            _noop_inherit,
        )
        self.repo1.apply_transition_atomic(
            self.tenant_id,
            rule_sib,
            1,
            "tx-m01-sib-v1",
            tr_act,
            tr_digest,
            "reviewer-1",
            self.now,
            _noop_inherit,
        )

        # Microsecond boundary checks on real PostgreSQL TIMESTAMPTZ
        clock = FakeClock(valid_until - timedelta(microseconds=1))
        evaluator = RuleEvaluator(repo=self.repo1, clock=clock)
        eval_req = EvaluationRequest(
            rule_id=rule_main,
            tool="refund.reserve",
            currency="USD",
            amount_minor=5000,
        )

        res_before = evaluator.evaluate(self.tenant_id, eval_req)
        self.assertEqual(res_before.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(res_before.reason, EvaluationReason.MATCH)
        self.assertEqual(res_before.threshold_minor, 5000)
        self.assertFalse(res_before.drift_probe_triggered)

        clock.set(valid_until)
        res_exact = evaluator.evaluate(self.tenant_id, eval_req)
        self.assertEqual(res_exact.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(res_exact.reason, EvaluationReason.STALE)
        self.assertTrue(res_exact.drift_probe_triggered)

        clock.set(valid_until + timedelta(microseconds=1))
        res_after = evaluator.evaluate(self.tenant_id, eval_req)
        self.assertEqual(res_after.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(res_after.reason, EvaluationReason.STALE)
        self.assertTrue(res_after.drift_probe_triggered)

        # Live drift 5000 -> 8000 quarantines main rule v1 while active sibling survives untouched
        clock.set(valid_until - timedelta(minutes=10))
        req_main_v2 = SourcePublishRequest(
            revision=2, threshold_minor=8000, valid_until=far_future
        )
        drift_res = self.repo2.publish_source_atomic(
            self.tenant_id,
            src_main,
            req_main_v2,
            sha256_digest(req_main_v2.model_dump(mode="json")),
            "pub-2",
            clock.now(),
        )
        self.assertTrue(drift_res.created)
        self.assertEqual(
            {(q["rule_id"], q["version"]) for q in drift_res.quarantined_rules},
            {(rule_main, 1)},
        )

        # Main rule v1 is now QUARANTINED; scoped eval fails closed (STALE)
        main_v1_after = self.repo1.get_rule_version(self.tenant_id, rule_main, 1)
        assert main_v1_after is not None
        self.assertEqual(main_v1_after.state, RuleState.QUARANTINED)
        scoped_stale = evaluator.evaluate(
            self.tenant_id,
            EvaluationRequest(tool="refund.reserve", currency="USD", amount_minor=7000),
        )
        self.assertEqual(scoped_stale.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(scoped_stale.reason, EvaluationReason.STALE)

        # Independent sibling remains ACTIVE and continues advising cleanly
        sib_after = self.repo1.get_rule_version(self.tenant_id, rule_sib, 1)
        assert sib_after is not None
        self.assertEqual(sib_after.state, RuleState.ACTIVE)
        sib_eval = evaluator.evaluate(
            self.tenant_id,
            EvaluationRequest(
                rule_id=rule_sib,
                tool="orders.cancel",
                currency="USD",
                amount_minor=3000,
            ),
        )
        self.assertEqual(sib_eval.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(sib_eval.reason, EvaluationReason.MATCH)
        self.assertEqual(sib_eval.threshold_minor, 3000)

        # Recompile + activate v2 bound to rev 2 (threshold 8000) -> 7000 BELOW, 8000 MATCH
        self.repo1.compile_rule_atomic(
            self.tenant_id,
            rule_main,
            2,
            RuleInput(
                source_id=src_main,
                source_revision=2,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
                scope_path="base",
            ),
            "pub-2",
            clock.now(),
            _noop_inherit,
        )
        self.repo1.apply_transition_atomic(
            self.tenant_id,
            rule_main,
            2,
            "tx-m01-main-v2",
            tr_act,
            tr_digest,
            "reviewer-2",
            clock.now(),
            _noop_inherit,
        )
        res_7000 = evaluator.evaluate(
            self.tenant_id,
            EvaluationRequest(
                rule_id=rule_main,
                tool="refund.reserve",
                currency="USD",
                amount_minor=7000,
            ),
        )
        self.assertEqual(res_7000.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(res_7000.reason, EvaluationReason.BELOW)
        self.assertEqual(res_7000.threshold_minor, 8000)

        res_8000 = evaluator.evaluate(
            self.tenant_id,
            EvaluationRequest(
                rule_id=rule_main,
                tool="refund.reserve",
                currency="USD",
                amount_minor=8000,
            ),
        )
        self.assertEqual(res_8000.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(res_8000.reason, EvaluationReason.MATCH)
        self.assertEqual(res_8000.threshold_minor, 8000)

    def test_inherited_ancestor_expiry_and_effective_valid_until(self) -> None:
        from memvm.core.evaluator import RuleEvaluator
        from memvm.core.guard_export import export_constraint_package
        from memvm.core.models import (
            EvaluationDecision,
            EvaluationReason,
            EvaluationRequest,
        )
        from memvm.storage.protocol import FakeClock

        base_now = self.now
        exp_parent = base_now + timedelta(seconds=30)
        exp_child = base_now + timedelta(hours=1)
        clock = FakeClock(base_now)
        evaluator = RuleEvaluator(self.repo1, clock)

        self._publish(self.repo1, "src-inh-p", 1, 5000, valid_until=exp_parent)
        self._publish(self.repo1, "src-inh-c", 1, 3000, valid_until=exp_child)

        self.repo1.compile_rule_atomic(
            self.tenant_id,
            "r-inh-p",
            1,
            RuleInput(
                source_id="src-inh-p",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
                scope_path="base/tool:refund.reserve",
            ),
            "pub-1",
            clock.now(),
            _noop_inherit,
        )
        tr_act = TransitionRequest(expected_state="SHADOW", target_state="ACTIVE", review_id="rev-1")
        tr_digest = sha256_digest(tr_act.model_dump(mode="json"))
        self.repo1.apply_transition_atomic(
            self.tenant_id, "r-inh-p", 1, "tx-p-1", tr_act, tr_digest, "reviewer-1", clock.now(), _noop_inherit
        )
        self.repo1.compile_rule_atomic(
            self.tenant_id,
            "r-inh-c",
            1,
            RuleInput(
                source_id="src-inh-c",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator="GTE",
                scope_path="base/tool:refund.reserve/workflow:vip",
                parent_rule_id="r-inh-p",
                parent_version=1,
            ),
            "pub-1",
            clock.now(),
            _noop_inherit,
        )
        self.repo1.apply_transition_atomic(
            self.tenant_id, "r-inh-c", 1, "tx-c-1", tr_act, tr_digest, "reviewer-1", clock.now(), _noop_inherit
        )

        # Before parent expiry: child matches and exports effective_valid_until == exp_parent
        pkg = export_constraint_package(self.repo1, clock, self.tenant_id, "r-inh-c", 1)
        self.assertEqual(pkg.valid_until, exp_parent)

        # At exact parent expiry: child direct, child scoped, and export all fail closed before worker runs
        clock.set(exp_parent)
        res_direct = evaluator.evaluate(
            self.tenant_id,
            EvaluationRequest(
                rule_id="r-inh-c",
                tool="refund.reserve",
                currency="USD",
                amount_minor=4000,
                scope_path="base/tool:refund.reserve/workflow:vip",
            ),
        )
        self.assertEqual(res_direct.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(res_direct.reason, EvaluationReason.STALE)
        self.assertEqual(res_direct.source_valid_until, exp_parent)

        res_scoped = evaluator.evaluate(
            self.tenant_id,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=4000,
                scope_path="base/tool:refund.reserve/workflow:vip",
            ),
        )
        self.assertEqual(res_scoped.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(res_scoped.reason, EvaluationReason.STALE)
        self.assertEqual(res_scoped.source_valid_until, exp_parent)

        with self.assertRaises(ConflictError) as ctx_exp:
            export_constraint_package(self.repo1, clock, self.tenant_id, "r-inh-c", 1)
        self.assertEqual(ctx_exp.exception.code, "STALE_SOURCE")

    def test_cohort_unique_case_id_and_sample_count_gate(self) -> None:
        from memvm.core.models import PairRecordInput

        self.repo1.create_cohort(
            self.tenant_id,
            {
                "cohort_id": "coh-pg-gate",
                "rule_id": "r-pg-gate",
                "candidate_version": 1,
                "use_case": "refund-review",
                "model_revision": "m1",
                "tool_set": ["refund.reserve"],
                "source_id": "src-pg-gate",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 2,
                "decision_threshold": 0.05,
                "min_pairs": 1,
                "created_by": "rev-1",
                "created_at": self.now,
            },
        )
        p1 = PairRecordInput(
            pair_id="p-pg-1",
            case_id="case-pg-1",
            split="EVAL",
            split_group="g-pg-1",
            branch_order="WITH_FIRST",
            inputs_equivalent=True,
            with_advice_correct=True,
            without_advice_correct=False,
        )
        self.repo1.add_pairs(self.tenant_id, "coh-pg-gate", [p1], self.now)

        # Duplicate case_id across separate add_pairs calls hits PG unique index -> DUPLICATE_CASE_ID
        with self.assertRaises(ConflictError) as ctx_dup:
            self.repo1.add_pairs(
                self.tenant_id,
                "coh-pg-gate",
                [p1.model_copy(update={"pair_id": "p-pg-dup"})],
                self.now,
            )
        self.assertEqual(ctx_dup.exception.code, "DUPLICATE_CASE_ID")

        # Under-filled cohort (1 of 2) cannot finalize -> COHORT_SAMPLE_COUNT_MISMATCH
        with self.assertRaises(ConflictError) as ctx_mm:
            self.repo1.finalize_cohort_atomic(self.tenant_id, "coh-pg-gate", self.now)
        self.assertEqual(ctx_mm.exception.code, "COHORT_SAMPLE_COUNT_MISMATCH")

        # Adding 2nd distinct case allows finalization cleanly
        self.repo1.add_pairs(
            self.tenant_id,
            "coh-pg-gate",
            [p1.model_copy(update={"pair_id": "p-pg-2", "case_id": "case-pg-2", "split_group": "g-pg-2"})],
            self.now,
        )
        job = self.repo1.finalize_cohort_atomic(self.tenant_id, "coh-pg-gate", self.now)
        self.assertEqual(job.job_type.value, "EVAL_COHORT")


if __name__ == "__main__":
    unittest.main()
