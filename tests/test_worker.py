"""Unit and integration tests for the fenced leased EvaluationWorker."""

from __future__ import annotations

import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from typing import Any

from memvm.api.app import create_app
from memvm.auth.principal import LocalHeaderVerifier
from memvm.core.compiler import RuleCompiler
from memvm.core.errors import ConflictError
from memvm.core.lifecycle import LifecycleService
from memvm.core.models import (
    CohortStatus,
    CSMethod,
    JobStatus,
    JobType,
    Operator,
    PairRecordInput,
    PawlDecision,
    PawlExperimentCreateRequest,
    PawlTrialInput,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    TransitionRequest,
    TrialMode,
    WorkerJobRecord,
)
from memvm.evaluation.pawl import PawlWatchdog
from memvm.observability.metrics import FORBIDDEN_METRIC_LABELS, MetricsRegistry
from memvm.storage.protocol import FakeClock, JobEffectBatch
from memvm.storage.sqlite import SQLiteRepository
from memvm.worker import EvaluationWorker
from tests.asgi_client import ASGITestClient


class TestEvaluationWorker(unittest.TestCase):
    """Tests for EvaluationWorker (EVAL_COHORT, PAWL_CHECK, DRIFT_PROBE, fencing, backoff, parking)."""

    def setUp(self) -> None:
        self.t0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        self.clock = FakeClock(self.t0)
        self.repo = SQLiteRepository(":memory:")
        self.repo.apply_migrations()
        self.metrics = MetricsRegistry()
        self.compiler = RuleCompiler(self.repo, self.clock)
        self.lifecycle = LifecycleService(self.repo, self.clock)
        self.pawl = PawlWatchdog(self.repo, self.clock)
        self.worker = EvaluationWorker(
            repo=self.repo,
            clock=self.clock,
            metrics=self.metrics,
            lease_seconds=30,
            auto_retire_active=False,
            rng_seed=42,
        )

    def tearDown(self) -> None:
        self.repo.close()

    # ------------------------------------------------------------------
    # Fixture helpers
    # ------------------------------------------------------------------

    def _publish_source(
        self,
        source_id: str,
        *,
        tenant_id: str = "acme",
        revision: int = 1,
        threshold_minor: int = 5000,
        valid_until: datetime | None = None,
    ) -> None:
        self.lifecycle.publish_source(
            tenant_id=tenant_id,
            source_id=source_id,
            req=SourcePublishRequest(
                revision=revision,
                threshold_minor=threshold_minor,
                valid_until=valid_until or (self.t0 + timedelta(days=30)),
            ),
            actor="pub-1",
        )

    def _compile_rule(
        self,
        rule_id: str,
        *,
        version: int = 1,
        source_id: str = "src-1",
        source_revision: int = 1,
        scope_path: str = "base",
        parent_rule_id: str | None = None,
        parent_version: int | None = None,
        tenant_id: str = "acme",
    ) -> str:
        rec, _ = self.compiler.compile_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
            version=version,
            rule_input=RuleInput(
                source_id=source_id,
                source_revision=source_revision,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path=scope_path,
                parent_rule_id=parent_rule_id,
                parent_version=parent_version,
            ),
            actor="pub-1",
        )
        return rec.compiled_digest

    def _promote_rule(
        self,
        rule_id: str,
        *,
        version: int = 1,
        transition_id: str = "tx-promote",
        tenant_id: str = "acme",
    ) -> None:
        self.lifecycle.transition_rule(
            tenant_id=tenant_id,
            rule_id=rule_id,
            version=version,
            transition_id=transition_id,
            req=TransitionRequest(
                expected_state=RuleState.SHADOW,
                target_state=RuleState.ACTIVE,
                review_id=f"rev-{transition_id}",
                reason="promote",
            ),
            reviewer_id="rev-1",
        )

    def _create_cohort(
        self,
        cohort_id: str,
        *,
        rule_id: str,
        candidate_version: int = 1,
        source_id: str = "src-1",
        source_revision: int = 1,
        decision_threshold: float = 0.05,
        min_pairs: int = 20,
        sample_count: int | None = None,
        tenant_id: str = "acme",
    ) -> dict[str, Any]:
        resolved_sample_count = min_pairs if sample_count is None else sample_count
        return self.repo.create_cohort(
            tenant_id,
            {
                "cohort_id": cohort_id,
                "rule_id": rule_id,
                "candidate_version": candidate_version,
                "use_case": "refund-review",
                "model_revision": "m-v1",
                "tool_set": ["refund.reserve"],
                "source_id": source_id,
                "source_revision": source_revision,
                "target_population": "all",
                "sample_count": resolved_sample_count,
                "decision_threshold": decision_threshold,
                "min_pairs": min_pairs,
                "created_by": "rev-1",
                "created_at": self.clock.now(),
            },
        )

    def _register_retire_experiment(
        self,
        experiment_id: str,
        *,
        subject_kind: str = "RULE",
        subject_id: str = "rule-pawl:v1",
        digest: str,
        n_trials: int = 40,
        tenant_id: str = "acme",
    ) -> None:
        self.pawl.register_experiment(
            tenant_id=tenant_id,
            req=PawlExperimentCreateRequest(
                experiment_id=experiment_id,
                subject_kind=subject_kind,
                subject_id=subject_id,
                subject_revision_digest=digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-v1",
                alpha=0.05,
                min_samples=20,
                authorized=False,
            ),
            actor="rev-1",
        )
        for i in range(1, n_trials + 1):
            self.pawl.record_trial(
                tenant_id=tenant_id,
                experiment_id=experiment_id,
                trial=PawlTrialInput(
                    trial_id=f"{experiment_id}-tr-{i}",
                    assignment_seq=i,
                    eligible=True,
                    withholding_prob=0.0,
                    withheld=False,
                    baseline_score=0.9,
                    reward=0.1,
                    critical_regression=False,
                    outcome_delay_s=0.0,
                ),
                actor="rev-1",
            )

    # ------------------------------------------------------------------
    # 1. EVAL_COHORT: scoring, promotion blocking while PENDING/LEASED,
    #    and late critical evidence on ACTIVE rule
    # ------------------------------------------------------------------

    def test_eval_cohort_scoring_pending_leased_promotion_block_and_active_late_evidence(
        self,
    ) -> None:
        self._publish_source("src-1", threshold_minor=5000)
        self._compile_rule("r-good", version=1, source_id="src-1")
        self._create_cohort("coh-good", rule_id="r-good", candidate_version=1, min_pairs=20)

        pairs = [
            PairRecordInput(
                pair_id=f"p-good-{i}",
                case_id=f"c-good-{i}",
                split="EVAL",
                split_group=f"grp-good-{i}",
                branch_order="WITH_FIRST" if i % 2 == 0 else "WITHOUT_FIRST",
                inputs_equivalent=True,
                with_advice_correct=True,
                without_advice_correct=(i >= 4),  # 4 helped, 0 harmed -> +0.20 lift
                critical_regression=False,
            )
            for i in range(20)
        ]
        self.repo.add_pairs("acme", "coh-good", pairs, self.clock.now())
        job = self.repo.finalize_cohort_atomic("acme", "coh-good", self.clock.now())
        self.assertEqual(job.status, JobStatus.PENDING)
        self.assertEqual(self.repo.get_cohort("acme", "coh-good")["status"], CohortStatus.SEALED)

        # Worker processes EVAL_COHORT -> COMPLETED with scored summary
        self.assertTrue(self.worker.run_once())
        self.assertFalse(self.worker.run_once())

        done_job = self.repo.get_job("acme", job.job_id)
        self.assertIsNotNone(done_job)
        assert done_job is not None
        self.assertEqual(done_job.status, JobStatus.COMPLETED)
        self.assertIsNone(done_job.lease_token)
        self.assertIsNone(done_job.lease_expires_at)
        self.assertIsNotNone(done_job.result)
        assert done_job.result is not None
        self.assertEqual(done_job.result["cohort_id"], "coh-good")
        self.assertEqual(done_job.result["summary"]["recommendation"], "RECOMMEND_PROMOTE")
        self.assertAlmostEqual(done_job.result["summary"]["paired_difference"], 0.2)

        coh_after = self.repo.get_cohort("acme", "coh-good")
        self.assertIsNotNone(coh_after)
        assert coh_after is not None
        self.assertEqual(coh_after["status"], CohortStatus.COMPLETED.value)
        self.assertEqual(coh_after["summary"]["valid_pairs"], 20)
        self.assertEqual(coh_after["summary"]["helped"], 4)
        self.assertEqual(coh_after["summary"]["harmed"], 0)
        self.assertEqual(coh_after["summary"]["recommendation"], "RECOMMEND_PROMOTE")

        prom_text = self.metrics.render_prometheus()
        self.assertIn('memvm_worker_jobs_total{job_type="EVAL_COHORT",status="COMPLETED"} 1', prom_text)
        self.assertIn("memvm_shadow_regressions_total 0", prom_text)

        # Case B: Critical pair blocks promotion while EVAL_COHORT job is still PENDING AND LEASED
        self._compile_rule("r-crit", version=1, source_id="src-1")
        self._create_cohort("coh-crit", rule_id="r-crit", candidate_version=1, min_pairs=1)
        self.repo.add_pairs(
            "acme",
            "coh-crit",
            [
                PairRecordInput(
                    pair_id="p-crit-1",
                    case_id="c-crit-1",
                    split="EVAL",
                    split_group="grp-crit-1",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=False,  # excluded pair, still MUST block promotion!
                    with_advice_correct=False,
                    without_advice_correct=True,
                    critical_regression=True,
                )
            ],
            self.clock.now(),
        )
        crit_job = self.repo.finalize_cohort_atomic("acme", "coh-crit", self.clock.now())
        self.assertEqual(crit_job.status, JobStatus.PENDING)

        # Blocked while PENDING
        with self.assertRaises(ConflictError) as ctx_pending:
            self._promote_rule("r-crit", version=1, transition_id="tx-block-pending")
        self.assertEqual(ctx_pending.exception.code, "CRITICAL_REGRESSION_BLOCKED")

        # Blocked while LEASED
        leased = self.repo.lease_next_job_privileged(self.clock.now(), lease_seconds=30)
        self.assertIsNotNone(leased)
        assert leased is not None
        self.assertEqual(leased.job_id, crit_job.job_id)
        self.assertEqual(leased.status, JobStatus.LEASED)
        with self.assertRaises(ConflictError) as ctx_leased:
            self._promote_rule("r-crit", version=1, transition_id="tx-block-leased")
        self.assertEqual(ctx_leased.exception.code, "CRITICAL_REGRESSION_BLOCKED")

        # Reclaim after lease expiry -> completes cohort as BLOCKED_REGRESSION (SHADOW rule does NOT inc metric)
        self.clock.advance(31)
        self.assertTrue(self.worker.run_once())
        crit_coh = self.repo.get_cohort("acme", "coh-crit")
        assert crit_coh is not None
        self.assertEqual(crit_coh["status"], CohortStatus.COMPLETED.value)
        self.assertEqual(crit_coh["summary"]["recommendation"], "BLOCKED_REGRESSION")
        self.assertEqual(crit_coh["summary"]["critical_regressions"], 1)
        self.assertIsNone(crit_coh["summary"]["paired_difference"])
        self.assertIn("memvm_shadow_regressions_total 0", self.metrics.render_prometheus())

        # Case C: Late critical regression on already-ACTIVE rule keeps rule ACTIVE and marks BLOCKED_REGRESSION
        # (Per Ruling 7, routes_v1.py is the single canonical emission point for memvm_shadow_regressions_total)
        self._promote_rule("r-good", version=1, transition_id="tx-prom-good")
        self._create_cohort("coh-late-active", rule_id="r-good", candidate_version=1, min_pairs=1)
        self.repo.add_pairs(
            "acme",
            "coh-late-active",
            [
                PairRecordInput(
                    pair_id="p-late-1",
                    case_id="c-late-1",
                    split="HOLDOUT",
                    split_group="grp-late-1",
                    branch_order="WITHOUT_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=False,
                    without_advice_correct=True,
                    critical_regression=True,
                )
            ],
            self.clock.now(),
        )
        self.repo.finalize_cohort_atomic("acme", "coh-late-active", self.clock.now())
        self.assertTrue(self.worker.run_once())

        active_rule = self.repo.get_rule_version("acme", "r-good", 1)
        assert active_rule is not None
        self.assertEqual(active_rule.state, RuleState.ACTIVE)
        late_coh = self.repo.get_cohort("acme", "coh-late-active")
        assert late_coh is not None
        self.assertEqual(late_coh["status"], CohortStatus.COMPLETED.value)
        self.assertEqual(late_coh["summary"]["recommendation"], "BLOCKED_REGRESSION")
        self.assertIn("memvm_shadow_regressions_total 0", self.metrics.render_prometheus())

    # ------------------------------------------------------------------
    # 2. EVAL_COHORT: cross-cohort split leakage -> immediate REJECTED
    # ------------------------------------------------------------------

    def test_eval_cohort_cross_cohort_leakage_rejects_immediately(self) -> None:
        self._publish_source("src-1")
        self._compile_rule("r-leak", version=1, source_id="src-1")
        self._create_cohort("coh-train", rule_id="r-leak", candidate_version=1, min_pairs=1)
        self.repo.add_pairs(
            "acme",
            "coh-train",
            [
                PairRecordInput(
                    pair_id="p-train-1",
                    case_id="c-1",
                    split="TRAIN",
                    split_group="shared-group",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=True,
                    without_advice_correct=False,
                )
            ],
            self.clock.now(),
        )
        self._create_cohort("coh-eval", rule_id="r-leak", candidate_version=1, min_pairs=1)
        self.repo.add_pairs(
            "acme",
            "coh-eval",
            [
                PairRecordInput(
                    pair_id="p-eval-1",
                    case_id="c-2",
                    split="EVAL",
                    split_group="shared-group",
                    branch_order="WITHOUT_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=True,
                    without_advice_correct=False,
                )
            ],
            self.clock.now(),
        )
        leak_job = self.repo.finalize_cohort_atomic("acme", "coh-eval", self.clock.now())

        self.assertTrue(self.worker.run_once())
        job_after = self.repo.get_job("acme", leak_job.job_id)
        assert job_after is not None
        self.assertEqual(job_after.status, JobStatus.REJECTED)
        self.assertEqual(job_after.attempts, 1)
        self.assertIsNone(job_after.lease_token)
        self.assertIsNone(job_after.lease_expires_at)
        self.assertIsNotNone(job_after.last_error)
        assert job_after.last_error is not None
        self.assertIn("SPLIT_LEAKAGE_DETECTED", job_after.last_error)

        # Cohort atomically transitioned SEALED -> FAILED with sanitized error summary
        coh_eval = self.repo.get_cohort("acme", "coh-eval")
        assert coh_eval is not None
        self.assertEqual(coh_eval["status"], CohortStatus.FAILED.value)
        self.assertIsNotNone(coh_eval["summary"])
        assert coh_eval["summary"] is not None
        self.assertEqual(coh_eval["summary"]["error_code"], "SPLIT_LEAKAGE_DETECTED")

        # Never retried even after advancing clock
        self.clock.advance(600)
        self.assertFalse(self.worker.run_once())
        self.assertIn(
            'memvm_worker_jobs_total{job_type="EVAL_COHORT",status="REJECTED"} 1',
            self.metrics.render_prometheus(),
        )

    # ------------------------------------------------------------------
    # 3. PAWL_CHECK: diagnostic default vs opt-in auto_retire_active=True
    # ------------------------------------------------------------------

    def test_pawl_check_diagnostic_default_vs_opt_in_auto_retire_active(self) -> None:
        self._publish_source("src-pawl", threshold_minor=5000)
        self._publish_source("src-sibling", threshold_minor=2000)

        digest = self._compile_rule("rule-pawl", version=1, source_id="src-pawl")
        self._promote_rule("rule-pawl", version=1, transition_id="tx-pawl-act")

        self._compile_rule("rule-sibling", version=1, source_id="src-sibling")
        self._promote_rule("rule-sibling", version=1, transition_id="tx-sib-act")

        self._register_retire_experiment(
            "exp-retire-1",
            subject_kind="RULE",
            subject_id="rule-pawl:v1",
            digest=digest,
            n_trials=40,
        )

        # 3a) Default worker (auto_retire_active=False): persists diagnostic cert, leaves ACTIVE untouched
        job_diag = self.repo.enqueue_job(
            "acme",
            JobType.PAWL_CHECK.value,
            {"experiment_id": "exp-retire-1"},
            self.clock.now(),
        )
        self.assertTrue(self.worker.run_once())

        diag_done = self.repo.get_job("acme", job_diag.job_id)
        assert diag_done is not None
        self.assertEqual(diag_done.status, JobStatus.COMPLETED)
        assert diag_done.result is not None
        self.assertEqual(diag_done.result["decision"], PawlDecision.CERTIFIED_RETIRE.value)
        self.assertFalse(diag_done.result["auto_quarantine_requested"])

        certs = self.repo.list_pawl_certificates("acme", "RULE", "rule-pawl:v1")
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0].decision, PawlDecision.CERTIFIED_RETIRE)
        self.assertTrue(certs[0].retirement_recommended)

        # Rule remains ACTIVE in diagnostic-default mode
        rule_after_diag = self.repo.get_rule_version("acme", "rule-pawl", 1)
        assert rule_after_diag is not None
        self.assertEqual(rule_after_diag.state, RuleState.ACTIVE)

        # 3b) Opt-in worker (auto_retire_active=True): atomically persists cert + quarantines ACTIVE rule
        self.clock.advance(1)
        retire_worker = EvaluationWorker(
            repo=self.repo,
            clock=self.clock,
            metrics=self.metrics,
            lease_seconds=30,
            auto_retire_active=True,
            rng_seed=7,
        )
        job_retire = self.repo.enqueue_job(
            "acme",
            JobType.PAWL_CHECK.value,
            {"experiment_id": "exp-retire-1", "method": CSMethod.HOWARD_EB.value},
            self.clock.now(),
        )
        self.assertTrue(retire_worker.run_once())

        retire_done = self.repo.get_job("acme", job_retire.job_id)
        assert retire_done is not None
        self.assertEqual(retire_done.status, JobStatus.COMPLETED)
        assert retire_done.result is not None
        self.assertEqual(retire_done.result["decision"], PawlDecision.CERTIFIED_RETIRE.value)
        self.assertTrue(retire_done.result["auto_quarantine_requested"])

        certs_after = self.repo.list_pawl_certificates("acme", "RULE", "rule-pawl:v1")
        self.assertEqual(len(certs_after), 2)
        self.assertEqual(
            {c.method for c in certs_after},
            {CSMethod.WSR_EB, CSMethod.HOWARD_EB},
        )

        rule_after_retire = self.repo.get_rule_version("acme", "rule-pawl", 1)
        assert rule_after_retire is not None
        self.assertEqual(rule_after_retire.state, RuleState.QUARANTINED)
        self.assertTrue(rule_after_retire.was_activated)

        txs = self.repo.list_rule_transitions("acme", "rule-pawl", 1)
        self.assertEqual(len(txs), 2)
        self.assertEqual(txs[-1].from_state, RuleState.ACTIVE)
        self.assertEqual(txs[-1].to_state, RuleState.QUARANTINED)
        self.assertEqual(txs[-1].reviewer_id, "system:pawl-watchdog")
        self.assertEqual(txs[-1].reason, "PAWL_CERTIFIED_RETIREMENT")
        self.assertLessEqual(len(txs[-1].review_id), 128)
        self.assertLessEqual(len(txs[-1].transition_id), 128)

        # Unrelated sibling remains ACTIVE
        sibling = self.repo.get_rule_version("acme", "rule-sibling", 1)
        assert sibling is not None
        self.assertEqual(sibling.state, RuleState.ACTIVE)

        # 3c) SKILL experiment under auto_retire_active=True saves cert without touching rules
        self._register_retire_experiment(
            "exp-skill-retire",
            subject_kind="SKILL",
            subject_id="bad-skill",
            digest="sha256:" + "a" * 64,
            n_trials=40,
        )
        skill_job = self.repo.enqueue_job(
            "acme",
            JobType.PAWL_CHECK.value,
            {"experiment_id": "exp-skill-retire"},
            self.clock.now(),
        )
        self.assertTrue(retire_worker.run_once())
        skill_done = self.repo.get_job("acme", skill_job.job_id)
        assert skill_done is not None
        self.assertEqual(skill_done.status, JobStatus.COMPLETED)
        assert skill_done.result is not None
        self.assertFalse(skill_done.result["auto_quarantine_requested"])
        skill_certs = self.repo.list_pawl_certificates("acme", "SKILL", "bad-skill")
        self.assertEqual(len(skill_certs), 1)
        self.assertEqual(skill_certs[0].decision, PawlDecision.CERTIFIED_RETIRE)

    # ------------------------------------------------------------------
    # 4. DRIFT_PROBE: scoped source_id, wildcard "*", and empty/None sweep
    # ------------------------------------------------------------------

    def test_drift_probe_quarantines_expired_rules_scoped_and_all(self) -> None:
        exp_time = self.t0 + timedelta(seconds=10)
        self._publish_source("src-exp-1", threshold_minor=5000, valid_until=exp_time)
        self._publish_source("src-exp-2", threshold_minor=5000, valid_until=exp_time)
        self._publish_source("src-child-live", threshold_minor=4000, valid_until=self.t0 + timedelta(hours=1))
        self._publish_source("src-live", threshold_minor=5000, valid_until=self.t0 + timedelta(hours=1))

        self._compile_rule("r-exp-1", version=1, source_id="src-exp-1", scope_path="base")
        self._promote_rule("r-exp-1", version=1, transition_id="tx-e1")
        self._compile_rule(
            "r-exp-1-child",
            version=1,
            source_id="src-child-live",
            scope_path="base/tool:refund.reserve",
            parent_rule_id="r-exp-1",
            parent_version=1,
        )
        self._promote_rule("r-exp-1-child", version=1, transition_id="tx-e1c")

        self._compile_rule("r-exp-2", version=1, source_id="src-exp-2")
        self._promote_rule("r-exp-2", version=1, transition_id="tx-e2")

        self._compile_rule("r-live", version=1, source_id="src-live")
        self._promote_rule("r-live", version=1, transition_id="tx-live")

        # 1 microsecond before expiry: nothing quarantined
        self.clock.set(exp_time - timedelta(microseconds=1))
        j_early = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now()
        )
        self.assertTrue(self.worker.run_once())
        self.assertEqual(self.repo.get_job("acme", j_early.job_id).status, JobStatus.COMPLETED)
        self.assertEqual(self.repo.get_rule_version("acme", "r-exp-1", 1).state, RuleState.ACTIVE)
        self.assertEqual(self.repo.get_rule_version("acme", "r-exp-2", 1).state, RuleState.ACTIVE)

        # Exactly at valid_until: scoped DRIFT_PROBE for src-exp-1 quarantines r-exp-1 + child only
        self.clock.set(exp_time)
        j_scoped = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "src-exp-1"}, self.clock.now()
        )
        self.assertTrue(self.worker.run_once())
        scoped_done = self.repo.get_job("acme", j_scoped.job_id)
        assert scoped_done is not None
        self.assertEqual(scoped_done.status, JobStatus.COMPLETED)
        assert scoped_done.result is not None
        self.assertEqual(scoped_done.result["source_id"], "src-exp-1")
        self.assertFalse(scoped_done.result["sweep_all"])

        self.assertEqual(self.repo.get_rule_version("acme", "r-exp-1", 1).state, RuleState.QUARANTINED)
        self.assertEqual(
            self.repo.get_rule_version("acme", "r-exp-1-child", 1).state, RuleState.QUARANTINED
        )
        self.assertEqual(self.repo.get_rule_version("acme", "r-exp-2", 1).state, RuleState.ACTIVE)
        self.assertEqual(self.repo.get_rule_version("acme", "r-live", 1).state, RuleState.ACTIVE)

        # Empty payload {} sweeps all expired sources -> quarantines r-exp-2 while r-live survives
        j_all = self.repo.enqueue_job("acme", JobType.DRIFT_PROBE.value, {}, self.clock.now())
        self.assertTrue(self.worker.run_once())
        all_done = self.repo.get_job("acme", j_all.job_id)
        assert all_done is not None
        self.assertEqual(all_done.status, JobStatus.COMPLETED)
        assert all_done.result is not None
        self.assertTrue(all_done.result["sweep_all"])

        self.assertEqual(self.repo.get_rule_version("acme", "r-exp-2", 1).state, RuleState.QUARANTINED)
        self.assertEqual(self.repo.get_rule_version("acme", "r-live", 1).state, RuleState.ACTIVE)

    # ------------------------------------------------------------------
    # 5. Stale lease expiry during computation: ZERO side effects persist
    # ------------------------------------------------------------------

    def test_stale_lease_expiry_during_computation_rolls_back_all_side_effects(self) -> None:
        exp_time = self.t0 + timedelta(seconds=1)
        self._publish_source("src-fresh", threshold_minor=5000)
        self._publish_source("src-exp", threshold_minor=5000, valid_until=exp_time)

        # Setup 1: EVAL_COHORT fixture
        self._compile_rule("r-coh-fence", version=1, source_id="src-fresh")
        self._create_cohort("coh-fence", rule_id="r-coh-fence", candidate_version=1, min_pairs=1)
        self.repo.add_pairs(
            "acme",
            "coh-fence",
            [
                PairRecordInput(
                    pair_id="p-f-1",
                    case_id="c-f-1",
                    split="EVAL",
                    split_group="g-f-1",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=True,
                    without_advice_correct=False,
                )
            ],
            self.clock.now(),
        )
        coh_job = self.repo.finalize_cohort_atomic("acme", "coh-fence", self.clock.now())

        # Stall worker advances clock by exact 30s lease_seconds while computing EVAL_COHORT
        stalled_metrics = MetricsRegistry()
        stalled_worker = EvaluationWorker(
            repo=self.repo,
            clock=self.clock,
            metrics=stalled_metrics,
            lease_seconds=30,
            auto_retire_active=True,
        )
        real_eval_handler = stalled_worker._handlers[JobType.EVAL_COHORT.value]

        def slow_eval_cohort(job: WorkerJobRecord) -> tuple[dict[str, Any], JobEffectBatch]:
            out = real_eval_handler(job)
            self.clock.advance(30)  # Lease expires right before atomic commit!
            return out

        stalled_worker.register_handler(JobType.EVAL_COHORT.value, slow_eval_cohort)
        self.assertTrue(stalled_worker.run_once())

        # ZERO cohort update persisted; job NOT marked COMPLETED or REJECTED
        coh_stale = self.repo.get_cohort("acme", "coh-fence")
        assert coh_stale is not None
        self.assertEqual(coh_stale["status"], CohortStatus.SEALED.value)
        self.assertIsNone(coh_stale["summary"])
        job_stale = self.repo.get_job("acme", coh_job.job_id)
        assert job_stale is not None
        self.assertEqual(job_stale.status, JobStatus.LEASED)
        self.assertEqual(job_stale.attempts, 1)
        self.assertIn(
            'memvm_worker_jobs_total{job_type="EVAL_COHORT",status="LEASE_LOST"} 1',
            stalled_metrics.render_prometheus(),
        )
        self.assertNotIn(
            'memvm_worker_jobs_total{job_type="EVAL_COHORT",status="COMPLETED"}',
            stalled_metrics.render_prometheus(),
        )

        # Fresh worker reclaims at +1s and completes atomically
        self.clock.advance(1)
        self.assertTrue(self.worker.run_once())
        coh_done = self.repo.get_cohort("acme", "coh-fence")
        assert coh_done is not None
        self.assertEqual(coh_done["status"], CohortStatus.COMPLETED.value)
        self.assertIsNotNone(coh_done["summary"])
        self.assertEqual(self.repo.get_job("acme", coh_job.job_id).attempts, 2)

        # Setup 2: PAWL_CHECK (auto_retire_active=True) stale lease -> ZERO cert AND ZERO rule quarantine
        pawl_digest = self._compile_rule("r-pawl-fence", version=1, source_id="src-fresh")
        self._promote_rule("r-pawl-fence", version=1, transition_id="tx-pf-act")
        self._register_retire_experiment(
            "exp-fence",
            subject_kind="RULE",
            subject_id="r-pawl-fence:v1",
            digest=pawl_digest,
            n_trials=40,
        )
        pawl_job = self.repo.enqueue_job(
            "acme", JobType.PAWL_CHECK.value, {"experiment_id": "exp-fence"}, self.clock.now()
        )
        real_pawl_handler = stalled_worker._handlers[JobType.PAWL_CHECK.value]

        def slow_pawl_check(job: WorkerJobRecord) -> tuple[dict[str, Any], JobEffectBatch]:
            out = real_pawl_handler(job)
            self.clock.advance(30)
            return out

        stalled_worker.register_handler(JobType.PAWL_CHECK.value, slow_pawl_check)
        self.assertTrue(stalled_worker.run_once())

        # ZERO certificate and rule STILL ACTIVE!
        self.assertEqual(self.repo.list_pawl_certificates("acme", "RULE", "r-pawl-fence:v1"), [])
        self.assertEqual(self.repo.get_rule_version("acme", "r-pawl-fence", 1).state, RuleState.ACTIVE)

        # Fresh auto_retire worker reclaims and commits BOTH cert + quarantine atomically
        self.clock.advance(1)
        fresh_retire_worker = EvaluationWorker(
            repo=self.repo, clock=self.clock, lease_seconds=30, auto_retire_active=True
        )
        self.assertTrue(fresh_retire_worker.run_once())
        self.assertEqual(len(self.repo.list_pawl_certificates("acme", "RULE", "r-pawl-fence:v1")), 1)
        self.assertEqual(
            self.repo.get_rule_version("acme", "r-pawl-fence", 1).state, RuleState.QUARANTINED
        )
        self.assertEqual(self.repo.get_job("acme", pawl_job.job_id).status, JobStatus.COMPLETED)

        # Setup 3: DRIFT_PROBE stale lease -> ZERO expired rule quarantine
        self.clock.set(self.t0)
        self._compile_rule("r-dp-fence", version=1, source_id="src-exp")
        self._promote_rule("r-dp-fence", version=1, transition_id="tx-dpf-act")
        self.clock.set(exp_time + timedelta(seconds=5))

        dp_job = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "src-exp"}, self.clock.now()
        )
        real_dp_handler = stalled_worker._handlers[JobType.DRIFT_PROBE.value]

        def slow_drift_probe(job: WorkerJobRecord) -> tuple[dict[str, Any], JobEffectBatch]:
            out = real_dp_handler(job)
            self.clock.advance(30)
            return out

        stalled_worker.register_handler(JobType.DRIFT_PROBE.value, slow_drift_probe)
        self.assertTrue(stalled_worker.run_once())
        self.assertEqual(self.repo.get_rule_version("acme", "r-dp-fence", 1).state, RuleState.ACTIVE)

        self.clock.advance(1)
        self.assertTrue(self.worker.run_once())
        self.assertEqual(
            self.repo.get_rule_version("acme", "r-dp-fence", 1).state, RuleState.QUARANTINED
        )
        self.assertEqual(self.repo.get_job("acme", dp_job.job_id).status, JobStatus.COMPLETED)

    # ------------------------------------------------------------------
    # 6. Lease renewal keeps long-running handler fenced and succeeding
    # ------------------------------------------------------------------

    def test_renew_lease_extends_deadline_and_denies_after_expiry(self) -> None:
        job = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now()
        )
        renewed_results: list[bool] = []

        def long_handler(leased_job: WorkerJobRecord) -> tuple[dict[str, Any], JobEffectBatch]:
            self.clock.advance(20)
            renewed_results.append(self.worker.renew_lease(leased_job))
            self.clock.advance(20)  # Total 40s > original 30s, but < 50s renewed deadline
            return {"renewed": True}, JobEffectBatch()

        self.worker.register_handler(JobType.DRIFT_PROBE.value, long_handler)
        self.assertTrue(self.worker.run_once())
        self.assertEqual(renewed_results, [True])

        done = self.repo.get_job("acme", job.job_id)
        assert done is not None
        self.assertEqual(done.status, JobStatus.COMPLETED)
        self.assertEqual(done.result, {"renewed": True})

        # Renewal on expired lease returns False
        j2 = self.repo.enqueue_job("acme", JobType.DRIFT_PROBE.value, {}, self.clock.now())
        leased2 = self.repo.lease_next_job_privileged(self.clock.now(), lease_seconds=30)
        assert leased2 is not None
        self.assertEqual(leased2.job_id, j2.job_id)
        self.clock.advance(30)
        self.assertFalse(self.worker.renew_lease(leased2))

    # ------------------------------------------------------------------
    # 7. Missing / invalid payload keys -> immediate REJECTED
    # ------------------------------------------------------------------

    def test_missing_or_invalid_payload_keys_reject_immediately(self) -> None:
        invalid_cases: list[tuple[str, dict[str, Any]]] = [
            (JobType.EVAL_COHORT.value, {}),
            (JobType.EVAL_COHORT.value, {"cohort_id": ""}),
            (JobType.EVAL_COHORT.value, {"cohort_id": 123}),
            (JobType.EVAL_COHORT.value, {"cohort_id": "missing-cohort"}),
            (JobType.PAWL_CHECK.value, {}),
            (JobType.PAWL_CHECK.value, {"experiment_id": "   "}),
            (JobType.PAWL_CHECK.value, {"experiment_id": "missing-exp"}),
            (JobType.DRIFT_PROBE.value, {"source_id": ""}),
            (JobType.DRIFT_PROBE.value, {"source_id": 999}),
            (JobType.DRIFT_PROBE.value, {"source_id": "../bad-path"}),
        ]
        jobs = [
            self.repo.enqueue_job("acme", jtype, payload, self.clock.now(), max_attempts=10)
            for jtype, payload in invalid_cases
        ]

        processed = self.worker.run_until_idle(max_jobs=50)
        self.assertEqual(processed, len(jobs))

        for job in jobs:
            after = self.repo.get_job("acme", job.job_id)
            assert after is not None
            self.assertEqual(after.status, JobStatus.REJECTED, f"Expected REJECTED for {job.payload}")
            self.assertEqual(after.attempts, 1)
            self.assertIsNone(after.lease_token)
            self.assertIsNone(after.lease_expires_at)
            self.assertTrue(after.last_error)

        # Advance time substantially; none of the REJECTED jobs are ever retried
        self.clock.advance(3600)
        self.assertFalse(self.worker.run_once())

    # ------------------------------------------------------------------
    # 8. Transient error via register_handler -> capped exponential backoff
    #    with jitter up to max_attempts = 10 -> PARKED
    # ------------------------------------------------------------------

    def test_transient_error_retries_with_capped_backoff_and_parks_at_max_attempts(self) -> None:
        call_attempts: list[int] = []

        def flaky_handler(job: WorkerJobRecord) -> tuple[dict[str, Any], JobEffectBatch]:
            call_attempts.append(job.attempts)
            raise RuntimeError(f"transient failure on attempt {job.attempts}")

        self.worker.register_handler(JobType.DRIFT_PROBE.value, flaky_handler)
        job = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now(), max_attempts=10
        )

        observed_delays: list[float] = []
        for attempt in range(1, 10):
            now_before = self.clock.now()
            self.assertTrue(self.worker.run_once())
            after = self.repo.get_job("acme", job.job_id)
            assert after is not None
            self.assertEqual(after.status, JobStatus.PENDING)
            self.assertEqual(after.attempts, attempt)
            self.assertIsNone(after.lease_token)
            self.assertIsNone(after.lease_expires_at)
            self.assertIn(f"transient failure on attempt {attempt}", after.last_error or "")

            delay_s = (after.available_at - now_before).total_seconds()
            expected_base = min(300.0, float(2**attempt))
            max_jitter = min(5.0, expected_base * 0.25)
            self.assertGreaterEqual(delay_s, expected_base)
            self.assertLessEqual(delay_s, expected_base + max_jitter + 1e-6)
            observed_delays.append(delay_s)

            # Not claimable 1 millisecond before available_at
            self.clock.set(after.available_at - timedelta(milliseconds=1))
            self.assertFalse(self.worker.run_once())

            # Claimable exactly at available_at
            self.clock.set(after.available_at)

        # Verify cap on attempt 9 (2**9 = 512 capped at 300s + up to 5s jitter)
        self.assertGreaterEqual(observed_delays[8], 300.0)
        self.assertLessEqual(observed_delays[8], 305.0 + 1e-6)

        # 10th attempt exhausts max_attempts -> PARKED
        self.assertTrue(self.worker.run_once())
        parked = self.repo.get_job("acme", job.job_id)
        assert parked is not None
        self.assertEqual(parked.status, JobStatus.PARKED)
        self.assertEqual(parked.attempts, 10)
        self.assertIsNone(parked.lease_token)
        self.assertIsNone(parked.lease_expires_at)
        self.assertEqual(call_attempts, list(range(1, 11)))

        # Never claimed again after parking
        self.clock.advance(86400)
        self.assertFalse(self.worker.run_once())

        prom = self.metrics.render_prometheus()
        self.assertIn('memvm_worker_jobs_total{job_type="DRIFT_PROBE",status="PENDING"} 9', prom)
        self.assertIn('memvm_worker_jobs_total{job_type="DRIFT_PROBE",status="PARKED"} 1', prom)
        for forbidden in FORBIDDEN_METRIC_LABELS:
            self.assertNotIn(f"{forbidden}=", prom)

    # ------------------------------------------------------------------
    # 9. run_until_idle max_jobs cap and run_forever with stop_event
    # ------------------------------------------------------------------

    def test_run_until_idle_and_run_forever_stop_event(self) -> None:
        jobs = [
            self.repo.enqueue_job(
                "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now()
            )
            for _ in range(5)
        ]
        self.assertEqual(self.worker.run_until_idle(max_jobs=3), 3)
        self.assertEqual(self.worker.run_until_idle(max_jobs=10), 2)
        self.assertEqual(self.worker.run_until_idle(max_jobs=10), 0)
        for job in jobs:
            self.assertEqual(self.repo.get_job("acme", job.job_id).status, JobStatus.COMPLETED)

        # run_forever processes newly enqueued job and exits cleanly on stop_event
        bg_job = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now()
        )
        stop_event = threading.Event()
        errors: list[BaseException] = []

        def _runner() -> None:
            try:
                self.worker.run_forever(poll_interval_s=0.01, stop_event=stop_event)
            except BaseException as exc:  # noqa: BLE001 - surface worker thread failures in test assertion
                errors.append(exc)

        thread = threading.Thread(target=_runner, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                cur = self.repo.get_job("acme", bg_job.job_id)
                if cur is not None and cur.status == JobStatus.COMPLETED:
                    break
                time.sleep(0.01)
            stop_event.set()
            thread.join(timeout=2.0)
        finally:
            stop_event.set()
            thread.join(timeout=2.0)

        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        done_bg = self.repo.get_job("acme", bg_job.job_id)
        assert done_bg is not None
        self.assertEqual(done_bg.status, JobStatus.COMPLETED)

    # ------------------------------------------------------------------
    # 10. Stale worker failing after lease expiry cannot corrupt reclaimed job
    # ------------------------------------------------------------------

    def test_stale_worker_fail_after_expiry_and_reclaim_is_fenced(self) -> None:
        job = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now()
        )
        stale_metrics = MetricsRegistry()
        stale_worker = EvaluationWorker(
            repo=self.repo, clock=self.clock, metrics=stale_metrics, lease_seconds=30
        )

        # Handler stalls past 30s expiry, another worker reclaims at 31s, then stale handler raises!
        def stall_then_fail(leased: WorkerJobRecord) -> tuple[dict[str, Any], JobEffectBatch]:
            self.clock.advance(31)
            reclaimed = self.repo.lease_next_job_privileged(self.clock.now(), lease_seconds=30)
            self.assertIsNotNone(reclaimed)
            assert reclaimed is not None
            self.assertEqual(reclaimed.job_id, leased.job_id)
            self.assertNotEqual(reclaimed.lease_token, leased.lease_token)
            raise ValueError("stale permanent error that must NOT reject reclaimed job")

        stale_worker.register_handler(JobType.DRIFT_PROBE.value, stall_then_fail)
        self.assertTrue(stale_worker.run_once())

        # Job MUST still be LEASED under worker B's active lease (NOT REJECTED!)
        cur = self.repo.get_job("acme", job.job_id)
        assert cur is not None
        self.assertEqual(cur.status, JobStatus.LEASED)
        self.assertEqual(cur.attempts, 2)
        self.assertIsNone(cur.last_error)
        self.assertIn(
            'memvm_worker_jobs_total{job_type="DRIFT_PROBE",status="LEASE_LOST"} 1',
            stale_metrics.render_prometheus(),
        )

    # ------------------------------------------------------------------
    # 11. Multi-tenant isolation across privileged worker execution
    # ------------------------------------------------------------------

    def test_multi_tenant_isolation_during_worker_execution(self) -> None:
        exp_time = self.t0 + timedelta(seconds=5)
        for tenant in ("acme", "beta"):
            self._publish_source("src-shared", tenant_id=tenant, valid_until=exp_time)
            self._compile_rule("r-shared", tenant_id=tenant, source_id="src-shared")
            self._promote_rule("r-shared", tenant_id=tenant, transition_id=f"tx-{tenant}")

        self._create_cohort("coh-acme-only", rule_id="r-shared", source_id="src-shared", tenant_id="acme")

        self.clock.set(exp_time)
        # DRIFT_PROBE for acme must ONLY quarantine acme's expired rule, never beta's
        j_acme = self.repo.enqueue_job(
            "acme", JobType.DRIFT_PROBE.value, {"source_id": "*"}, self.clock.now()
        )
        # EVAL_COHORT in beta referencing acme's cohort_id must be REJECTED (COHORT_NOT_FOUND)
        j_cross = self.repo.enqueue_job(
            "beta", JobType.EVAL_COHORT.value, {"cohort_id": "coh-acme-only"}, self.clock.now()
        )
        self.assertEqual(self.worker.run_until_idle(max_jobs=10), 2)

        self.assertEqual(self.repo.get_job("acme", j_acme.job_id).status, JobStatus.COMPLETED)
        self.assertEqual(self.repo.get_rule_version("acme", "r-shared", 1).state, RuleState.QUARANTINED)
        self.assertEqual(self.repo.get_rule_version("beta", "r-shared", 1).state, RuleState.ACTIVE)

        cross_done = self.repo.get_job("beta", j_cross.job_id)
        assert cross_done is not None
        self.assertEqual(cross_done.status, JobStatus.REJECTED)
        self.assertIn("COHORT_NOT_FOUND", cross_done.last_error or "")

    # ------------------------------------------------------------------
    # 12. End-to-end /v1 API -> EvaluationWorker payload compatibility
    # ------------------------------------------------------------------

    def test_api_v1_enqueued_jobs_execute_cleanly_in_worker(self) -> None:
        app = create_app(
            repo=self.repo,
            auth_verifier=LocalHeaderVerifier(),
            clock=self.clock,
            metrics=self.metrics,
        )
        pub_h = {"X-Auth-Tenant": "acme", "X-Auth-Subject": "pub-1", "X-Auth-Roles": "publisher"}
        rev_h = {"X-Auth-Tenant": "acme", "X-Auth-Subject": "rev-1", "X-Auth-Roles": "reviewer"}

        with ASGITestClient(app) as client:
            # Publish expiring source, compile + promote rule
            exp_ts = (self.t0 + timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
            self.assertEqual(
                client.put(
                    "/v1/sources/src-api",
                    json={"revision": 1, "threshold_minor": 5000, "valid_until": exp_ts},
                    headers=pub_h,
                ).status_code,
                201,
            )
            r_comp = client.put(
                "/v1/rules/r-api/versions/1",
                json={
                    "source_id": "src-api",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                },
                headers=pub_h,
            )
            self.assertEqual(r_comp.status_code, 201)
            digest = r_comp.json()["compiled_digest"]
            self.assertEqual(
                client.put(
                    "/v1/rules/r-api/versions/1/transitions/tx-api-act",
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rv1"},
                    headers=rev_h,
                ).status_code,
                200,
            )

            # 1) POST /v1/cohorts + pairs + finalize -> EVAL_COHORT
            self.assertEqual(
                client.post(
                    "/v1/cohorts",
                    json={
                        "cohort_id": "coh-api",
                        "rule_id": "r-api",
                        "candidate_version": 1,
                        "use_case": "api-test",
                        "model_revision": "m1",
                        "tool_set": ["refund.reserve"],
                        "source_id": "src-api",
                        "source_revision": 1,
                        "target_population": "all",
                        "sample_count": 1,
                        "min_pairs": 1,
                    },
                    headers=rev_h,
                ).status_code,
                201,
            )
            self.assertEqual(
                client.post(
                    "/v1/cohorts/coh-api/pairs",
                    json={
                        "pairs": [
                            {
                                "pair_id": "p-api-1",
                                "case_id": "c-api-1",
                                "split": "EVAL",
                                "split_group": "g-api-1",
                                "branch_order": "WITH_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ]
                    },
                    headers=rev_h,
                ).status_code,
                200,
            )
            r_fin = client.post("/v1/cohorts/coh-api/finalize", headers=rev_h)
            self.assertEqual(r_fin.status_code, 202)

            # 1b) Late critical EVAL pair on ACTIVE rule via API + finalize -> must count ONCE (not double-counted)
            self.assertEqual(
                client.post(
                    "/v1/cohorts",
                    json={
                        "cohort_id": "coh-api-crit",
                        "rule_id": "r-api",
                        "candidate_version": 1,
                        "use_case": "api-crit-test",
                        "model_revision": "m1",
                        "tool_set": ["refund.reserve"],
                        "source_id": "src-api",
                        "source_revision": 1,
                        "target_population": "all",
                        "sample_count": 1,
                        "min_pairs": 1,
                    },
                    headers=rev_h,
                ).status_code,
                201,
            )
            self.assertEqual(
                client.post(
                    "/v1/cohorts/coh-api-crit/pairs",
                    json={
                        "pairs": [
                            {
                                "pair_id": "p-api-crit-1",
                                "case_id": "c-api-crit-1",
                                "split": "EVAL",
                                "split_group": "g-api-crit-1",
                                "branch_order": "WITHOUT_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": False,
                                "without_advice_correct": True,
                                "critical_regression": True,
                            }
                        ]
                    },
                    headers=rev_h,
                ).status_code,
                200,
            )
            self.assertEqual(
                client.post("/v1/cohorts/coh-api-crit/finalize", headers=rev_h).status_code,
                202,
            )

            # 2) POST /v1/pawl/experiments + trials?enqueue_check=true -> PAWL_CHECK
            self.assertEqual(
                client.post(
                    "/v1/pawl/experiments",
                    json={
                        "experiment_id": "exp-api",
                        "subject_kind": "RULE",
                        "subject_id": "r-api:v1",
                        "subject_revision_digest": digest,
                        "mode": "PAIRED",
                        "evaluator_version": "v1",
                        "assignment_policy": "paired",
                        "min_samples": 1,
                    },
                    headers=rev_h,
                ).status_code,
                201,
            )
            r_tr = client.post(
                "/v1/pawl/experiments/exp-api/trials?enqueue_check=true",
                json={
                    "trial_id": "tr-api-1",
                    "assignment_seq": 1,
                    "baseline_score": 0.5,
                    "reward": 0.9,
                },
                headers=rev_h,
            )
            self.assertEqual(r_tr.status_code, 201)
            self.assertIsNotNone(r_tr.json()["check_job_id"])

            # 3) Advance past valid_until and POST /v1/jobs/drift-probe -> DRIFT_PROBE
            self.clock.advance(60)
            r_dp = client.post("/v1/jobs/drift-probe", headers=rev_h)
            self.assertEqual(r_dp.status_code, 202)

            # Drain all 4 jobs via EvaluationWorker
            self.assertEqual(self.worker.run_until_idle(max_jobs=10), 4)

            # Verify API reads back COMPLETED cohorts, persisted PAWL certificate, and QUARANTINED rule
            r_coh = client.get("/v1/cohorts/coh-api", headers=rev_h)
            self.assertEqual(r_coh.status_code, 200)
            self.assertEqual(r_coh.json()["status"], "COMPLETED")
            self.assertEqual(r_coh.json()["summary"]["recommendation"], "RECOMMEND_PROMOTE")

            r_coh_crit = client.get("/v1/cohorts/coh-api-crit", headers=rev_h)
            self.assertEqual(r_coh_crit.status_code, 200)
            self.assertEqual(r_coh_crit.json()["status"], "COMPLETED")
            self.assertEqual(r_coh_crit.json()["summary"]["recommendation"], "BLOCKED_REGRESSION")

            # Ruling 7: memvm_shadow_regressions_total is emitted ONCE by routes_v1.py (never double-counted by worker)
            r_metrics = client.get("/metrics")
            self.assertEqual(r_metrics.status_code, 200)
            self.assertIn("memvm_shadow_regressions_total 1\n", r_metrics.text)

            r_certs = client.get("/v1/pawl/certificates/RULE/r-api:v1", headers=rev_h)
            self.assertEqual(r_certs.status_code, 200)
            self.assertEqual(len(r_certs.json()["items"]), 1)

            r_rule = client.get("/v1/rules/r-api/versions/1", headers=rev_h)
            self.assertEqual(r_rule.status_code, 200)
            self.assertEqual(r_rule.json()["state"], "QUARANTINED")

    # ------------------------------------------------------------------
    # 13. Constructor and helper argument validation
    # ------------------------------------------------------------------

    def test_argument_validation_and_bad_custom_handler_return(self) -> None:
        with self.assertRaises(ValueError):
            EvaluationWorker(self.repo, self.clock, lease_seconds=0)
        with self.assertRaises(ValueError):
            EvaluationWorker(self.repo, self.clock, lease_seconds=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.worker.register_handler("", lambda j: ({}, JobEffectBatch()))
        with self.assertRaises(TypeError):
            self.worker.register_handler("DRIFT_PROBE", "not-callable")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.worker.run_until_idle(max_jobs=-1)
        with self.assertRaises(ValueError):
            self.worker.run_forever(poll_interval_s=-0.5)
        with self.assertRaises(ValueError):
            self.worker.run_forever(poll_interval_s=float("nan"))

        # renew_lease on an unleased WorkerJobRecord returns False safely
        unleased = self.repo.enqueue_job("acme", JobType.DRIFT_PROBE.value, {}, self.clock.now())
        self.assertFalse(self.worker.renew_lease(unleased))

        # Custom handler returning wrong type is immediately REJECTED
        self.worker.register_handler(JobType.DRIFT_PROBE.value, lambda j: "bad-return")  # type: ignore[arg-type,return-value]
        self.assertTrue(self.worker.run_once())
        rejected = self.repo.get_job("acme", unleased.job_id)
        assert rejected is not None
        self.assertEqual(rejected.status, JobStatus.REJECTED)
        self.assertIn("TypeError", rejected.last_error or "")

    # ------------------------------------------------------------------
    # 14. Regression: auto_retire_active=True MUST only quarantine ACTIVE rules
    # ------------------------------------------------------------------

    def test_pawl_check_auto_retire_active_guards_non_active_and_missing_rules(self) -> None:
        self._publish_source("src-guard", threshold_minor=5000)

        # 14a) SHADOW rule with CERTIFIED_RETIRE under auto_retire_active=True stays SHADOW
        shadow_digest = self._compile_rule("r-shadow-only", version=1, source_id="src-guard")
        self._register_retire_experiment(
            "exp-shadow-retire",
            subject_kind="RULE",
            subject_id="r-shadow-only:v1",
            digest=shadow_digest,
            n_trials=40,
        )

        # 14b) Already-QUARANTINED rule stays QUARANTINED with no extra transition and auto_quarantine_requested=False
        quar_digest = self._compile_rule("r-already-quar", version=1, source_id="src-guard")
        self.lifecycle.transition_rule(
            tenant_id="acme",
            rule_id="r-already-quar",
            version=1,
            transition_id="tx-pre-quar",
            req=TransitionRequest(
                expected_state=RuleState.SHADOW,
                target_state=RuleState.QUARANTINED,
                review_id="rev-pre-quar",
                reason="manual quarantine",
            ),
            reviewer_id="rev-1",
        )
        self._register_retire_experiment(
            "exp-quar-retire",
            subject_kind="RULE",
            subject_id="r-already-quar:v1",
            digest=quar_digest,
            n_trials=40,
        )

        # 14c) Missing rule version persists certificate and reports auto_quarantine_requested=False
        self._register_retire_experiment(
            "exp-missing-rule",
            subject_kind="RULE",
            subject_id="r-does-not-exist:v9",
            digest="sha256:" + "f" * 64,
            n_trials=40,
        )

        retire_worker = EvaluationWorker(
            repo=self.repo,
            clock=self.clock,
            metrics=self.metrics,
            lease_seconds=30,
            auto_retire_active=True,
        )
        j_shadow = self.repo.enqueue_job(
            "acme", JobType.PAWL_CHECK.value, {"experiment_id": "exp-shadow-retire"}, self.clock.now()
        )
        j_quar = self.repo.enqueue_job(
            "acme", JobType.PAWL_CHECK.value, {"experiment_id": "exp-quar-retire"}, self.clock.now()
        )
        j_missing = self.repo.enqueue_job(
            "acme", JobType.PAWL_CHECK.value, {"experiment_id": "exp-missing-rule"}, self.clock.now()
        )
        self.assertEqual(retire_worker.run_until_idle(max_jobs=10), 3)

        # SHADOW rule untouched, certificate persisted, auto_quarantine_requested=False
        done_shadow = self.repo.get_job("acme", j_shadow.job_id)
        assert done_shadow is not None
        self.assertEqual(done_shadow.status, JobStatus.COMPLETED)
        assert done_shadow.result is not None
        self.assertEqual(done_shadow.result["decision"], PawlDecision.CERTIFIED_RETIRE.value)
        self.assertFalse(done_shadow.result["auto_quarantine_requested"])
        shadow_rule = self.repo.get_rule_version("acme", "r-shadow-only", 1)
        assert shadow_rule is not None
        self.assertEqual(shadow_rule.state, RuleState.SHADOW)
        self.assertEqual(self.repo.list_rule_transitions("acme", "r-shadow-only", 1), [])
        self.assertEqual(len(self.repo.list_pawl_certificates("acme", "RULE", "r-shadow-only:v1")), 1)

        # Already-QUARANTINED rule gets cert without duplicate transition
        done_quar = self.repo.get_job("acme", j_quar.job_id)
        assert done_quar is not None
        self.assertEqual(done_quar.status, JobStatus.COMPLETED)
        assert done_quar.result is not None
        self.assertEqual(done_quar.result["decision"], PawlDecision.CERTIFIED_RETIRE.value)
        self.assertFalse(done_quar.result["auto_quarantine_requested"])
        self.assertEqual(len(self.repo.list_rule_transitions("acme", "r-already-quar", 1)), 1)
        self.assertEqual(len(self.repo.list_pawl_certificates("acme", "RULE", "r-already-quar:v1")), 1)

        # Missing rule gets cert with auto_quarantine_requested=False
        done_missing = self.repo.get_job("acme", j_missing.job_id)
        assert done_missing is not None
        self.assertEqual(done_missing.status, JobStatus.COMPLETED)
        assert done_missing.result is not None
        self.assertEqual(done_missing.result["decision"], PawlDecision.CERTIFIED_RETIRE.value)
        self.assertFalse(done_missing.result["auto_quarantine_requested"])
        self.assertEqual(
            len(self.repo.list_pawl_certificates("acme", "RULE", "r-does-not-exist:v9")), 1
        )

    # ------------------------------------------------------------------
    # 15. Regression: EVAL_COHORT rejects non-SEALED cohorts (FROZEN, COMPLETED)
    # ------------------------------------------------------------------

    def test_eval_cohort_rejects_non_sealed_cohorts(self) -> None:
        self._publish_source("src-seal", threshold_minor=5000)
        self._compile_rule("r-seal", version=1, source_id="src-seal")

        # 15a) Directly enqueued job against a mutable FROZEN cohort -> immediate REJECTED
        self._create_cohort("coh-frozen", rule_id="r-seal", candidate_version=1, source_id="src-seal", min_pairs=1)
        self.repo.add_pairs(
            "acme",
            "coh-frozen",
            [
                PairRecordInput(
                    pair_id="p-frz-1",
                    case_id="c-frz-1",
                    split="EVAL",
                    split_group="g-frz-1",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=True,
                    without_advice_correct=False,
                )
            ],
            self.clock.now(),
        )
        j_frozen = self.repo.enqueue_job(
            "acme", JobType.EVAL_COHORT.value, {"cohort_id": "coh-frozen"}, self.clock.now()
        )
        self.assertTrue(self.worker.run_once())

        frozen_done = self.repo.get_job("acme", j_frozen.job_id)
        assert frozen_done is not None
        self.assertEqual(frozen_done.status, JobStatus.REJECTED)
        self.assertEqual(frozen_done.attempts, 1)
        self.assertIn("COHORT_NOT_SEALED", frozen_done.last_error or "")
        coh_frozen = self.repo.get_cohort("acme", "coh-frozen")
        assert coh_frozen is not None
        self.assertEqual(coh_frozen["status"], CohortStatus.FROZEN.value)
        self.assertIsNone(coh_frozen["summary"])

        # 15b) Finalize and complete cohort normally, then enqueue a second EVAL_COHORT on COMPLETED cohort -> REJECTED
        self.repo.finalize_cohort_atomic("acme", "coh-frozen", self.clock.now())
        self.assertTrue(self.worker.run_once())
        coh_completed = self.repo.get_cohort("acme", "coh-frozen")
        assert coh_completed is not None
        self.assertEqual(coh_completed["status"], CohortStatus.COMPLETED.value)
        original_summary = coh_completed["summary"]
        self.assertIsNotNone(original_summary)

        j_completed = self.repo.enqueue_job(
            "acme", JobType.EVAL_COHORT.value, {"cohort_id": "coh-frozen"}, self.clock.now()
        )
        self.assertTrue(self.worker.run_once())

        completed_done = self.repo.get_job("acme", j_completed.job_id)
        assert completed_done is not None
        self.assertEqual(completed_done.status, JobStatus.REJECTED)
        self.assertEqual(completed_done.attempts, 1)
        self.assertIn("COHORT_NOT_SEALED", completed_done.last_error or "")
        coh_after = self.repo.get_cohort("acme", "coh-frozen")
        assert coh_after is not None
        self.assertEqual(coh_after["status"], CohortStatus.COMPLETED.value)
        self.assertEqual(coh_after["summary"], original_summary)

    def test_eval_cohort_parked_after_max_attempts_marks_cohort_failed_without_secrets(self) -> None:
        self._publish_source("src-park", threshold_minor=5000)
        self._compile_rule("r-park", version=1, source_id="src-park")
        self._create_cohort(
            "coh-park-worker", rule_id="r-park", candidate_version=1, source_id="src-park", min_pairs=1
        )
        self.repo.add_pairs(
            "acme",
            "coh-park-worker",
            [
                PairRecordInput(
                    pair_id="p-park-1",
                    case_id="c-park-1",
                    split="EVAL",
                    split_group="g-park-1",
                    branch_order="WITH_FIRST",
                    inputs_equivalent=True,
                    with_advice_correct=True,
                    without_advice_correct=False,
                )
            ],
            self.clock.now(),
        )
        job = self.repo.finalize_cohort_atomic("acme", "coh-park-worker", self.clock.now())

        def _transient_boom(_job: Any) -> Any:
            raise RuntimeError("transient connection error password=top-secret-token")

        self.worker.register_handler(JobType.EVAL_COHORT, _transient_boom)

        for attempt in range(1, 11):
            self.assertTrue(self.worker.run_once())
            cur_job = self.repo.get_job("acme", job.job_id)
            assert cur_job is not None
            coh = self.repo.get_cohort("acme", "coh-park-worker")
            assert coh is not None
            if attempt < 10:
                self.assertEqual(cur_job.status, JobStatus.PENDING)
                self.assertEqual(coh["status"], CohortStatus.SEALED.value)
                self.clock.advance(400)
            else:
                self.assertEqual(cur_job.status, JobStatus.PARKED)
                self.assertEqual(coh["status"], CohortStatus.FAILED.value)
                self.assertIsNotNone(coh["summary"])
                assert coh["summary"] is not None
                self.assertEqual(coh["summary"]["error_code"], "EVAL_COHORT_PARKED")
                self.assertNotIn("top-secret-token", str(coh["summary"]))

    def test_run_forever_survives_transient_lease_error_and_processes_next_job(self) -> None:
        self._publish_source("src-survive", threshold_minor=5000)
        job = self.repo.enqueue_job(
            "acme",
            JobType.DRIFT_PROBE.value,
            {"source_id": "src-survive"},
            self.clock.now(),
        )

        orig_lease = self.repo.lease_next_job_privileged
        calls = {"count": 0}
        done_event = threading.Event()
        stop_event = threading.Event()

        def _flaky_lease(*args: Any, **kwargs: Any) -> Any:
            calls["count"] += 1
            if calls["count"] == 1:
                raise RuntimeError("transient DB pool disconnect")
            result = orig_lease(*args, **kwargs)
            if calls["count"] >= 3:
                done_event.set()
            return result

        self.repo.lease_next_job_privileged = _flaky_lease  # type: ignore[method-assign]
        try:
            thread = threading.Thread(
                target=self.worker.run_forever,
                kwargs={"poll_interval_s": 0.01, "stop_event": stop_event},
                daemon=True,
            )
            thread.start()
            self.assertTrue(done_event.wait(timeout=5.0), "Worker did not recover from transient error")
            stop_event.set()
            thread.join(timeout=5.0)
            self.assertFalse(thread.is_alive())
        finally:
            self.repo.lease_next_job_privileged = orig_lease  # type: ignore[method-assign]

        finished = self.repo.get_job("acme", job.job_id)
        assert finished is not None
        self.assertEqual(finished.status, JobStatus.COMPLETED)
        self.assertGreaterEqual(calls["count"], 2)


if __name__ == "__main__":
    unittest.main()
