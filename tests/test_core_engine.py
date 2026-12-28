"""Core engine TDD suite: compiler, whole-segment scope resolver, lifecycle, evaluator & guard export."""

from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from memvm.core.canonical import sha256_digest
from memvm.core.compiler import RuleCompiler
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from memvm.core.evaluator import RuleEvaluator, check_preconditions
from memvm.core.guard_export import export_constraint_package, verify_constraint_package
from memvm.core.lifecycle import ALLOWED_TRANSITIONS, LifecycleService
from memvm.core.models import (
    BranchOrder,
    ConstraintPackage,
    CSMethod,
    EvaluationDecision,
    EvaluationReason,
    EvaluationRequest,
    Operator,
    PairRecordInput,
    PairSplit,
    PawlCertificateRecord,
    PawlDecision,
    PawlExperimentRecord,
    PreconditionClause,
    PreconditionOperator,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    TransitionRequest,
    TrialMode,
)
from memvm.core.scope import (
    is_scope_prefix,
    is_strict_prefix,
    parse_scope_segments,
    scope_specificity,
    validate_monotonic_inheritance,
    validate_scope_binding,
)
from memvm.storage.protocol import FakeClock
from memvm.storage.sqlite import SQLiteRepository


class TestCoreEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.t0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        self.clock = FakeClock(self.t0)
        self.repo = SQLiteRepository(":memory:")
        self.repo.apply_migrations()
        self.compiler = RuleCompiler(self.repo, self.clock)
        self.lifecycle = LifecycleService(self.repo, self.clock)
        self.evaluator = RuleEvaluator(self.repo, self.clock)

    def tearDown(self) -> None:
        self.repo.close()

    def _publish(
        self,
        tenant_id: str,
        source_id: str,
        *,
        revision: int = 1,
        threshold_minor: int = 5000,
        valid_until: datetime | None = None,
        actor: str = "publisher-1",
    ):
        req = SourcePublishRequest(
            revision=revision,
            threshold_minor=threshold_minor,
            valid_until=valid_until or (self.clock.now() + timedelta(hours=1)),
        )
        return self.lifecycle.publish_source(tenant_id, source_id, req, actor=actor)

    def _compile_and_promote(
        self,
        tenant_id: str,
        rule_id: str,
        version: int,
        rule_input: RuleInput,
        *,
        author: str = "author-1",
        reviewer: str = "reviewer-1",
        review_id: str = "rev-1",
        transition_id: str | None = None,
        lifecycle: LifecycleService | None = None,
    ):
        rule, created = self.compiler.compile_rule(
            tenant_id, rule_id, version, rule_input, actor=author
        )
        self.assertTrue(created)
        self.assertEqual(rule.state, RuleState.SHADOW)
        self.assertFalse(rule.was_activated)

        svc = lifecycle or self.lifecycle
        tx_id = transition_id or f"tx-act-{rule_id}-v{version}"
        active_rule, tx_rec, tx_created = svc.transition_rule(
            tenant_id,
            rule_id,
            version,
            tx_id,
            TransitionRequest(
                expected_state=RuleState.SHADOW,
                target_state=RuleState.ACTIVE,
                review_id=review_id,
                reason="approved for active",
            ),
            reviewer_id=reviewer,
        )
        self.assertTrue(tx_created)
        self.assertEqual(active_rule.state, RuleState.ACTIVE)
        self.assertTrue(active_rule.was_activated)
        return active_rule, tx_rec

    # ------------------------------------------------------------------
    # 1. Exact microsecond expiry boundaries
    # ------------------------------------------------------------------

    def test_exact_expiry_microsecond_boundaries(self) -> None:
        valid_until = self.t0 + timedelta(seconds=3600)
        self._publish("acme", "src-exp", revision=1, threshold_minor=5000, valid_until=valid_until)
        self._compile_and_promote(
            "acme",
            "rule-exp",
            1,
            RuleInput(
                source_id="src-exp",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )

        # valid_until - 1 us -> MATCH (both direct and scoped)
        self.clock.set(valid_until - timedelta(microseconds=1))
        for req in (
            EvaluationRequest(
                rule_id="rule-exp",
                tool="refund.reserve",
                currency="USD",
                amount_minor=5000,
                scope_path="base/tool:refund.reserve",
            ),
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5000,
                scope_path="base/tool:refund.reserve",
            ),
        ):
            res = self.evaluator.evaluate("acme", req)
            self.assertEqual(res.decision, EvaluationDecision.SUGGEST_REVIEW)
            self.assertEqual(res.reason, EvaluationReason.MATCH)
            self.assertFalse(res.drift_probe_triggered)
            self.assertEqual(res.source_valid_until, valid_until)
            self.assertEqual(res.threshold_minor, 5000)

        # Exact valid_until -> STALE + drift_probe_triggered=True
        self.clock.set(valid_until)
        for req in (
            EvaluationRequest(
                rule_id="rule-exp",
                tool="refund.reserve",
                currency="USD",
                amount_minor=5000,
                scope_path="base/tool:refund.reserve",
            ),
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5000,
                scope_path="base/tool:refund.reserve",
            ),
        ):
            res = self.evaluator.evaluate("acme", req)
            self.assertEqual(res.decision, EvaluationDecision.NO_ADVICE)
            self.assertEqual(res.reason, EvaluationReason.STALE)
            self.assertTrue(res.drift_probe_triggered)
            self.assertEqual(res.source_valid_until, valid_until)

        # valid_until + 1 us -> STALE + drift_probe_triggered=True
        self.clock.set(valid_until + timedelta(microseconds=1))
        for req in (
            EvaluationRequest(
                rule_id="rule-exp",
                tool="refund.reserve",
                currency="USD",
                amount_minor=5000,
                scope_path="base/tool:refund.reserve",
            ),
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5000,
                scope_path="base/tool:refund.reserve",
            ),
        ):
            res = self.evaluator.evaluate("acme", req)
            self.assertEqual(res.decision, EvaluationDecision.NO_ADVICE)
            self.assertEqual(res.reason, EvaluationReason.STALE)
            self.assertTrue(res.drift_probe_triggered)
            self.assertEqual(res.source_valid_until, valid_until)

    # ------------------------------------------------------------------
    # 2. Live revision drift, republish & sibling preservation
    # ------------------------------------------------------------------

    def test_live_revision_drift_republish_and_sibling_preservation(self) -> None:
        exp_r1 = self.t0 + timedelta(hours=2)
        exp_sib = self.t0 + timedelta(hours=3)
        self._publish("acme", "large-amount", revision=1, threshold_minor=5000, valid_until=exp_r1)
        self._publish("acme", "sibling-src", revision=1, threshold_minor=2000, valid_until=exp_sib)

        self._compile_and_promote(
            "acme",
            "rule-large",
            1,
            RuleInput(
                source_id="large-amount",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self._compile_and_promote(
            "acme",
            "rule-sibling",
            1,
            RuleInput(
                source_id="sibling-src",
                source_revision=1,
                tool="orders.cancel",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:orders.cancel",
            ),
        )

        # Pre-drift: rev 1 matches 7000; sibling matches 2500
        pre_large = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="rule-large",
                tool="refund.reserve",
                currency="USD",
                amount_minor=7000,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self.assertEqual(pre_large.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(pre_large.reason, EvaluationReason.MATCH)
        self.assertEqual(pre_large.source_valid_until, exp_r1)

        pre_sib = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="rule-sibling",
                tool="orders.cancel",
                currency="USD",
                amount_minor=2500,
                scope_path="base/tool:orders.cancel",
            ),
        )
        self.assertEqual(pre_sib.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(pre_sib.reason, EvaluationReason.MATCH)
        self.assertEqual(pre_sib.source_valid_until, exp_sib)

        # Publish rev 2 (8000) -> quarantines rule-large v1, preserves sibling
        exp_r2 = self.t0 + timedelta(hours=4)
        pub_res = self._publish(
            "acme", "large-amount", revision=2, threshold_minor=8000, valid_until=exp_r2
        )
        self.assertTrue(pub_res.created)
        self.assertEqual(
            {(q["rule_id"], q["version"]) for q in pub_res.quarantined_rules},
            {("rule-large", 1)},
        )

        # Direct eval of quarantined rule-large yields NO_ACTIVE
        post_drift_direct = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="rule-large",
                tool="refund.reserve",
                currency="USD",
                amount_minor=7000,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self.assertEqual(post_drift_direct.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(post_drift_direct.reason, EvaluationReason.NO_ACTIVE)

        # Sibling stays ACTIVE and still matches 2500
        sib_rec = self.repo.get_rule_version("acme", "rule-sibling", 1)
        self.assertIsNotNone(sib_rec)
        assert sib_rec is not None
        self.assertEqual(sib_rec.state, RuleState.ACTIVE)
        post_drift_sib = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="rule-sibling",
                tool="orders.cancel",
                currency="USD",
                amount_minor=2500,
                scope_path="base/tool:orders.cancel",
            ),
        )
        self.assertEqual(post_drift_sib.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(post_drift_sib.reason, EvaluationReason.MATCH)
        self.assertEqual(post_drift_sib.source_valid_until, exp_sib)

        # Compile & promote rev 2 (8000)
        self._compile_and_promote(
            "acme",
            "rule-large",
            2,
            RuleInput(
                source_id="large-amount",
                source_revision=2,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
            review_id="rev-2",
        )

        below_res = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="rule-large",
                tool="refund.reserve",
                currency="USD",
                amount_minor=7000,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self.assertEqual(below_res.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(below_res.reason, EvaluationReason.BELOW)
        self.assertEqual(below_res.rule_version, 2)
        self.assertEqual(below_res.source_revision, 2)
        self.assertEqual(below_res.threshold_minor, 8000)
        self.assertEqual(below_res.source_valid_until, exp_r2)

        match_res = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="rule-large",
                tool="refund.reserve",
                currency="USD",
                amount_minor=8000,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self.assertEqual(match_res.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(match_res.reason, EvaluationReason.MATCH)
        self.assertEqual(match_res.rule_version, 2)
        self.assertEqual(match_res.source_revision, 2)
        self.assertEqual(match_res.threshold_minor, 8000)
        self.assertEqual(match_res.source_valid_until, exp_r2)

    # ------------------------------------------------------------------
    # 3. Self-approval, critical regression block & opt-in PAWL gate
    # ------------------------------------------------------------------

    def test_self_approval_critical_pair_block_and_pawl_opt_in_gate(self) -> None:
        self.assertEqual(
            ALLOWED_TRANSITIONS[RuleState.SHADOW],
            frozenset({RuleState.ACTIVE, RuleState.QUARANTINED, RuleState.RETIRED}),
        )
        self.assertEqual(ALLOWED_TRANSITIONS[RuleState.RETIRED], frozenset())

        self._publish("acme", "src-gov", revision=1, threshold_minor=5000)
        rule_in = RuleInput(
            source_id="src-gov",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator=Operator.GTE,
            scope_path="base/tool:refund.reserve",
        )
        rule_v1, _ = self.compiler.compile_rule("acme", "rule-gov", 1, rule_in, actor="alice")

        # Separation of duties: author cannot self-approve (Ruling 5 single-audit contract)
        with self.assertRaises(ForbiddenError) as self_ctx:
            self.lifecycle.transition_rule(
                "acme",
                "rule-gov",
                1,
                "tx-self",
                TransitionRequest(
                    expected_state=RuleState.SHADOW,
                    target_state=RuleState.ACTIVE,
                    review_id="rev-self",
                ),
                reviewer_id="alice",
            )
        self.assertEqual(self_ctx.exception.code, "SELF_APPROVAL_FORBIDDEN")
        self.assertEqual(self_ctx.exception.status_code, 403)
        self.assertFalse(self_ctx.exception.security_event)
        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 1)
        self.assertEqual(rejs[0].reason_code, "SELF_APPROVAL_FORBIDDEN")

        # Unfinalized excluded EVAL pair with critical_regression=True blocks promotion
        self.repo.create_cohort(
            "acme",
            {
                "cohort_id": "coh-crit",
                "rule_id": "rule-gov",
                "candidate_version": 1,
                "use_case": "refund-review",
                "model_revision": "m-1",
                "tool_set": ["refund.reserve"],
                "source_id": "src-gov",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 10,
                "decision_threshold": 0.05,
                "min_pairs": 5,
                "status": "FROZEN",
                "created_by": "bob",
                "created_at": self.clock.now(),
                "updated_at": self.clock.now(),
            },
        )
        self.repo.add_pairs(
            "acme",
            "coh-crit",
            [
                PairRecordInput(
                    pair_id="p-crit-1",
                    case_id="case-1",
                    split=PairSplit.EVAL,
                    split_group="grp-1",
                    branch_order=BranchOrder.WITH_FIRST,
                    inputs_equivalent=False,
                    exclusion_reason="INPUT_MISMATCH",
                    critical_regression=True,
                )
            ],
            now=self.clock.now(),
        )
        with self.assertRaises(ConflictError) as crit_ctx:
            self.lifecycle.transition_rule(
                "acme",
                "rule-gov",
                1,
                "tx-crit",
                TransitionRequest(
                    expected_state=RuleState.SHADOW,
                    target_state=RuleState.ACTIVE,
                    review_id="rev-crit",
                ),
                reviewer_id="bob",
            )
        self.assertEqual(crit_ctx.exception.code, "CRITICAL_REGRESSION_BLOCKED")
        self.assertEqual(crit_ctx.exception.status_code, 409)

        # PAWL opt-in gate vs diagnostic default
        rule_pawl, _ = self.compiler.compile_rule("acme", "rule-pawl", 1, rule_in, actor="alice")
        self.repo.register_pawl_experiment(
            "acme",
            PawlExperimentRecord(
                tenant_id="acme",
                experiment_id="exp-pawl-1",
                subject_kind="RULE",
                subject_id="rule-pawl:v1",
                subject_revision_digest=rule_pawl.compiled_digest,
                mode=TrialMode.PAIRED,
                evaluator_version="v1",
                assignment_policy="paired-50-50",
                q_min=0.1,
                scale_bound=1.0,
                alpha=0.05,
                min_samples=20,
                authorized=True,
                created_by="bob",
                created_at=self.clock.now(),
            ),
        )
        self.repo.save_pawl_certificate(
            "acme",
            PawlCertificateRecord(
                tenant_id="acme",
                certificate_id="cert-retire-1",
                experiment_id="exp-pawl-1",
                subject_kind="RULE",
                subject_id="rule-pawl:v1",
                subject_revision_digest=rule_pawl.compiled_digest,
                decision=PawlDecision.CERTIFIED_RETIRE,
                diagnostic_code=None,
                sample_count=50,
                resolved_prefix_seq=50,
                pending_count=0,
                unresolved_gaps=0,
                ineligible_count=0,
                critical_regressions=0,
                mean_lift=-0.25,
                lcb=-0.40,
                ucb=-0.10,
                alpha=0.05,
                method=CSMethod.WSR_EB,
                retirement_recommended=True,
                issued_at=self.clock.now(),
            ),
        )

        # Opt-in enforce_pawl_retirement_gate=True blocks promotion
        strict_lifecycle = LifecycleService(
            self.repo, self.clock, enforce_pawl_retirement_gate=True
        )
        with self.assertRaises(ConflictError) as pawl_ctx:
            strict_lifecycle.transition_rule(
                "acme",
                "rule-pawl",
                1,
                "tx-pawl-blocked",
                TransitionRequest(
                    expected_state=RuleState.SHADOW,
                    target_state=RuleState.ACTIVE,
                    review_id="rev-pawl-1",
                ),
                reviewer_id="bob",
            )
        self.assertEqual(pawl_ctx.exception.code, "CERTIFIED_RETIREMENT_OVERRIDE")
        self.assertEqual(pawl_ctx.exception.status_code, 409)

        # Default enforce_pawl_retirement_gate=False allows reviewer promotion despite diagnostic cert
        promoted, _, created = self.lifecycle.transition_rule(
            "acme",
            "rule-pawl",
            1,
            "tx-pawl-allowed",
            TransitionRequest(
                expected_state=RuleState.SHADOW,
                target_state=RuleState.ACTIVE,
                review_id="rev-pawl-2",
            ),
            reviewer_id="bob",
        )
        self.assertTrue(created)
        self.assertEqual(promoted.state, RuleState.ACTIVE)
        self.assertEqual(rule_v1.rule_id, "rule-gov")

    # ------------------------------------------------------------------
    # 4. Four independent scope cases, whole-segment prefix & shadow retention
    # ------------------------------------------------------------------

    def test_four_independent_scope_cases_whole_segment_and_post_cleanup_shadow(self) -> None:
        # Whole-segment tuple prefix checks
        self.assertFalse(is_scope_prefix("base/tool:pay", "base/tool:payroll"))
        self.assertFalse(is_scope_prefix("base/tool:pay.run", "base/tool:pay.runner"))
        self.assertTrue(is_scope_prefix("base/tool:pay", "base/tool:pay"))
        self.assertTrue(is_scope_prefix("base/tool:pay", "base/tool:pay/workflow:wf1"))
        self.assertFalse(is_strict_prefix("base/tool:pay", "base/tool:pay"))
        self.assertTrue(is_strict_prefix("base/tool:pay", "base/tool:pay/workflow:wf1"))
        self.assertEqual(scope_specificity("base"), 1)
        self.assertEqual(scope_specificity("base/tool:refund.reserve"), 2)
        self.assertEqual(scope_specificity("base/tool:refund.reserve/workflow:wf1"), 3)
        self.assertEqual(
            scope_specificity("base/tool:refund.reserve/workflow:wf1/tenant:acme"), 4
        )
        self.assertEqual(
            parse_scope_segments("base/tool:refund.reserve/workflow:wf1/tenant:acme")[1:],
            (("tool", "refund.reserve"), ("workflow", "wf1"), ("tenant", "acme")),
        )

        # Direct rule_id evaluated with non-matching workflow scope_path -> SCOPE_MISMATCH
        t_dir = "t-direct"
        exp_dir = self.t0 + timedelta(hours=2)
        self._publish(t_dir, "src-dir", revision=1, threshold_minor=5000, valid_until=exp_dir)
        self._compile_and_promote(
            t_dir,
            "r-wf-a",
            1,
            RuleInput(
                source_id="src-dir",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-a",
            ),
        )
        mismatch_res = self.evaluator.evaluate(
            t_dir,
            EvaluationRequest(
                rule_id="r-wf-a",
                tool="refund.reserve",
                currency="USD",
                amount_minor=9000,
                scope_path="base/tool:refund.reserve/workflow:wf-b",
            ),
        )
        self.assertEqual(mismatch_res.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(mismatch_res.reason, EvaluationReason.SCOPE_MISMATCH)
        self.assertEqual(mismatch_res.source_valid_until, exp_dir)

        # Case A: two applicable workflow rules at max specificity -> AMBIGUOUS_SCOPE
        t_a = "t-case-a"
        self._publish(t_a, "src-a1", revision=1, threshold_minor=4000)
        self._publish(t_a, "src-a2", revision=1, threshold_minor=3000)
        for rid, sid in (("r-a1", "src-a1"), ("r-a2", "src-a2")):
            self._compile_and_promote(
                t_a,
                rid,
                1,
                RuleInput(
                    source_id=sid,
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:wf-amb",
                ),
            )
        amb_res = self.evaluator.evaluate(
            t_a,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=6000,
                scope_path="base/tool:refund.reserve/workflow:wf-amb",
            ),
        )
        self.assertEqual(amb_res.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(amb_res.reason, EvaluationReason.AMBIGUOUS_SCOPE)

        # Case B: expired workflow child + live parent (5000) at 5500 -> STALE before & after
        # quarantine (was_activated=True), parent resumes ONLY after RETIRED;
        # never-activated SHADOW never suppresses parent!
        t_b = "t-case-b"
        parent_exp = self.t0 + timedelta(hours=5)
        child_exp = self.t0 + timedelta(seconds=60)
        self._publish(t_b, "src-parent-b", revision=1, threshold_minor=5000, valid_until=parent_exp)
        self._publish(t_b, "src-child-b", revision=1, threshold_minor=3000, valid_until=child_exp)
        self._publish(t_b, "src-shadow-b", revision=1, threshold_minor=3000, valid_until=parent_exp)

        self._compile_and_promote(
            t_b,
            "r-parent-b",
            1,
            RuleInput(
                source_id="src-parent-b",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self._compile_and_promote(
            t_b,
            "r-child-b",
            1,
            RuleInput(
                source_id="src-child-b",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-exp",
                parent_rule_id="r-parent-b",
                parent_version=1,
            ),
        )
        # Never-activated SHADOW child on a different workflow
        self.compiler.compile_rule(
            t_b,
            "r-shadow-only",
            1,
            RuleInput(
                source_id="src-shadow-b",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-shadow",
            ),
            actor="author-1",
        )
        # Never-activated SHADOW does not suppress live parent
        shadow_eval_1 = self.evaluator.evaluate(
            t_b,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5500,
                scope_path="base/tool:refund.reserve/workflow:wf-shadow",
            ),
        )
        self.assertEqual(shadow_eval_1.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(shadow_eval_1.reason, EvaluationReason.MATCH)
        self.assertEqual(shadow_eval_1.rule_id, "r-parent-b")

        # Even if that never-activated SHADOW is quarantined (was_activated=False), parent still applies
        self.lifecycle.transition_rule(
            t_b,
            "r-shadow-only",
            1,
            "tx-q-shadow",
            TransitionRequest(
                expected_state=RuleState.SHADOW,
                target_state=RuleState.QUARANTINED,
                review_id="rev-qs",
            ),
            reviewer_id="reviewer-1",
        )
        shadow_eval_2 = self.evaluator.evaluate(
            t_b,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5500,
                scope_path="base/tool:refund.reserve/workflow:wf-shadow",
            ),
        )
        self.assertEqual(shadow_eval_2.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(shadow_eval_2.reason, EvaluationReason.MATCH)
        self.assertEqual(shadow_eval_2.rule_id, "r-parent-b")

        # Advance clock to expire r-child-b (BEFORE cleanup quarantine)
        self.clock.set(child_exp)
        stale_before_q = self.evaluator.evaluate(
            t_b,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5500,
                scope_path="base/tool:refund.reserve/workflow:wf-exp",
            ),
        )
        self.assertEqual(stale_before_q.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(stale_before_q.reason, EvaluationReason.STALE)
        self.assertTrue(stale_before_q.drift_probe_triggered)
        self.assertEqual(stale_before_q.source_valid_until, child_exp)

        # Quarantine expired r-child-b (was_activated remains True) -> STILL STALE!
        self.lifecycle.transition_rule(
            t_b,
            "r-child-b",
            1,
            "tx-q-child",
            TransitionRequest(
                expected_state=RuleState.ACTIVE,
                target_state=RuleState.QUARANTINED,
                review_id="rev-qc",
            ),
            reviewer_id="reviewer-1",
        )
        stale_after_q = self.evaluator.evaluate(
            t_b,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5500,
                scope_path="base/tool:refund.reserve/workflow:wf-exp",
            ),
        )
        self.assertEqual(stale_after_q.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(stale_after_q.reason, EvaluationReason.STALE)
        self.assertTrue(stale_after_q.drift_probe_triggered)
        self.assertEqual(stale_after_q.source_valid_until, child_exp)

        # Reviewer explicitly RETIREDs quarantined child -> now falls back to live parent!
        self.lifecycle.transition_rule(
            t_b,
            "r-child-b",
            1,
            "tx-retire-child",
            TransitionRequest(
                expected_state=RuleState.QUARANTINED,
                target_state=RuleState.RETIRED,
                review_id="rev-rc",
            ),
            reviewer_id="reviewer-1",
        )
        after_retire = self.evaluator.evaluate(
            t_b,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=5500,
                scope_path="base/tool:refund.reserve/workflow:wf-exp",
            ),
        )
        self.assertEqual(after_retire.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(after_retire.reason, EvaluationReason.MATCH)
        self.assertEqual(after_retire.rule_id, "r-parent-b")
        self.assertEqual(after_retire.source_valid_until, parent_exp)

        # Case C: more-specific unlinked rule with unmet precondition + live parent -> PRECONDITION_UNMET
        t_c = "t-case-c"
        self._publish(t_c, "src-parent-c", revision=1, threshold_minor=5000)
        self._publish(t_c, "src-wf-c", revision=1, threshold_minor=3000)
        self._compile_and_promote(
            t_c,
            "r-parent-c",
            1,
            RuleInput(
                source_id="src-parent-c",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self._compile_and_promote(
            t_c,
            "r-wf-c",
            1,
            RuleInput(
                source_id="src-wf-c",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-pre",
                preconditions=[
                    PreconditionClause(
                        field="is_vip", operator=PreconditionOperator.EQ, value=True
                    )
                ],
            ),
        )
        # Strict typed equality: 1 != True -> PRECONDITION_UNMET, never falls back to parent
        pre_unmet = self.evaluator.evaluate(
            t_c,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=6000,
                scope_path="base/tool:refund.reserve/workflow:wf-pre",
                observation={"is_vip": 1},
            ),
        )
        self.assertEqual(pre_unmet.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(pre_unmet.reason, EvaluationReason.PRECONDITION_UNMET)

        # Exact bool True -> MATCH
        pre_met = self.evaluator.evaluate(
            t_c,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=6000,
                scope_path="base/tool:refund.reserve/workflow:wf-pre",
                observation={"is_vip": True},
            ),
        )
        self.assertEqual(pre_met.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(pre_met.reason, EvaluationReason.MATCH)
        self.assertEqual(pre_met.rule_id, "r-wf-c")

        # Case D: parent + explicit child on separate sources + sibling; monotonic rejections & cascade
        t_d = "t-case-d"
        self._publish(t_d, "src-parent-d", revision=1, threshold_minor=5000)
        self._publish(t_d, "src-child-tight", revision=1, threshold_minor=4000)
        self._publish(t_d, "src-child-loose", revision=1, threshold_minor=6000)
        self._publish(t_d, "src-sib-d", revision=1, threshold_minor=2000)

        self._compile_and_promote(
            t_d,
            "r-parent-d",
            1,
            RuleInput(
                source_id="src-parent-d",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
                preconditions=[
                    PreconditionClause(
                        field="channel",
                        operator=PreconditionOperator.IN,
                        value=["web", "app"],
                    ),
                    PreconditionClause(
                        field="verified",
                        operator=PreconditionOperator.EQ,
                        value=True,
                    ),
                ],
            ),
        )
        # Child relaxing threshold (6000 > 5000 for GTE) -> 422
        with self.assertRaises(ValidationError) as loose_ctx:
            self.compiler.compile_rule(
                t_d,
                "r-child-bad-thresh",
                1,
                RuleInput(
                    source_id="src-child-loose",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:wf-d",
                    parent_rule_id="r-parent-d",
                    parent_version=1,
                ),
                actor="author-1",
            )
        self.assertEqual(loose_ctx.exception.status_code, 422)

        # Child adding extra scalar precondition -> 422
        with self.assertRaises(ValidationError) as extra_scalar_ctx:
            self.compiler.compile_rule(
                t_d,
                "r-child-bad-pre",
                1,
                RuleInput(
                    source_id="src-child-tight",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:wf-d",
                    parent_rule_id="r-parent-d",
                    parent_version=1,
                    preconditions=[
                        PreconditionClause(
                            field="tier", operator=PreconditionOperator.EQ, value="gold"
                        )
                    ],
                ),
                actor="author-1",
            )
        self.assertEqual(extra_scalar_ctx.exception.status_code, 422)

        # Child adding extra IN list precondition -> 422
        with self.assertRaises(ValidationError) as extra_in_ctx:
            self.compiler.compile_rule(
                t_d,
                "r-child-bad-in",
                1,
                RuleInput(
                    source_id="src-child-tight",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:wf-d",
                    parent_rule_id="r-parent-d",
                    parent_version=1,
                    preconditions=[
                        PreconditionClause(
                            field="country",
                            operator=PreconditionOperator.IN,
                            value=["US", "DE"],
                        )
                    ],
                ),
                actor="author-1",
            )
        self.assertEqual(extra_in_ctx.exception.status_code, 422)

        # Child using int 1 where parent uses bool True -> 422 (typed equality True != 1)
        with self.assertRaises(ValidationError) as bool_int_ctx:
            self.compiler.compile_rule(
                t_d,
                "r-child-bad-type",
                1,
                RuleInput(
                    source_id="src-child-tight",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:wf-d",
                    parent_rule_id="r-parent-d",
                    parent_version=1,
                    preconditions=[
                        PreconditionClause(
                            field="verified", operator=PreconditionOperator.EQ, value=1
                        )
                    ],
                ),
                actor="author-1",
            )
        self.assertEqual(bool_int_ctx.exception.status_code, 422)

        # Valid child: tighter threshold (4000 <= 5000), canonical subset IN precondition (reordered)
        self._compile_and_promote(
            t_d,
            "r-child-d",
            1,
            RuleInput(
                source_id="src-child-tight",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-d",
                parent_rule_id="r-parent-d",
                parent_version=1,
                preconditions=[
                    PreconditionClause(
                        field="channel",
                        operator=PreconditionOperator.IN,
                        value=["app", "web", "app"],
                    )
                ],
            ),
        )
        self._compile_and_promote(
            t_d,
            "r-sib-d",
            1,
            RuleInput(
                source_id="src-sib-d",
                source_revision=1,
                tool="orders.cancel",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:orders.cancel",
            ),
        )

        # Advancing parent source quarantines both parent and explicit child, leaving sibling ACTIVE
        cascade_res = self._publish(t_d, "src-parent-d", revision=2, threshold_minor=8000)
        self.assertEqual(
            {(q["rule_id"], q["version"]) for q in cascade_res.quarantined_rules},
            {("r-parent-d", 1), ("r-child-d", 1)},
        )
        parent_after = self.repo.get_rule_version(t_d, "r-parent-d", 1)
        child_after = self.repo.get_rule_version(t_d, "r-child-d", 1)
        sib_after = self.repo.get_rule_version(t_d, "r-sib-d", 1)
        assert parent_after is not None and child_after is not None and sib_after is not None
        self.assertEqual(parent_after.state, RuleState.QUARANTINED)
        self.assertEqual(child_after.state, RuleState.QUARANTINED)
        self.assertEqual(sib_after.state, RuleState.ACTIVE)

    # ------------------------------------------------------------------
    # 5. Reviewed ConstraintPackage export & HMAC verification
    # ------------------------------------------------------------------

    def test_constraint_package_export_and_hmac_verification(self) -> None:
        valid_until = self.t0 + timedelta(hours=2)
        schema_digest = sha256_digest({"schema": "refund.reserve.v1"})
        self._publish("acme", "src-guard", revision=1, threshold_minor=5000, valid_until=valid_until)

        preconds = [
            PreconditionClause(field="region", operator=PreconditionOperator.IN, value=["US", "EU"]),
            PreconditionClause(field="verified", operator=PreconditionOperator.EQ, value=True),
        ]
        self._compile_and_promote(
            "acme",
            "rule-guard",
            1,
            RuleInput(
                source_id="src-guard",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-guard",
                tool_schema_digest=schema_digest,
                preconditions=preconds,
            ),
            author="author-g",
            reviewer="reviewer-g",
            review_id="rev-guard-42",
        )

        # Unsigned export
        unsigned_pkg = export_constraint_package(
            self.repo, self.clock, "acme", "rule-guard", 1
        )
        self.assertEqual(unsigned_pkg.package_version, "1")
        self.assertEqual(unsigned_pkg.mode, "TIGHTEN_ONLY")
        self.assertEqual(unsigned_pkg.review_id, "rev-guard-42")
        self.assertEqual(unsigned_pkg.reviewer_id, "reviewer-g")
        self.assertEqual(unsigned_pkg.preconditions, preconds)
        self.assertEqual(unsigned_pkg.tool_schema_digest, schema_digest)
        self.assertEqual(unsigned_pkg.valid_until, valid_until)
        self.assertEqual(unsigned_pkg.threshold_minor, 5000)
        self.assertTrue(unsigned_pkg.package_digest.startswith("sha256:"))
        self.assertIsNone(unsigned_pkg.signature)
        self.assertTrue(verify_constraint_package(unsigned_pkg))
        self.assertFalse(verify_constraint_package(unsigned_pkg, signing_key="epoch-key"))

        # Signed export (HMAC-SHA256) + JSON round-trip
        signed_pkg = export_constraint_package(
            self.repo,
            self.clock,
            "acme",
            "rule-guard",
            1,
            signing_key="epoch-key",
            key_id="k-2026",
        )
        self.assertIsNotNone(signed_pkg.signature)
        assert signed_pkg.signature is not None
        self.assertEqual(signed_pkg.signature["alg"], "HS256")
        self.assertEqual(signed_pkg.signature["key_id"], "k-2026")
        self.assertEqual(signed_pkg.package_digest, unsigned_pkg.package_digest)
        self.assertTrue(verify_constraint_package(signed_pkg, signing_key="epoch-key"))
        self.assertTrue(verify_constraint_package(signed_pkg))
        self.assertFalse(verify_constraint_package(signed_pkg, signing_key="wrong-key"))

        round_tripped = ConstraintPackage.model_validate_json(signed_pkg.model_dump_json())
        self.assertTrue(verify_constraint_package(round_tripped, signing_key="epoch-key"))

        # Tampering invalidates verification
        tampered_threshold = signed_pkg.model_copy(update={"threshold_minor": 9999})
        self.assertFalse(verify_constraint_package(tampered_threshold, signing_key="epoch-key"))
        self.assertFalse(verify_constraint_package(tampered_threshold))

        tampered_sig = signed_pkg.model_copy(
            update={"signature": {**signed_pkg.signature, "value": "0" * 64}}
        )
        self.assertFalse(verify_constraint_package(tampered_sig, signing_key="epoch-key"))

        # Regression: non-ASCII signature["value"] via JSON and non-ASCII/non-str package_digest
        # must return False cleanly rather than raising TypeError in hmac.compare_digest.
        non_ascii_sig_json = signed_pkg.model_copy(
            update={"signature": {"alg": "HS256", "key_id": "k-2026", "value": "é"}}
        ).model_dump_json()
        non_ascii_sig_pkg = ConstraintPackage.model_validate_json(non_ascii_sig_json)
        self.assertFalse(verify_constraint_package(non_ascii_sig_pkg, signing_key="epoch-key"))

        non_ascii_digest_pkg = signed_pkg.model_copy(update={"package_digest": "sha256:é"})
        self.assertFalse(verify_constraint_package(non_ascii_digest_pkg))
        self.assertFalse(verify_constraint_package(non_ascii_digest_pkg, signing_key="epoch-key"))

        non_str_digest_pkg = signed_pkg.model_copy(update={"package_digest": None})
        self.assertFalse(verify_constraint_package(non_str_digest_pkg))

        # Non-existent rule -> 404 RULE_NOT_FOUND
        with self.assertRaises(NotFoundError) as nf_ctx:
            export_constraint_package(self.repo, self.clock, "acme", "missing-rule", 1)
        self.assertEqual(nf_ctx.exception.code, "RULE_NOT_FOUND")
        self.assertEqual(nf_ctx.exception.status_code, 404)

        # SHADOW (non-ACTIVE) rule -> 409 RULE_NOT_EXPORTABLE
        self.compiler.compile_rule(
            "acme",
            "rule-shadow-export",
            1,
            RuleInput(
                source_id="src-guard",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
            ),
            actor="author-g",
        )
        with self.assertRaises(ConflictError) as sh_ctx:
            export_constraint_package(self.repo, self.clock, "acme", "rule-shadow-export", 1)
        self.assertEqual(sh_ctx.exception.code, "RULE_NOT_EXPORTABLE")
        self.assertEqual(sh_ctx.exception.status_code, 409)

        # Expired ACTIVE rule -> 409 STALE_SOURCE
        self.clock.set(valid_until)
        with self.assertRaises(ConflictError) as exp_ctx:
            export_constraint_package(self.repo, self.clock, "acme", "rule-guard", 1)
        self.assertEqual(exp_ctx.exception.code, "STALE_SOURCE")
        self.assertEqual(exp_ctx.exception.status_code, 409)

    # ------------------------------------------------------------------
    # 6. Additional edge cases: typed preconditions, schema digest, entropy,
    #    scope bindings, all numeric operators & read-only invariant
    # ------------------------------------------------------------------

    def test_preconditions_typed_equality_schema_entropy_bindings_and_operators(self) -> None:
        # Typed equality: True != 1, False != 0 across EQ, NEQ, IN, NOT_IN
        self.assertFalse(
            check_preconditions(
                [PreconditionClause(field="f", operator=PreconditionOperator.EQ, value=1)],
                {"f": True},
            )
        )
        self.assertTrue(
            check_preconditions(
                [PreconditionClause(field="f", operator=PreconditionOperator.EQ, value=1)],
                {"f": 1},
            )
        )
        self.assertTrue(
            check_preconditions(
                [PreconditionClause(field="f", operator=PreconditionOperator.NEQ, value=1)],
                {"f": True},
            )
        )
        self.assertFalse(
            check_preconditions(
                [PreconditionClause(field="f", operator=PreconditionOperator.IN, value=[1, 2])],
                {"f": True},
            )
        )
        self.assertTrue(
            check_preconditions(
                [PreconditionClause(field="f", operator=PreconditionOperator.NOT_IN, value=[1, 2])],
                {"f": True},
            )
        )
        self.assertFalse(
            check_preconditions(
                [PreconditionClause(field="missing", operator=PreconditionOperator.NEQ, value="x")],
                {},
            )
        )
        # Strict int comparison for GTE/GT/LTE/LT rejects bool
        self.assertFalse(
            check_preconditions(
                [SimpleNamespace(field="n", operator="GTE", value=1)],
                {"n": True},
            )
        )
        self.assertTrue(
            check_preconditions(
                [
                    SimpleNamespace(field="n", operator="GTE", value=5),
                    SimpleNamespace(field="n", operator="GT", value=4),
                    SimpleNamespace(field="n", operator="LTE", value=5),
                    SimpleNamespace(field="n", operator="LT", value=6),
                ],
                {"n": 5},
            )
        )

        # Scope binding: foreign tenant -> 403 TENANT_MISMATCH (security_event=True)
        with self.assertRaises(ForbiddenError) as tm_ctx:
            validate_scope_binding(
                "base/tool:refund.reserve/workflow:wf1/tenant:foreign",
                "refund.reserve",
                "acme",
            )
        self.assertEqual(tm_ctx.exception.code, "TENANT_MISMATCH")
        self.assertEqual(tm_ctx.exception.status_code, 403)
        self.assertTrue(tm_ctx.exception.security_event)

        # Scope binding: mismatched tool -> 422 SCOPE_TOOL_MISMATCH
        with self.assertRaises(ValidationError) as stm_ctx:
            validate_scope_binding(
                "base/tool:orders.cancel/workflow:wf1",
                "refund.reserve",
                "acme",
            )
        self.assertEqual(stm_ctx.exception.code, "SCOPE_TOOL_MISMATCH")
        self.assertEqual(stm_ctx.exception.status_code, 422)

        # Scope binding enforced on both compiler & evaluator
        self._publish("acme", "src-bind", revision=1, threshold_minor=1000)
        with self.assertRaises(ForbiddenError) as comp_tm:
            self.compiler.compile_rule(
                "acme",
                "r-bad-tenant",
                1,
                RuleInput(
                    source_id="src-bind",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:wf1/tenant:other",
                ),
                actor="author-1",
            )
        self.assertEqual(comp_tm.exception.code, "TENANT_MISMATCH")
        self.assertTrue(comp_tm.exception.security_event)

        with self.assertRaises(ForbiddenError) as eval_tm:
            self.evaluator.evaluate(
                "acme",
                EvaluationRequest(
                    tool="refund.reserve",
                    currency="USD",
                    amount_minor=1000,
                    scope_path="base/tool:refund.reserve/workflow:wf1/tenant:other",
                ),
            )
        self.assertEqual(eval_tm.exception.code, "TENANT_MISMATCH")
        self.assertTrue(eval_tm.exception.security_event)

        # Schema digest mismatch & belief entropy threshold
        schema_a = sha256_digest({"v": 1})
        schema_b = sha256_digest({"v": 2})
        self._compile_and_promote(
            "acme",
            "r-schema",
            1,
            RuleInput(
                source_id="src-bind",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.EQ,
                scope_path="base/tool:refund.reserve/workflow:wf-schema",
                tool_schema_digest=schema_a,
            ),
        )
        sm_res = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="r-schema",
                tool="refund.reserve",
                currency="USD",
                amount_minor=1000,
                scope_path="base/tool:refund.reserve/workflow:wf-schema",
                tool_schema_digest=schema_b,
            ),
        )
        self.assertEqual(sm_res.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(sm_res.reason, EvaluationReason.SCHEMA_MISMATCH)
        self.assertTrue(sm_res.drift_probe_triggered)

        # Entropy boundary: 1.5 -> False, 1.51 -> True
        ent_at = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="r-schema",
                tool="refund.reserve",
                currency="USD",
                amount_minor=1000,
                scope_path="base/tool:refund.reserve/workflow:wf-schema",
                tool_schema_digest=schema_a,
                belief_entropy=1.5,
            ),
        )
        self.assertEqual(ent_at.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(ent_at.reason, EvaluationReason.MATCH)
        self.assertFalse(ent_at.drift_probe_triggered)

        ent_above = self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="r-schema",
                tool="refund.reserve",
                currency="USD",
                amount_minor=1000,
                scope_path="base/tool:refund.reserve/workflow:wf-schema",
                tool_schema_digest=schema_a,
                belief_entropy=1.51,
            ),
        )
        self.assertEqual(ent_above.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(ent_above.reason, EvaluationReason.MATCH)
        self.assertTrue(ent_above.drift_probe_triggered)

        # Verify monotonic inheritance directly for LTE / LT / EQ operators & mismatches
        parent_lte, _ = self._compile_and_promote(
            "acme",
            "r-lte-parent",
            1,
            RuleInput(
                source_id="src-bind",
                source_revision=1,
                tool="orders.read",
                currency="USD",
                operator=Operator.LTE,
                scope_path="base/tool:orders.read",
            ),
        )
        child_lte = RuleInput(
            source_id="src-bind",
            source_revision=1,
            tool="orders.read",
            currency="USD",
            operator=Operator.LTE,
            scope_path="base/tool:orders.read/workflow:wf1",
            parent_rule_id="r-lte-parent",
            parent_version=1,
        )
        # LTE tightening: child >= parent allowed, child < parent rejected
        validate_monotonic_inheritance(child_lte, 1500, parent_lte, 1000)
        validate_monotonic_inheritance(child_lte, 1000, parent_lte, 1000)
        with self.assertRaises(ValidationError):
            validate_monotonic_inheritance(child_lte, 500, parent_lte, 1000)

        # EQ inheritance requires exact threshold equality
        parent_eq, _ = self._compile_and_promote(
            "acme",
            "r-eq-parent",
            1,
            RuleInput(
                source_id="src-bind",
                source_revision=1,
                tool="orders.audit",
                currency="USD",
                operator=Operator.EQ,
                scope_path="base/tool:orders.audit",
            ),
        )
        child_eq = RuleInput(
            source_id="src-bind",
            source_revision=1,
            tool="orders.audit",
            currency="USD",
            operator=Operator.EQ,
            scope_path="base/tool:orders.audit/workflow:wf1",
            parent_rule_id="r-eq-parent",
            parent_version=1,
        )
        validate_monotonic_inheritance(child_eq, 1000, parent_eq, 1000)
        with self.assertRaises(ValidationError):
            validate_monotonic_inheritance(child_eq, 999, parent_eq, 1000)
        with self.assertRaises(ValidationError):
            validate_monotonic_inheritance(child_eq, 1001, parent_eq, 1000)

        # Non-contiguous or malformed scope paths rejected by parse_scope_segments
        for bad_scope in (
            "",
            "root",
            "base/",
            "base/workflow:wf1",
            "base/tenant:acme",
            "base/tool:refund.reserve/tenant:acme",
            "base/tool:refund.reserve/workflow:wf1/tenant:acme/extra:x",
            "base/tool:UPPER.tool",
        ):
            with self.subTest(bad_scope=bad_scope), self.assertRaises(ValidationError):
                parse_scope_segments(bad_scope)

        # All 5 integer operators (GTE, GT, LTE, LT, EQ) + negative amount_minor
        t_ops = "t-ops"
        self._publish(t_ops, "src-op", revision=1, threshold_minor=100)
        op_cases = [
            (Operator.GTE, [(99, False), (100, True), (101, True), (-50, False)]),
            (Operator.GT, [(100, False), (101, True), (-1, False)]),
            (Operator.LTE, [(99, True), (100, True), (101, False), (-50, True)]),
            (Operator.LT, [(99, True), (100, False), (-50, True)]),
            (Operator.EQ, [(99, False), (100, True), (101, False), (-100, False)]),
        ]
        for idx, (op, checks) in enumerate(op_cases, start=1):
            rid = f"r-op-{idx}"
            self._compile_and_promote(
                t_ops,
                rid,
                1,
                RuleInput(
                    source_id="src-op",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=op,
                    scope_path=f"base/tool:refund.reserve/workflow:wf-op-{idx}",
                ),
            )
            for amt, expected_match in checks:
                resp = self.evaluator.evaluate(
                    t_ops,
                    EvaluationRequest(
                        rule_id=rid,
                        tool="refund.reserve",
                        currency="USD",
                        amount_minor=amt,
                        scope_path=f"base/tool:refund.reserve/workflow:wf-op-{idx}",
                    ),
                )
                if expected_match:
                    self.assertEqual(resp.decision, EvaluationDecision.SUGGEST_REVIEW)
                    self.assertEqual(resp.reason, EvaluationReason.MATCH)
                else:
                    self.assertEqual(resp.decision, EvaluationDecision.NO_ADVICE)
                    self.assertEqual(resp.reason, EvaluationReason.BELOW)

        # Replacing a quarantined workflow override with a new ACTIVE version lifts STALE shadow
        t_rep = "t-replace"
        exp_long = self.t0 + timedelta(hours=4)
        self._publish(t_rep, "src-rep-parent", revision=1, threshold_minor=5000, valid_until=exp_long)
        self._publish(t_rep, "src-rep-child", revision=1, threshold_minor=3000, valid_until=exp_long)
        self._compile_and_promote(
            t_rep,
            "r-rep-parent",
            1,
            RuleInput(
                source_id="src-rep-parent",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self._compile_and_promote(
            t_rep,
            "r-rep-child",
            1,
            RuleInput(
                source_id="src-rep-child",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-rep",
                parent_rule_id="r-rep-parent",
                parent_version=1,
            ),
        )
        self._publish(t_rep, "src-rep-child", revision=2, threshold_minor=2500, valid_until=exp_long)
        # While v1 is quarantined and unreplaced, scoped eval returns STALE
        stale_mid = self.evaluator.evaluate(
            t_rep,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=2600,
                scope_path="base/tool:refund.reserve/workflow:wf-rep",
            ),
        )
        self.assertEqual(stale_mid.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(stale_mid.reason, EvaluationReason.STALE)
        self.assertTrue(stale_mid.drift_probe_triggered)

        # Promote replacement v2 without retiring v1 -> immediately serves v2
        self._compile_and_promote(
            t_rep,
            "r-rep-child",
            2,
            RuleInput(
                source_id="src-rep-child",
                source_revision=2,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf-rep",
                parent_rule_id="r-rep-parent",
                parent_version=1,
            ),
        )
        resumed = self.evaluator.evaluate(
            t_rep,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=2600,
                scope_path="base/tool:refund.reserve/workflow:wf-rep",
            ),
        )
        self.assertEqual(resumed.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(resumed.reason, EvaluationReason.MATCH)
        self.assertEqual(resumed.rule_id, "r-rep-child")
        self.assertEqual(resumed.rule_version, 2)
        self.assertEqual(resumed.threshold_minor, 2500)

        # Verify RuleEvaluator is strictly read-only (zero DB mutations across evals)
        def _table_counts() -> dict[str, int]:
            return {
                tbl: self.repo._conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                for tbl in (
                    "source_pointers",
                    "source_revisions",
                    "rule_versions",
                    "rule_transitions",
                    "security_rejections",
                    "worker_jobs",
                )
            }

        counts_before = _table_counts()
        self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="r-schema",
                tool="refund.reserve",
                currency="USD",
                amount_minor=1000,
                scope_path="base/tool:refund.reserve/workflow:wf-schema",
                tool_schema_digest=schema_b,
                belief_entropy=2.0,
            ),
        )
        self.evaluator.evaluate(
            "acme",
            EvaluationRequest(
                rule_id="nonexistent-rule",
                tool="refund.reserve",
                currency="USD",
                amount_minor=1000,
                scope_path="base",
            ),
        )
        self.assertEqual(_table_counts(), counts_before)

        # Verify idempotent replays on publish_source, compile_rule & transition_rule
        src_req = SourcePublishRequest(
            revision=1,
            threshold_minor=1234,
            valid_until=self.t0 + timedelta(hours=1, microseconds=654321),
        )
        pub_1 = self.lifecycle.publish_source("t-idem", "src-idem", src_req, actor="pub-1")
        pub_2 = self.lifecycle.publish_source("t-idem", "src-idem", src_req, actor="pub-1")
        self.assertTrue(pub_1.created)
        self.assertFalse(pub_2.created)

        r_in = RuleInput(
            source_id="src-idem",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator=Operator.GTE,
        )
        c1, c1_created = self.compiler.compile_rule("t-idem", "r-idem", 1, r_in, actor="auth-1")
        c2, c2_created = self.compiler.compile_rule("t-idem", "r-idem", 1, r_in, actor="auth-1")
        self.assertTrue(c1_created)
        self.assertFalse(c2_created)
        self.assertEqual(c1.compiled_digest, c2.compiled_digest)

        tx_req = TransitionRequest(
            expected_state=RuleState.SHADOW,
            target_state=RuleState.ACTIVE,
            review_id="rev-idem",
        )
        _, tx1, tx1_created = self.lifecycle.transition_rule(
            "t-idem", "r-idem", 1, "tx-idem-1", tx_req, reviewer_id="rev-user"
        )
        _, tx2, tx2_created = self.lifecycle.transition_rule(
            "t-idem", "r-idem", 1, "tx-idem-1", tx_req, reviewer_id="rev-user"
        )
        self.assertTrue(tx1_created)
        self.assertFalse(tx2_created)
        self.assertEqual(tx1.request_digest, tx2.request_digest)

        # Microsecond valid_until round-trip verification in ConstraintPackage
        pkg_us = export_constraint_package(
            self.repo, self.clock, "t-idem", "r-idem", 1, signing_key="k-us", key_id="us-1"
        )
        self.assertEqual(pkg_us.valid_until.microsecond, 654321)
        pkg_us_rt = ConstraintPackage.model_validate_json(pkg_us.model_dump_json())
        self.assertTrue(verify_constraint_package(pkg_us_rt, signing_key="k-us"))

    def test_inherited_chain_expiry_effective_valid_until_and_inactive_ancestor(self) -> None:
        """P1 regression: inherited child/grandchild rules must never serve stale advice or outlive ancestors."""
        t_inh = "t-inh-chain"
        exp_parent = self.t0 + timedelta(seconds=30)
        exp_child = self.t0 + timedelta(hours=1)
        exp_grandchild = self.t0 + timedelta(hours=2)

        self._publish(t_inh, "src-parent", revision=1, threshold_minor=5000, valid_until=exp_parent)
        self._publish(t_inh, "src-child", revision=1, threshold_minor=3000, valid_until=exp_child)
        self._publish(t_inh, "src-grandchild", revision=1, threshold_minor=2000, valid_until=exp_grandchild)

        self._compile_and_promote(
            t_inh,
            "r-parent",
            1,
            RuleInput(
                source_id="src-parent",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self._compile_and_promote(
            t_inh,
            "r-child",
            1,
            RuleInput(
                source_id="src-child",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:vip",
                parent_rule_id="r-parent",
                parent_version=1,
            ),
        )
        self._compile_and_promote(
            t_inh,
            "r-grandchild",
            1,
            RuleInput(
                source_id="src-grandchild",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path=f"base/tool:refund.reserve/workflow:vip/tenant:{t_inh}",
                parent_rule_id="r-child",
                parent_version=1,
            ),
        )

        # Before parent expiry (t0 + 10s): child & grandchild match AND report effective_valid_until == exp_parent
        self.clock.set(self.t0 + timedelta(seconds=10))
        child_direct_fresh = self.evaluator.evaluate(
            t_inh,
            EvaluationRequest(
                rule_id="r-child",
                tool="refund.reserve",
                currency="USD",
                amount_minor=4000,
                scope_path="base/tool:refund.reserve/workflow:vip",
            ),
        )
        self.assertEqual(child_direct_fresh.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(child_direct_fresh.reason, EvaluationReason.MATCH)
        self.assertEqual(child_direct_fresh.source_valid_until, exp_parent)

        gc_scoped_fresh = self.evaluator.evaluate(
            t_inh,
            EvaluationRequest(
                tool="refund.reserve",
                currency="USD",
                amount_minor=2500,
                scope_path=f"base/tool:refund.reserve/workflow:vip/tenant:{t_inh}",
            ),
        )
        self.assertEqual(gc_scoped_fresh.decision, EvaluationDecision.SUGGEST_REVIEW)
        self.assertEqual(gc_scoped_fresh.reason, EvaluationReason.MATCH)
        self.assertEqual(gc_scoped_fresh.rule_id, "r-grandchild")
        self.assertEqual(gc_scoped_fresh.source_valid_until, exp_parent)

        pkg_child = export_constraint_package(
            self.repo, self.clock, t_inh, "r-child", 1, signing_key="k-inh"
        )
        self.assertEqual(pkg_child.valid_until, exp_parent)
        self.assertTrue(verify_constraint_package(pkg_child, signing_key="k-inh"))

        pkg_gc = export_constraint_package(
            self.repo, self.clock, t_inh, "r-grandchild", 1, signing_key="k-inh"
        )
        self.assertEqual(pkg_gc.valid_until, exp_parent)
        self.assertTrue(verify_constraint_package(pkg_gc, signing_key="k-inh"))

        # At exact parent expiry (t0 + 30s), BEFORE any drift worker runs:
        # parent, child, and grandchild must ALL fail closed as STALE in direct eval, scoped eval, and export!
        self.clock.set(exp_parent)
        for label, req in [
            (
                "parent-direct",
                EvaluationRequest(
                    rule_id="r-parent",
                    tool="refund.reserve",
                    currency="USD",
                    amount_minor=6000,
                    scope_path="base/tool:refund.reserve",
                ),
            ),
            (
                "child-direct",
                EvaluationRequest(
                    rule_id="r-child",
                    tool="refund.reserve",
                    currency="USD",
                    amount_minor=4000,
                    scope_path="base/tool:refund.reserve/workflow:vip",
                ),
            ),
            (
                "child-scoped",
                EvaluationRequest(
                    tool="refund.reserve",
                    currency="USD",
                    amount_minor=4000,
                    scope_path="base/tool:refund.reserve/workflow:vip",
                ),
            ),
            (
                "grandchild-direct",
                EvaluationRequest(
                    rule_id="r-grandchild",
                    tool="refund.reserve",
                    currency="USD",
                    amount_minor=2500,
                    scope_path=f"base/tool:refund.reserve/workflow:vip/tenant:{t_inh}",
                ),
            ),
            (
                "grandchild-scoped",
                EvaluationRequest(
                    tool="refund.reserve",
                    currency="USD",
                    amount_minor=2500,
                    scope_path=f"base/tool:refund.reserve/workflow:vip/tenant:{t_inh}",
                ),
            ),
        ]:
            with self.subTest(case=label):
                res = self.evaluator.evaluate(t_inh, req)
                self.assertEqual(res.decision, EvaluationDecision.NO_ADVICE)
                self.assertEqual(res.reason, EvaluationReason.STALE)
                self.assertTrue(res.drift_probe_triggered)
                self.assertEqual(res.source_valid_until, exp_parent)

        for rule_id in ("r-child", "r-grandchild"):
            with self.subTest(export_stale=rule_id):
                with self.assertRaises(ConflictError) as ctx_exp:
                    export_constraint_package(self.repo, self.clock, t_inh, rule_id, 1)
                self.assertEqual(ctx_exp.exception.code, "STALE_SOURCE")

        # Compile against an ancestor whose root source is expired must also fail closed
        with self.assertRaises(ConflictError) as ctx_compile:
            self.compiler.compile_rule(
                t_inh,
                "r-child-late",
                1,
                RuleInput(
                    source_id="src-child",
                    source_revision=1,
                    tool="refund.reserve",
                    currency="USD",
                    operator=Operator.GTE,
                    scope_path="base/tool:refund.reserve/workflow:late",
                    parent_rule_id="r-parent",
                    parent_version=1,
                ),
                actor="author-1",
            )
        self.assertEqual(ctx_compile.exception.code, "PARENT_RULE_UNAVAILABLE")

        # Separate tenant: manually retiring root parent must immediately invalidate child & grandchild eval/export
        t_ret = "t-inh-retire"
        exp_far = self.t0 + timedelta(hours=6)
        self.clock.set(self.t0)
        self._publish(t_ret, "src-p", revision=1, threshold_minor=5000, valid_until=exp_far)
        self._publish(t_ret, "src-c", revision=1, threshold_minor=3000, valid_until=exp_far)
        self._publish(t_ret, "src-gc", revision=1, threshold_minor=2000, valid_until=exp_far)
        self._compile_and_promote(
            t_ret,
            "rp",
            1,
            RuleInput(
                source_id="src-p",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve",
            ),
        )
        self._compile_and_promote(
            t_ret,
            "rc",
            1,
            RuleInput(
                source_id="src-c",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path="base/tool:refund.reserve/workflow:wf",
                parent_rule_id="rp",
                parent_version=1,
            ),
        )
        self.compiler.compile_rule(
            t_ret,
            "rgc-shadow",
            1,
            RuleInput(
                source_id="src-gc",
                source_revision=1,
                tool="refund.reserve",
                currency="USD",
                operator=Operator.GTE,
                scope_path=f"base/tool:refund.reserve/workflow:wf/tenant:{t_ret}",
                parent_rule_id="rc",
                parent_version=1,
            ),
            actor="author-1",
        )
        # Manually retire grandparent rp -> rc becomes stale on eval/export AND rgc-shadow cannot activate
        self.lifecycle.transition_rule(
            t_ret,
            "rp",
            1,
            "tx-retire-rp",
            TransitionRequest(
                expected_state=RuleState.ACTIVE,
                target_state=RuleState.RETIRED,
                review_id="rev-retire",
            ),
            reviewer_id="reviewer-1",
        )
        rc_eval = self.evaluator.evaluate(
            t_ret,
            EvaluationRequest(
                rule_id="rc",
                tool="refund.reserve",
                currency="USD",
                amount_minor=4000,
                scope_path="base/tool:refund.reserve/workflow:wf",
            ),
        )
        self.assertEqual(rc_eval.decision, EvaluationDecision.NO_ADVICE)
        self.assertEqual(rc_eval.reason, EvaluationReason.STALE)
        self.assertTrue(rc_eval.drift_probe_triggered)

        with self.assertRaises(ConflictError) as ctx_rc_exp:
            export_constraint_package(self.repo, self.clock, t_ret, "rc", 1)
        self.assertEqual(ctx_rc_exp.exception.code, "STALE_SOURCE")

        with self.assertRaises(ConflictError) as ctx_gc_act:
            self.lifecycle.transition_rule(
                t_ret,
                "rgc-shadow",
                1,
                "tx-act-rgc",
                TransitionRequest(
                    expected_state=RuleState.SHADOW,
                    target_state=RuleState.ACTIVE,
                    review_id="rev-act-gc",
                ),
                reviewer_id="reviewer-1",
            )
        self.assertEqual(ctx_gc_act.exception.code, "PARENT_RULE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
