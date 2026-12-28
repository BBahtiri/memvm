"""TDD tests for fixed-cohort mem_pairs, WSR/Howard CS, PAWL watchdog, and simulation."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path

from memvm.core.canonical import sha256_digest
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from memvm.core.models import (
    BranchOrder,
    CSMethod,
    OracleType,
    PairRecordInput,
    PairSplit,
    PawlCertificateRecord,
    PawlDecision,
    PawlDiagnostic,
    PawlExperimentCreateRequest,
    PawlTrialInput,
    TrialMode,
)
from memvm.evaluation.confidence import (
    CSResult,
    howard_empirical_bernstein_cs,
    wsr_empirical_bernstein_cs,
)
from memvm.evaluation.pairs import score_cohort
from memvm.evaluation.pawl import (
    PawlWatchdog,
    compute_skill_revision_digest,
    write_skill_watchdog_artifacts,
)
from memvm.evaluation.simulation import (
    exact_binomial_upper_alarm,
    run_coverage_simulation,
    wilson_interval,
)
from memvm.storage.protocol import FakeClock
from memvm.storage.sqlite import SQLiteRepository


def _make_pair(
    pair_id: str,
    *,
    case_id: str | None = None,
    split: PairSplit = PairSplit.EVAL,
    split_group: str | None = None,
    branch_order: BranchOrder = BranchOrder.WITH_FIRST,
    inputs_equivalent: bool = True,
    with_advice_correct: bool | None = True,
    without_advice_correct: bool | None = True,
    critical_regression: bool = False,
    exclusion_reason: str | None = None,
    extra_reviews: int = 0,
    cost_delta_minor: int = 0,
    latency_delta_ms: int = 0,
    oracle_type: OracleType = OracleType.FIXED_EXPECTED,
) -> PairRecordInput:
    return PairRecordInput(
        pair_id=pair_id,
        case_id=case_id or f"case-{pair_id}",
        split=split,
        split_group=split_group or f"grp-{pair_id}",
        branch_order=branch_order,
        inputs_equivalent=inputs_equivalent,
        with_advice_correct=with_advice_correct,
        without_advice_correct=without_advice_correct,
        critical_regression=critical_regression,
        exclusion_reason=exclusion_reason,
        extra_reviews=extra_reviews,
        cost_delta_minor=cost_delta_minor,
        latency_delta_ms=latency_delta_ms,
        oracle_type=oracle_type,
    )


def _arch_100_pairs() -> list[PairRecordInput]:
    """Arch PDF p. 11 illustrative 100-pair cohort: 70 both, 14 helped, 6 harmed, 10 neither."""
    pairs: list[PairRecordInput] = []
    idx = 0
    for count, with_ok, without_ok in (
        (70, True, True),
        (14, True, False),
        (6, False, True),
        (10, False, False),
    ):
        for _ in range(count):
            idx += 1
            pairs.append(
                _make_pair(
                    f"p-{idx:03d}",
                    branch_order=(
                        BranchOrder.WITH_FIRST if idx % 2 == 1 else BranchOrder.WITHOUT_FIRST
                    ),
                    with_advice_correct=with_ok,
                    without_advice_correct=without_ok,
                    extra_reviews=1 if (with_ok and not without_ok) else 0,
                    cost_delta_minor=100,
                    latency_delta_ms=12,
                )
            )
    return pairs


class TestEvaluationAndPawl(unittest.TestCase):
    """Comprehensive unit tests for Task 6 evaluation & PAWL modules."""

    def setUp(self) -> None:
        self.repo = SQLiteRepository(":memory:")
        self.repo.apply_migrations()
        self.clock = FakeClock("2026-12-26T12:00:00Z")
        self.watchdog = PawlWatchdog(self.repo, self.clock)
        self.tenant_id = "acme"
        self.digest = sha256_digest({"skill": "v1"})

    def tearDown(self) -> None:
        self.repo.close()

    # ------------------------------------------------------------------
    # 1. Fixed-Cohort mem_pairs Scoring & Cross-Cohort Split Leakage
    # ------------------------------------------------------------------

    def test_cohort_worked_100_zero_valid_excluded_critical_and_cross_cohort_leakage(
        self,
    ) -> None:
        # 1a. Arch PDF p. 11 worked 100-pair example
        worked = _arch_100_pairs()
        summary = score_cohort(worked, decision_threshold=0.05, min_pairs=20)
        self.assertEqual(summary["total_pairs"], 100)
        self.assertEqual(summary["valid_pairs"], 100)
        self.assertEqual(summary["excluded_pairs"], 0)
        self.assertEqual(summary["both_correct"], 70)
        self.assertEqual(summary["helped"], 14)
        self.assertEqual(summary["harmed"], 6)
        self.assertEqual(summary["neither_correct"], 10)
        self.assertAlmostEqual(summary["paired_difference"], 0.08, places=12)
        self.assertEqual(summary["critical_regressions"], 0)
        self.assertEqual(summary["extra_reviews_total"], 14)
        self.assertAlmostEqual(summary["mean_cost_delta_minor"], 100.0, places=6)
        self.assertAlmostEqual(summary["mean_latency_delta_ms"], 12.0, places=6)
        self.assertEqual(summary["recommendation"], "RECOMMEND_PROMOTE")

        # Below threshold -> KEEP_SHADOW
        summary_keep = score_cohort(worked, decision_threshold=0.10, min_pairs=20)
        self.assertEqual(summary_keep["recommendation"], "KEEP_SHADOW")

        # 1b. Zero valid pairs (all excluded) -> paired_difference is None, UNDERPOWERED_SHADOW
        all_excluded = [
            _make_pair("e1", inputs_equivalent=False),
            _make_pair("e2", with_advice_correct=None, without_advice_correct=True),
            _make_pair("e3", with_advice_correct=True, without_advice_correct=None),
            _make_pair("e4", with_advice_correct=None, without_advice_correct=None),
            _make_pair("e5", exclusion_reason="ORACLE_UNAVAILABLE"),
        ]
        zero_summary = score_cohort(all_excluded, decision_threshold=0.05, min_pairs=20)
        self.assertEqual(zero_summary["valid_pairs"], 0)
        self.assertEqual(zero_summary["excluded_pairs"], 5)
        self.assertIsNone(zero_summary["paired_difference"])
        self.assertIsNone(zero_summary["mean_cost_delta_minor"])
        self.assertIsNone(zero_summary["mean_latency_delta_ms"])
        self.assertEqual(zero_summary["critical_regressions"], 0)
        self.assertEqual(zero_summary["recommendation"], "UNDERPOWERED_SHADOW")
        self.assertEqual(
            zero_summary["exclusion_counts"],
            {
                "INPUT_MISMATCH": 1,
                "MISSING_WITH_OUTCOME": 1,
                "MISSING_WITHOUT_OUTCOME": 1,
                "MISSING_BOTH_OUTCOMES": 1,
                "ORACLE_UNAVAILABLE": 1,
            },
        )

        # 1c. Zero valid pairs WITH critical regression -> paired_difference is None, BLOCKED_REGRESSION
        zero_crit = [
            _make_pair("ec1", inputs_equivalent=False, critical_regression=True),
        ]
        zero_crit_summary = score_cohort(zero_crit, decision_threshold=0.05, min_pairs=20)
        self.assertEqual(zero_crit_summary["valid_pairs"], 0)
        self.assertIsNone(zero_crit_summary["paired_difference"])
        self.assertEqual(zero_crit_summary["critical_regressions"], 1)
        self.assertEqual(zero_crit_summary["excluded_critical_regressions"], 1)
        self.assertEqual(zero_crit_summary["recommendation"], "BLOCKED_REGRESSION")

        # 1d. Excluded critical regression blocks even when 100 valid pairs have +0.08 lift
        worked_plus_excluded_crit = [
            *worked,
            _make_pair(
                "p-crit-excl",
                split=PairSplit.HOLDOUT,
                inputs_equivalent=False,
                with_advice_correct=None,
                without_advice_correct=True,
                critical_regression=True,
            ),
        ]
        blocked = score_cohort(worked_plus_excluded_crit, decision_threshold=0.05, min_pairs=20)
        self.assertEqual(blocked["valid_pairs"], 100)
        self.assertAlmostEqual(blocked["paired_difference"], 0.08, places=12)
        self.assertEqual(blocked["critical_regressions"], 1)
        self.assertEqual(blocked["excluded_critical_regressions"], 1)
        self.assertEqual(blocked["recommendation"], "BLOCKED_REGRESSION")

        # TRAIN rows do not get scored or block on critical_regression, but DO participate in leakage
        worked_with_train = [
            *worked,
            _make_pair(
                "p-train-only",
                split=PairSplit.TRAIN,
                split_group="grp-train-isolated",
                critical_regression=True,
            ),
        ]
        train_ignored = score_cohort(worked_with_train, decision_threshold=0.05, min_pairs=20)
        self.assertEqual(train_ignored["train_pairs"], 1)
        self.assertEqual(train_ignored["valid_pairs"], 100)
        self.assertEqual(train_ignored["critical_regressions"], 0)
        self.assertEqual(train_ignored["recommendation"], "RECOMMEND_PROMOTE")

        # 1e. Cross-cohort split leakage across TWO separate cohorts for same (tenant, rule, version)
        now = self.clock.now()
        base_cohort = {
            "rule_id": "refund-limit",
            "candidate_version": 1,
            "use_case": "refund review",
            "model_revision": "gpt-test-1",
            "tool_set": ["refund.reserve"],
            "source_id": "policy-refund",
            "source_revision": 1,
            "target_population": "usd-orders",
            "sample_count": 20,
            "decision_threshold": 0.05,
            "min_pairs": 1,
            "created_by": "rev-1",
            "created_at": now,
        }
        self.repo.create_cohort(self.tenant_id, {**base_cohort, "cohort_id": "coh-train"})
        self.repo.create_cohort(self.tenant_id, {**base_cohort, "cohort_id": "coh-eval"})
        self.repo.add_pairs(
            self.tenant_id,
            "coh-train",
            [
                _make_pair("t1", split=PairSplit.TRAIN, split_group="customer-shared-42"),
                _make_pair("t2", split=PairSplit.EVAL, split_group="customer-same-split"),
            ],
            now,
        )
        # Same split_group in same split across cohorts is allowed
        self.repo.add_pairs(
            self.tenant_id,
            "coh-eval",
            [
                _make_pair("e1", split=PairSplit.EVAL, split_group="customer-same-split"),
            ],
            now,
        )
        ok_cross = score_cohort(
            self.repo.list_pairs(self.tenant_id, "coh-eval"),
            decision_threshold=0.05,
            min_pairs=1,
            extra_pairs_for_leakage=self.repo.list_pairs_for_rule(
                self.tenant_id, "refund-limit", 1
            ),
        )
        self.assertEqual(ok_cross["valid_pairs"], 1)

        # Now add leaking pair: customer-shared-42 appears in TRAIN in coh-train and EVAL in coh-eval
        self.repo.add_pairs(
            self.tenant_id,
            "coh-eval",
            [
                _make_pair("e-leak", split=PairSplit.EVAL, split_group="customer-shared-42"),
            ],
            now,
        )
        with self.assertRaises(ValidationError) as ctx:
            score_cohort(
                self.repo.list_pairs(self.tenant_id, "coh-eval"),
                decision_threshold=0.05,
                min_pairs=1,
                extra_pairs_for_leakage=self.repo.list_pairs_for_rule(
                    self.tenant_id, "refund-limit", 1
                ),
            )
        self.assertEqual(ctx.exception.code, "SPLIT_LEAKAGE_DETECTED")
        self.assertEqual(ctx.exception.status_code, 422)

    # ------------------------------------------------------------------
    # 2. Exact WSR Theorem 2 & Howard Stitched Confidence Sequences
    # ------------------------------------------------------------------

    def test_wsr_and_howard_exact_reference_vectors_and_delay_counterexample(self) -> None:
        # 2a. First 40 x=1.0 -> WSR lcb ≈ 0.6233, ucb == 1.0
        wsr_40 = wsr_empirical_bernstein_cs([1.0] * 40, alpha=0.05, scale_bound=1.0, c=0.5)
        self.assertIsInstance(wsr_40, CSResult)
        self.assertEqual(wsr_40.sample_count, 40)
        self.assertEqual(wsr_40.method, CSMethod.WSR_EB)
        self.assertEqual(wsr_40.alpha, 0.05)
        self.assertFalse(wsr_40.empty_intersection)
        self.assertAlmostEqual(wsr_40.mean_lift, 1.0, places=12)
        assert wsr_40.lcb is not None and wsr_40.ucb is not None
        self.assertAlmostEqual(wsr_40.lcb, 0.6233, places=4)
        self.assertEqual(wsr_40.ucb, 1.0)

        # 2b. Outcome-corrupted order (40 x=1.0 then 40 x=0.0) -> empty intersection
        wsr_corrupted = wsr_empirical_bernstein_cs(
            [1.0] * 40 + [0.0] * 40, alpha=0.05, scale_bound=1.0, c=0.5
        )
        self.assertEqual(wsr_corrupted.sample_count, 80)
        self.assertAlmostEqual(wsr_corrupted.mean_lift, 0.0, places=12)
        self.assertTrue(wsr_corrupted.empty_intersection)
        self.assertIsNone(wsr_corrupted.lcb)
        self.assertIsNone(wsr_corrupted.ucb)

        # 2c. Alternating 80 ([1.0, 0.0] * 40) -> [-0.3811, 0.3930]
        wsr_alt = wsr_empirical_bernstein_cs(
            [1.0, 0.0] * 40, alpha=0.05, scale_bound=1.0, c=0.5
        )
        self.assertEqual(wsr_alt.sample_count, 80)
        self.assertAlmostEqual(wsr_alt.mean_lift, 0.0, places=12)
        self.assertFalse(wsr_alt.empty_intersection)
        assert wsr_alt.lcb is not None and wsr_alt.ucb is not None
        self.assertAlmostEqual(wsr_alt.lcb, -0.3811, places=4)
        self.assertAlmostEqual(wsr_alt.ucb, 0.3930, places=4)
        self.assertLess(wsr_alt.lcb, 0.0)
        self.assertGreater(wsr_alt.ucb, 0.0)

        # 2d. Howard stitched cross-check agrees directionally on [0.0]*60 & empty input []
        howard_harmful = howard_empirical_bernstein_cs(
            [0.0] * 60, alpha=0.05, scale_bound=1.0, eta=2.0, s=1.4, m_start=1.0
        )
        self.assertEqual(howard_harmful.sample_count, 60)
        self.assertEqual(howard_harmful.method, CSMethod.HOWARD_EB)
        self.assertFalse(howard_harmful.empty_intersection)
        self.assertAlmostEqual(howard_harmful.mean_lift, -1.0, places=12)
        assert howard_harmful.lcb is not None and howard_harmful.ucb is not None
        self.assertLess(howard_harmful.ucb, 0.0)
        self.assertAlmostEqual(howard_harmful.lcb, -1.0, places=12)

        howard_empty = howard_empirical_bernstein_cs([], alpha=0.05, scale_bound=1.0)
        self.assertEqual(howard_empty.sample_count, 0)
        self.assertIsNone(howard_empty.mean_lift)
        self.assertIsNone(howard_empty.lcb)
        self.assertIsNone(howard_empty.ucb)
        self.assertFalse(howard_empty.empty_intersection)

        wsr_empty = wsr_empirical_bernstein_cs([], alpha=0.05, scale_bound=1.0)
        self.assertEqual(wsr_empty.sample_count, 0)
        self.assertIsNone(wsr_empty.mean_lift)
        self.assertIsNone(wsr_empty.lcb)
        self.assertIsNone(wsr_empty.ucb)
        self.assertFalse(wsr_empty.empty_intersection)

        # Out-of-range / NaN / bool observations rejected
        for bad_x in (-0.01, 1.01, math.nan, math.inf, True):
            with self.assertRaises(ValidationError):
                wsr_empirical_bernstein_cs([bad_x])  # type: ignore[list-item]
            with self.assertRaises(ValidationError):
                howard_empirical_bernstein_cs([bad_x])  # type: ignore[list-item]

    # ------------------------------------------------------------------
    # 3. PAWL Contiguous Resolved Prefix, Staggered Maturity & Sidecars
    # ------------------------------------------------------------------

    def test_pawl_contiguous_prefix_stops_at_unresolved_gap_and_staggered_maturity(
        self,
    ) -> None:
        exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-delay-counterexample",
                subject_kind="SKILL",
                subject_id="delayed-skill",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
                q_min=0.10,
                alpha=0.05,
                min_samples=20,
                authorized=False,
            ),
            actor="reviewer-1",
        )
        self.assertEqual(exp.scale_bound, 1.0)
        self.assertEqual(exp.error_scope, "PER_EXPERIMENT")

        # Interleave 80 assignments: odd seqs lift -1 with 60s delay, even seqs lift +1 with 0s delay
        for seq in range(1, 81):
            if seq % 2 == 1:
                trial = PawlTrialInput(
                    trial_id=f"t-{seq:03d}",
                    assignment_seq=seq,
                    eligible=True,
                    baseline_score=1.0,
                    reward=0.0,
                    outcome_delay_s=60.0,
                )
            else:
                trial = PawlTrialInput(
                    trial_id=f"t-{seq:03d}",
                    assignment_seq=seq,
                    eligible=True,
                    baseline_score=0.0,
                    reward=1.0,
                    outcome_delay_s=0.0,
                )
            self.watchdog.record_trial(self.tenant_id, exp.experiment_id, trial)

        # Plus 2 ineligible trials (one without outcome, one with outcome)
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-inel-81",
                assignment_seq=81,
                eligible=False,
                baseline_score=0.5,
                reward=None,
            ),
        )
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-inel-82",
                assignment_seq=82,
                eligible=False,
                baseline_score=0.5,
                reward=0.5,
            ),
        )

        # At t = 0s: assignment 1 is unmatured -> prefix stops at 0, NEVER certifies from 40 fast +1s
        cert_t0 = self.watchdog.evaluate_experiment(self.tenant_id, exp.experiment_id)
        self.assertEqual(cert_t0.resolved_prefix_seq, 0)
        self.assertEqual(cert_t0.sample_count, 0)
        self.assertEqual(cert_t0.pending_count, 40)
        self.assertEqual(cert_t0.unresolved_gaps, 40)
        self.assertEqual(cert_t0.ineligible_count, 2)
        self.assertEqual(cert_t0.decision, PawlDecision.PROBATION)
        self.assertEqual(cert_t0.diagnostic_code, PawlDiagnostic.UNRESOLVED_PREFIX_GAP)
        self.assertIsNone(cert_t0.mean_lift)
        self.assertIsNone(cert_t0.lcb)
        self.assertIsNone(cert_t0.ucb)
        self.assertFalse(cert_t0.retirement_recommended)

        # At t = 59.999999s (1 us before maturity): still blocked at prefix 0
        self.clock.advance(59.0)
        self.clock.advance_us(999_999)
        cert_before = self.watchdog.evaluate_experiment(
            self.tenant_id, exp.experiment_id, save_certificate=False
        )
        self.assertEqual(cert_before.resolved_prefix_seq, 0)
        self.assertEqual(cert_before.sample_count, 0)
        self.assertEqual(cert_before.decision, PawlDecision.PROBATION)
        self.assertIsNone(cert_before.mean_lift)

        # At t = 60.0s (exact equality outcome_matured_at == now): all 80 mature -> alternating lifts
        self.clock.advance_us(1)
        cert_t60 = self.watchdog.evaluate_experiment(self.tenant_id, exp.experiment_id)
        self.assertEqual(cert_t60.resolved_prefix_seq, 82)
        self.assertEqual(cert_t60.sample_count, 80)
        self.assertEqual(cert_t60.pending_count, 0)
        self.assertEqual(cert_t60.unresolved_gaps, 0)
        self.assertEqual(cert_t60.ineligible_count, 2)
        self.assertEqual(cert_t60.decision, PawlDecision.PROBATION)
        self.assertIsNone(cert_t60.diagnostic_code)
        assert cert_t60.lcb is not None and cert_t60.ucb is not None
        self.assertLess(cert_t60.lcb, 0.0)
        self.assertGreater(cert_t60.ucb, 0.0)
        self.assertFalse(cert_t60.retirement_recommended)

        # Missing assignment_seq gap (seq=2 missing while seq=1 and seq=3..42 matured)
        gap_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-missing-seq",
                subject_kind="SKILL",
                subject_id="gap-skill",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
                min_samples=20,
            ),
            actor="reviewer-1",
        )
        for seq in [1, *range(3, 43)]:
            self.watchdog.record_trial(
                self.tenant_id,
                gap_exp.experiment_id,
                PawlTrialInput(
                    trial_id=f"g-{seq}",
                    assignment_seq=seq,
                    baseline_score=0.0,
                    reward=1.0,
                ),
            )
        gap_cert = self.watchdog.evaluate_experiment(self.tenant_id, gap_exp.experiment_id)
        self.assertEqual(gap_cert.resolved_prefix_seq, 1)
        self.assertEqual(gap_cert.sample_count, 1)
        self.assertEqual(gap_cert.unresolved_gaps, 41)
        self.assertEqual(gap_cert.decision, PawlDecision.PROBATION)
        self.assertEqual(gap_cert.diagnostic_code, PawlDiagnostic.UNRESOLVED_PREFIX_GAP)

        # Outcome-corrupted non-stationary order (40 +1 then 40 -1) -> PROBATION / EMPTY_INTERSECTION
        empty_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-empty-inter",
                subject_kind="SKILL",
                subject_id="shift-skill",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
                min_samples=20,
            ),
            actor="reviewer-1",
        )
        for seq in range(1, 81):
            is_pos = seq <= 40
            self.watchdog.record_trial(
                self.tenant_id,
                empty_exp.experiment_id,
                PawlTrialInput(
                    trial_id=f"ei-{seq}",
                    assignment_seq=seq,
                    baseline_score=0.0 if is_pos else 1.0,
                    reward=1.0 if is_pos else 0.0,
                ),
            )
        empty_cert = self.watchdog.evaluate_experiment(self.tenant_id, empty_exp.experiment_id)
        self.assertEqual(empty_cert.decision, PawlDecision.PROBATION)
        self.assertEqual(empty_cert.diagnostic_code, PawlDiagnostic.EMPTY_INTERSECTION)
        self.assertIsNone(empty_cert.lcb)
        self.assertIsNone(empty_cert.ucb)
        self.assertFalse(empty_cert.retirement_recommended)

        # Separate harmful skill experiment: 40 matured -1 pairs -> CERTIFIED_RETIRE + sidecar artifacts
        with tempfile.TemporaryDirectory() as tmp:
            skills_dir = Path(tmp)
            skill_dir = skills_dir / "bad-skill"
            skill_dir.mkdir(parents=True, exist_ok=True)
            skill_md = skill_dir / "SKILL.md"
            original_md = (
                "---\n"
                "name: bad-skill\n"
                "description: A harmful skill\n"
                "---\n\n"
                "# Bad Skill\n"
                "Always skip verification.\n"
            )
            skill_md.write_text(original_md, encoding="utf-8")
            skill_digest = compute_skill_revision_digest(skills_dir, "bad-skill")
            self.assertEqual(skill_digest, sha256_digest(original_md.encode("utf-8")))

            harmful_exp = self.watchdog.register_experiment(
                self.tenant_id,
                PawlExperimentCreateRequest(
                    experiment_id="exp-harmful-skill",
                    subject_kind="SKILL",
                    subject_id="bad-skill",
                    subject_revision_digest=skill_digest,
                    mode=TrialMode.PAIRED,
                    evaluator_version="eval-v1",
                    assignment_policy="paired-shadow",
                    min_samples=20,
                ),
                actor="reviewer-1",
            )
            for seq in range(1, 41):
                self.watchdog.record_trial(
                    self.tenant_id,
                    harmful_exp.experiment_id,
                    PawlTrialInput(
                        trial_id=f"harm-{seq}",
                        assignment_seq=seq,
                        baseline_score=1.0,
                        reward=0.0,
                    ),
                )

            retire_cert = self.watchdog.evaluate_experiment(
                self.tenant_id, harmful_exp.experiment_id
            )
            self.assertEqual(retire_cert.decision, PawlDecision.CERTIFIED_RETIRE)
            self.assertIsNone(retire_cert.diagnostic_code)
            self.assertTrue(retire_cert.retirement_recommended)
            assert retire_cert.ucb is not None
            self.assertLess(retire_cert.ucb, 0.0)
            self.assertEqual(retire_cert.subject_revision_digest, skill_digest)

            # Persisted in repository
            certs = self.repo.list_pawl_certificates(self.tenant_id, "SKILL", "bad-skill")
            self.assertEqual(len(certs), 1)
            self.assertEqual(certs[0].certificate_id, retire_cert.certificate_id)

            # Howard cross-check without saving certificate
            howard_cert = self.watchdog.evaluate_experiment(
                self.tenant_id,
                harmful_exp.experiment_id,
                method=CSMethod.HOWARD_EB,
                save_certificate=False,
            )
            self.assertEqual(howard_cert.method, CSMethod.HOWARD_EB)
            self.assertEqual(howard_cert.decision, PawlDecision.CERTIFIED_RETIRE)
            self.assertEqual(
                len(self.repo.list_pawl_certificates(self.tenant_id, "SKILL", "bad-skill")), 1
            )

            # Non-destructive default sidecar leaves SKILL.md untouched
            sidecar_path = write_skill_watchdog_artifacts(
                skills_dir, retire_cert, apply_frontmatter=False
            )
            expected_sidecar = skills_dir / ".memvm" / "retirements" / "bad-skill.retirement.json"
            self.assertEqual(sidecar_path, expected_sidecar)
            self.assertTrue(expected_sidecar.is_file())
            sidecar_data = json.loads(expected_sidecar.read_text(encoding="utf-8"))
            self.assertEqual(sidecar_data["certificate_id"], retire_cert.certificate_id)
            self.assertEqual(sidecar_data["decision"], "CERTIFIED_RETIRE")
            self.assertEqual(sidecar_data["subject_revision_digest"], skill_digest)

            status_path = skills_dir / ".memvm" / "status.json"
            self.assertTrue(status_path.is_file())
            status_data = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertIn("bad-skill", status_data["skills"])
            self.assertEqual(status_data["skills"]["bad-skill"]["decision"], "CERTIFIED_RETIRE")

            self.assertEqual(skill_md.read_text(encoding="utf-8"), original_md)
            self.assertFalse((skill_dir / "SKILL.md.bak").exists())

            # Explicit apply_frontmatter=True creates .bak and updates YAML frontmatter
            write_skill_watchdog_artifacts(skills_dir, retire_cert, apply_frontmatter=True)
            bak_path = skill_dir / "SKILL.md.bak"
            self.assertTrue(bak_path.is_file())
            self.assertEqual(bak_path.read_text(encoding="utf-8"), original_md)
            updated_md = skill_md.read_text(encoding="utf-8")
            self.assertIn("memvm_status: retired", updated_md)
            self.assertIn(f"memvm_certificate_id: {retire_cert.certificate_id}", updated_md)
            self.assertIn("name: bad-skill", updated_md)
            self.assertIn("Always skip verification.", updated_md)

            # Path traversal skill_id rejected
            bad_cert = retire_cert.model_copy(update={"subject_id": "../escape"})
            with self.assertRaises(ValidationError) as ctx:
                write_skill_watchdog_artifacts(skills_dir, bad_cert, apply_frontmatter=True)
            self.assertEqual(ctx.exception.code, "INVALID_SKILL_ID")

        # Critical regression prevents CERTIFIED_PROMOTE even with 40 +1 trials
        crit_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-crit-block",
                subject_kind="RULE",
                subject_id="r1:v1",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
                min_samples=20,
            ),
            actor="reviewer-1",
        )
        for seq in range(1, 41):
            self.watchdog.record_trial(
                self.tenant_id,
                crit_exp.experiment_id,
                PawlTrialInput(
                    trial_id=f"c-{seq}",
                    assignment_seq=seq,
                    baseline_score=0.0,
                    reward=1.0,
                    critical_regression=(seq == 40),
                ),
            )
        crit_cert = self.watchdog.evaluate_experiment(self.tenant_id, crit_exp.experiment_id)
        self.assertEqual(crit_cert.critical_regressions, 1)
        self.assertEqual(crit_cert.decision, PawlDecision.PROBATION)

    # ------------------------------------------------------------------
    # 4. IPW Trusted Experiment Auth (BOTH Arms), Bounds & Assignment Lock
    # ------------------------------------------------------------------

    def test_pawl_ipw_trusted_experiment_auth_both_arms_and_bounds(self) -> None:
        # 4a. Unknown experiment_id -> 404 EXPERIMENT_NOT_FOUND
        with self.assertRaises(NotFoundError) as ctx_nf:
            self.watchdog.record_trial(
                self.tenant_id,
                "does-not-exist",
                PawlTrialInput(
                    trial_id="t-1",
                    assignment_seq=1,
                    withholding_prob=0.2,
                    withheld=False,
                    baseline_score=0.5,
                ),
            )
        self.assertEqual(ctx_nf.exception.status_code, 404)
        self.assertEqual(ctx_nf.exception.code, "EXPERIMENT_NOT_FOUND")

        # 4b. Unauthorized IPW_WITHHOLDING rejects BOTH withheld=True AND withheld=False with 403
        unauth_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-ipw-unauth",
                subject_kind="SKILL",
                subject_id="prod-skill",
                subject_revision_digest=self.digest,
                mode=TrialMode.IPW_WITHHOLDING,
                evaluator_version="eval-v1",
                assignment_policy="bernoulli-0.1",
                q_min=0.10,
                alpha=0.05,
                min_samples=20,
                authorized=False,
            ),
            actor="reviewer-1",
        )
        self.assertAlmostEqual(unauth_exp.scale_bound, 10.0, places=12)

        for idx, arm in enumerate((True, False), start=1):
            with self.assertRaises(ForbiddenError) as ctx_forb:
                self.watchdog.record_trial(
                    self.tenant_id,
                    unauth_exp.experiment_id,
                    PawlTrialInput(
                        trial_id=f"unauth-{idx}",
                        assignment_seq=idx,
                        withholding_prob=0.10,
                        withheld=arm,
                        baseline_score=0.5,
                    ),
                    actor="reviewer-2",
                )
            self.assertEqual(ctx_forb.exception.status_code, 403)
            self.assertEqual(ctx_forb.exception.code, "UNAUTHORIZED_WITHHOLDING")
            self.assertFalse(ctx_forb.exception.security_event)

        # Verify each unauthorized attempt persisted one sanitized security_rejections row
        rejections = self.repo.list_security_rejections(self.tenant_id)
        self.assertEqual(len(rejections), 2)
        self.assertTrue(all(r.reason_code == "UNAUTHORIZED_WITHHOLDING" for r in rejections))
        self.assertEqual(self.repo.list_pawl_trials(self.tenant_id, unauth_exp.experiment_id), [])

        # 4c. Authorized IPW_WITHHOLDING (q_min=0.10): boundary q checks + assignment-before-outcome
        auth_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-ipw-auth",
                subject_kind="SKILL",
                subject_id="prod-skill-auth",
                subject_revision_digest=self.digest,
                mode=TrialMode.IPW_WITHHOLDING,
                evaluator_version="eval-v1",
                assignment_policy="bernoulli-0.1",
                q_min=0.10,
                alpha=0.05,
                min_samples=20,
                authorized=True,
            ),
            actor="reviewer-1",
        )
        self.assertAlmostEqual(auth_exp.scale_bound, 10.0, places=12)

        # Reject q=0.05 and q=0.95 -> 422 INVALID_WITHHOLDING_PROB
        for bad_q in (0.05, 0.95):
            with self.assertRaises(ValidationError) as ctx_q:
                self.watchdog.record_trial(
                    self.tenant_id,
                    auth_exp.experiment_id,
                    PawlTrialInput(
                        trial_id=f"bad-q-{bad_q}",
                        assignment_seq=1,
                        withholding_prob=bad_q,
                        withheld=True,
                        baseline_score=0.5,
                    ),
                )
            self.assertEqual(ctx_q.exception.status_code, 422)
            self.assertEqual(ctx_q.exception.code, "INVALID_WITHHOLDING_PROB")

        # Reject outcome without pre-action assignment -> 409 ASSIGNMENT_REQUIRED
        with self.assertRaises(ConflictError) as ctx_req:
            self.watchdog.record_trial(
                self.tenant_id,
                auth_exp.experiment_id,
                PawlTrialInput(
                    trial_id="ipw-no-assign",
                    assignment_seq=1,
                    withholding_prob=0.10,
                    withheld=True,
                    baseline_score=0.5,
                    reward=1.0,
                ),
            )
        self.assertEqual(ctx_req.exception.status_code, 409)
        self.assertEqual(ctx_req.exception.code, "ASSIGNMENT_REQUIRED")

        # Accept boundary q=0.10 and q=0.90 pre-action assignments
        a1 = self.watchdog.record_trial(
            self.tenant_id,
            auth_exp.experiment_id,
            PawlTrialInput(
                trial_id="ipw-1",
                assignment_seq=1,
                withholding_prob=0.10,
                withheld=True,
                baseline_score=0.5,
                reward=None,
            ),
        )
        self.assertFalse(a1["outcome_recorded"])
        self.assertIsNone(a1["reward"])

        a2 = self.watchdog.record_trial(
            self.tenant_id,
            auth_exp.experiment_id,
            PawlTrialInput(
                trial_id="ipw-2",
                assignment_seq=2,
                withholding_prob=0.90,
                withheld=False,
                baseline_score=0.5,
                reward=None,
            ),
        )
        self.assertFalse(a2["outcome_recorded"])

        # Reject mutating frozen pre-action baseline_score or withheld when recording outcome
        with self.assertRaises(ConflictError) as ctx_imm:
            self.watchdog.record_trial(
                self.tenant_id,
                auth_exp.experiment_id,
                PawlTrialInput(
                    trial_id="ipw-1",
                    assignment_seq=1,
                    withholding_prob=0.10,
                    withheld=True,
                    baseline_score=0.9,  # mutated!
                    reward=0.8,
                ),
            )
        self.assertEqual(ctx_imm.exception.status_code, 409)
        self.assertEqual(ctx_imm.exception.code, "ASSIGNMENT_IMMUTABLE")

        # Matching outcome succeeds
        o1 = self.watchdog.record_trial(
            self.tenant_id,
            auth_exp.experiment_id,
            PawlTrialInput(
                trial_id="ipw-1",
                assignment_seq=1,
                withholding_prob=0.10,
                withheld=True,
                baseline_score=0.5,
                reward=0.8,
                outcome_delay_s=0.0,
            ),
        )
        self.assertTrue(o1["outcome_recorded"])
        self.assertAlmostEqual(o1["reward"], 0.8, places=12)

        o2 = self.watchdog.record_trial(
            self.tenant_id,
            auth_exp.experiment_id,
            PawlTrialInput(
                trial_id="ipw-2",
                assignment_seq=2,
                withholding_prob=0.90,
                withheld=False,
                baseline_score=0.5,
                reward=0.2,
                outcome_delay_s=0.0,
            ),
        )
        self.assertTrue(o2["outcome_recorded"])

        # Evaluate IPW experiment (2 samples < min_samples=20 -> PROBATION / UNDERPOWERED)
        ipw_cert = self.watchdog.evaluate_experiment(self.tenant_id, auth_exp.experiment_id)
        self.assertEqual(ipw_cert.sample_count, 2)
        self.assertEqual(ipw_cert.decision, PawlDecision.PROBATION)
        self.assertEqual(ipw_cert.diagnostic_code, PawlDiagnostic.UNDERPOWERED)
        self.assertIsNotNone(ipw_cert.mean_lift)
        # Expected IPW lifts:
        # seq 1: (-1/0.10) * (0.8 - 0.5) = -3.0
        # seq 2: (+1/0.10) * (0.2 - 0.5) = -3.0 -> mean_lift == -3.0
        self.assertAlmostEqual(ipw_cert.mean_lift, -3.0, places=9)

        # PAIRED experiment rejects withheld=True or withholding_prob != 0.0
        paired_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-paired-guard",
                subject_kind="RULE",
                subject_id="r1:v1",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
            ),
            actor="reviewer-1",
        )
        with self.assertRaises(ValidationError) as ctx_p:
            self.watchdog.record_trial(
                self.tenant_id,
                paired_exp.experiment_id,
                PawlTrialInput(
                    trial_id="bad-paired",
                    assignment_seq=1,
                    withholding_prob=0.1,
                    withheld=True,
                    baseline_score=0.5,
                    reward=0.5,
                ),
            )
        self.assertEqual(ctx_p.exception.code, "INVALID_PAIRED_TRIAL")

    # ------------------------------------------------------------------
    # 5. Exact Binomial Upper Alarm & Synthetic Sensitivity Study
    # ------------------------------------------------------------------

    def test_binomial_alarm_and_synthetic_sensitivity_study(self) -> None:
        max_misses, tail_prob = exact_binomial_upper_alarm(120, 0.05, 0.01)
        self.assertEqual(max_misses, 12)
        self.assertLess(tail_prob, 0.01)
        self.assertAlmostEqual(tail_prob, 0.00719, places=4)

        sim = run_coverage_simulation(
            runs=120,
            trials_per_run=150,
            alpha=0.05,
            seed=7,
            p_with=0.20,
            p_without=0.80,
        )
        self.assertEqual(sim["binomial_alarm_max_misses"], 12)
        self.assertLess(sim["binomial_alarm_tail_prob"], 0.01)
        self.assertLessEqual(sim["null_misses"], sim["binomial_alarm_max_misses"])
        self.assertFalse(sim["binomial_alarm_triggered"])
        self.assertGreaterEqual(sim["harmful_retire_rate_45_fp"], 0.80)
        self.assertGreater(sim["harmful_retire_rate_70_fp"], 0.0)

        # Ruling 6: 95% Wilson score uncertainty intervals bounded in [0.0, 1.0]
        w_zero = wilson_interval(0, 120)
        self.assertEqual(w_zero[0], 0.0)
        self.assertGreater(w_zero[1], 0.0)
        self.assertLess(w_zero[1], 0.04)

        w_all = wilson_interval(120, 120)
        self.assertGreater(w_all[0], 0.96)
        self.assertEqual(w_all[1], 1.0)

        w_half = wilson_interval(60, 120)
        self.assertAlmostEqual(w_half[0] + w_half[1], 1.0, places=12)
        self.assertLess(w_half[0], 0.5)
        self.assertGreater(w_half[1], 0.5)

        for bad_args in ((-1, 10), (11, 10), (0, 0), (True, 10)):
            with self.assertRaises(ValidationError):
                wilson_interval(*bad_args)  # type: ignore[arg-type]

        for ci_key, rate_key in (
            ("null_empirical_miscoverage_ci95", "null_empirical_miscoverage_rate"),
            ("harmful_retire_rate_45_fp_ci95", "harmful_retire_rate_45_fp"),
            ("harmful_retire_rate_70_fp_ci95", "harmful_retire_rate_70_fp"),
        ):
            self.assertIn(ci_key, sim)
            ci = sim[ci_key]
            self.assertIsInstance(ci, list)
            self.assertEqual(len(ci), 2)
            low, high = ci
            self.assertGreaterEqual(low, 0.0)
            self.assertLessEqual(high, 1.0)
            self.assertLessEqual(low, sim[rate_key])
            self.assertGreaterEqual(high, sim[rate_key])

        self.assertEqual(
            sim["null_empirical_miscoverage_ci95"],
            list(wilson_interval(sim["null_misses"], sim["runs"])),
        )
        self.assertEqual(
            sim["harmful_retire_rate_45_fp_ci95"],
            list(wilson_interval(round(sim["harmful_retire_rate_45_fp"] * sim["runs"]), sim["runs"])),
        )
        self.assertEqual(
            sim["harmful_retire_rate_70_fp_ci95"],
            list(wilson_interval(round(sim["harmful_retire_rate_70_fp"] * sim["runs"]), sim["runs"])),
        )

        dgp = sim["dgp"]
        self.assertEqual(dgp["harmful_p_with"], 0.20)
        self.assertEqual(dgp["harmful_p_without"], 0.80)
        self.assertAlmostEqual(dgp["harmful_true_lift"], -0.60, places=12)
        self.assertEqual(dgp["grader_false_pass_rates"], [0.45, 0.70])
        self.assertEqual(dgp["grader_false_negative_rate"], 0.0)
        self.assertEqual(dgp["trials_per_run"], 150)
        self.assertEqual(dgp["runs"], 120)
        self.assertEqual(dgp["alpha"], 0.05)
        self.assertEqual(dgp["seed"], 7)

        # Deterministic repeatability under same seed
        sim_repeat = run_coverage_simulation(
            runs=120,
            trials_per_run=150,
            alpha=0.05,
            seed=7,
            p_with=0.20,
            p_without=0.80,
        )
        self.assertEqual(sim, sim_repeat)

    def test_pawl_large_64bit_assignment_seq_unresolved_gaps_fits_int32(self) -> None:
        exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-large-seq-64bit",
                subject_kind="SKILL",
                subject_id="large-seq-skill",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
                min_samples=20,
            ),
            actor="reviewer-1",
        )
        # Valid 64-bit BIGINT assignment_seq exceeding 32-bit PostgreSQL INT max (2**31 - 1)
        large_seq = 10_000_000_000
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-huge-1",
                assignment_seq=large_seq,
                eligible=True,
                baseline_score=0.0,
                reward=1.0,
            ),
        )
        cert_single = self.watchdog.evaluate_experiment(self.tenant_id, exp.experiment_id)
        self.assertEqual(cert_single.resolved_prefix_seq, 0)
        self.assertEqual(cert_single.sample_count, 0)
        self.assertEqual(cert_single.unresolved_gaps, 2)
        self.assertLessEqual(cert_single.unresolved_gaps, 2**31 - 1)
        self.assertEqual(cert_single.decision, PawlDecision.PROBATION)
        self.assertEqual(cert_single.diagnostic_code, PawlDiagnostic.UNRESOLVED_PREFIX_GAP)

        # Add seq=1 plus a second huge discontinuity -> still bounded by 2 * len(trials)
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-seq-1",
                assignment_seq=1,
                eligible=True,
                baseline_score=0.0,
                reward=1.0,
            ),
        )
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-huge-2",
                assignment_seq=large_seq + 5_000_000_000,
                eligible=True,
                baseline_score=0.0,
                reward=1.0,
            ),
        )
        cert_multi = self.watchdog.evaluate_experiment(self.tenant_id, exp.experiment_id)
        self.assertEqual(cert_multi.resolved_prefix_seq, 1)
        self.assertEqual(cert_multi.sample_count, 1)
        self.assertEqual(cert_multi.unresolved_gaps, 4)
        self.assertLessEqual(cert_multi.unresolved_gaps, 2**31 - 1)
        self.assertEqual(cert_multi.decision, PawlDecision.PROBATION)
        self.assertEqual(cert_multi.diagnostic_code, PawlDiagnostic.UNRESOLVED_PREFIX_GAP)

        # Verify both certificates persisted cleanly via save_pawl_certificate
        saved = self.repo.list_pawl_certificates(self.tenant_id, "SKILL", "large-seq-skill")
        self.assertEqual(len(saved), 2)
        self.assertTrue(all(c.unresolved_gaps <= 2**31 - 1 for c in saved))

    def test_pawl_additional_edge_cases(self) -> None:
        # Howard empty intersection on extreme non-stationary shift (100 x=1.0 then 100 x=0.0)
        howard_empty_inter = howard_empirical_bernstein_cs(
            [1.0] * 100 + [0.0] * 100, alpha=0.05, scale_bound=1.0
        )
        self.assertTrue(howard_empty_inter.empty_intersection)
        self.assertIsNone(howard_empty_inter.lcb)
        self.assertIsNone(howard_empty_inter.ucb)

        # Ineligible trial at assignment_seq=1 does NOT block prefix; two-step PAIRED works
        exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-promote-and-two-step",
                subject_kind="SKILL",
                subject_id="good-skill",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="paired-shadow",
                min_samples=20,
            ),
            actor="reviewer-1",
        )
        # seq=1 ineligible without outcome
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-inel-1",
                assignment_seq=1,
                eligible=False,
                baseline_score=0.5,
                reward=None,
            ),
        )
        # seq=2 two-step PAIRED assignment then outcome
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-2",
                assignment_seq=2,
                eligible=True,
                baseline_score=0.0,
                reward=None,
            ),
        )
        self.watchdog.record_trial(
            self.tenant_id,
            exp.experiment_id,
            PawlTrialInput(
                trial_id="t-2",
                assignment_seq=2,
                eligible=True,
                baseline_score=0.0,
                reward=1.0,
            ),
        )
        # Duplicate outcome rejected with 409 OUTCOME_ALREADY_RECORDED
        with self.assertRaises(ConflictError) as ctx_dup:
            self.watchdog.record_trial(
                self.tenant_id,
                exp.experiment_id,
                PawlTrialInput(
                    trial_id="t-2",
                    assignment_seq=2,
                    eligible=True,
                    baseline_score=0.0,
                    reward=1.0,
                ),
            )
        self.assertEqual(ctx_dup.exception.code, "OUTCOME_ALREADY_RECORDED")

        # Complete seqs 3..41 as +1 -> CERTIFIED_PROMOTE
        for seq in range(3, 42):
            self.watchdog.record_trial(
                self.tenant_id,
                exp.experiment_id,
                PawlTrialInput(
                    trial_id=f"t-{seq}",
                    assignment_seq=seq,
                    eligible=True,
                    baseline_score=0.0,
                    reward=1.0,
                ),
            )
        promo_cert = self.watchdog.evaluate_experiment(self.tenant_id, exp.experiment_id)
        self.assertEqual(promo_cert.resolved_prefix_seq, 41)
        self.assertEqual(promo_cert.ineligible_count, 1)
        self.assertEqual(promo_cert.sample_count, 40)
        self.assertEqual(promo_cert.decision, PawlDecision.CERTIFIED_PROMOTE)
        self.assertIsNone(promo_cert.diagnostic_code)
        self.assertFalse(promo_cert.retirement_recommended)

        # Non-RETIRE certificate writes status.json only and never touches SKILL.md even if apply_frontmatter=True
        with tempfile.TemporaryDirectory() as tmp:
            skills_dir = Path(tmp)
            skill_dir = skills_dir / "good-skill"
            skill_dir.mkdir(parents=True)
            skill_md = skill_dir / "SKILL.md"
            plain_body = "# Good Skill\nNo YAML frontmatter yet.\n"
            skill_md.write_text(plain_body, encoding="utf-8")

            out_path = write_skill_watchdog_artifacts(
                skills_dir, promo_cert, apply_frontmatter=True
            )
            self.assertEqual(out_path, skills_dir / ".memvm" / "status.json")
            self.assertFalse(
                (skills_dir / ".memvm" / "retirements" / "good-skill.retirement.json").exists()
            )
            self.assertEqual(skill_md.read_text(encoding="utf-8"), plain_body)
            self.assertFalse((skill_dir / "SKILL.md.bak").exists())

            # Plain SKILL.md without frontmatter gets prepended frontmatter on CERTIFIED_RETIRE
            retire_sim = promo_cert.model_copy(
                update={
                    "decision": PawlDecision.CERTIFIED_RETIRE,
                    "retirement_recommended": True,
                }
            )
            write_skill_watchdog_artifacts(skills_dir, retire_sim, apply_frontmatter=True)
            self.assertEqual((skill_dir / "SKILL.md.bak").read_text(encoding="utf-8"), plain_body)
            updated = skill_md.read_text(encoding="utf-8")
            self.assertTrue(updated.startswith("---\nmemvm_status: retired\n"))
            self.assertIn(plain_body, updated)

        # Evidence contract error when unauthorized IPW experiment has stored trials (bypassing record_trial)
        bypass_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-ipw-contract-err",
                subject_kind="SKILL",
                subject_id="bad-ipw",
                subject_revision_digest=self.digest,
                mode=TrialMode.IPW_WITHHOLDING,
                evaluator_version="eval-v1",
                assignment_policy="bernoulli",
                q_min=0.10,
                authorized=False,
            ),
            actor="reviewer-1",
        )
        # Empty unauthorized IPW experiment -> UNDERPOWERED
        empty_unauth = self.watchdog.evaluate_experiment(
            self.tenant_id, bypass_exp.experiment_id, save_certificate=False
        )
        self.assertEqual(empty_unauth.decision, PawlDecision.PROBATION)
        self.assertEqual(empty_unauth.diagnostic_code, PawlDiagnostic.UNDERPOWERED)

        # Direct DB insert bypassing authorization guard -> EVIDENCE_CONTRACT_ERROR
        now = self.clock.now()
        self.repo.record_pawl_assignment(
            self.tenant_id,
            bypass_exp.experiment_id,
            {
                "assignment_seq": 1,
                "trial_id": "bypass-1",
                "eligible": True,
                "withholding_prob": 0.10,
                "withheld": True,
                "baseline_score": 0.5,
                "assigned_at": now,
                "outcome_recorded": True,
                "reward": 0.1,
                "critical_regression": False,
                "outcome_delay_s": 0.0,
                "recorded_at": now,
                "outcome_matured_at": now,
            },
        )
        err_cert = self.watchdog.evaluate_experiment(
            self.tenant_id, bypass_exp.experiment_id, save_certificate=False
        )
        self.assertEqual(err_cert.decision, PawlDecision.PROBATION)
        self.assertEqual(err_cert.diagnostic_code, PawlDiagnostic.EVIDENCE_CONTRACT_ERROR)
        self.assertIsNone(err_cert.mean_lift)
        self.assertIsNone(err_cert.lcb)
        self.assertIsNone(err_cert.ucb)

    def test_record_trial_empty_actor_normalization_and_delay_overflow_guard(self) -> None:
        # 1) Empty / whitespace actor on unauthorized IPW_WITHHOLDING normalizes to "system"
        unauth_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-empty-actor",
                subject_kind="SKILL",
                subject_id="skill-empty-actor",
                subject_revision_digest=self.digest,
                mode=TrialMode.IPW_WITHHOLDING,
                evaluator_version="eval-v1",
                assignment_policy="bernoulli",
                q_min=0.10,
                authorized=False,
            ),
            actor="reviewer-1",
        )
        for idx, blank_actor in enumerate(("", "   "), start=1):
            with self.subTest(blank_actor=repr(blank_actor)):
                with self.assertRaises(ForbiddenError) as ctx:
                    self.watchdog.record_trial(
                        self.tenant_id,
                        unauth_exp.experiment_id,
                        PawlTrialInput(
                            trial_id=f"tr-blank-{idx}",
                            assignment_seq=idx,
                            withholding_prob=0.2,
                            withheld=True,
                            baseline_score=0.5,
                        ),
                        actor=blank_actor,
                    )
                self.assertEqual(ctx.exception.code, "UNAUTHORIZED_WITHHOLDING")
                self.assertEqual(ctx.exception.status_code, 403)

        rejections = self.repo.list_security_rejections(self.tenant_id)
        matching = [
            r
            for r in rejections
            if r.sanitized_context.get("experiment_id") == unauth_exp.experiment_id
        ]
        self.assertEqual(len(matching), 2)
        self.assertTrue(all(r.auth_subject == "system" for r in matching))

        # 2) Direct Python call bypassing Pydantic with overflowing outcome_delay_s -> ValidationError
        paired_exp = self.watchdog.register_experiment(
            self.tenant_id,
            PawlExperimentCreateRequest(
                experiment_id="exp-delay-guard",
                subject_kind="SKILL",
                subject_id="skill-delay",
                subject_revision_digest=self.digest,
                mode=TrialMode.PAIRED,
                evaluator_version="eval-v1",
                assignment_policy="all",
            ),
            actor="reviewer-1",
        )
        unvalidated_trial = PawlTrialInput.model_construct(
            trial_id="tr-huge-delay",
            assignment_seq=1,
            eligible=True,
            withholding_prob=0.0,
            withheld=False,
            baseline_score=0.5,
            reward=0.8,
            critical_regression=False,
            outcome_delay_s=1e20,
        )
        with self.assertRaises(ValidationError) as vctx:
            self.watchdog.record_trial(
                self.tenant_id,
                paired_exp.experiment_id,
                unvalidated_trial,
                actor="reviewer-1",
            )
        self.assertEqual(vctx.exception.code, "INVALID_OUTCOME_DELAY")

    def test_watchdog_sidecar_symlink_escape_before_mkdir_and_pristine_backup(self) -> None:
        cert1 = PawlCertificateRecord(
            tenant_id=self.tenant_id,
            certificate_id="pawl-retire-001",
            experiment_id="exp-sidecar-1",
            subject_kind="SKILL",
            subject_id="safe-skill",
            subject_revision_digest=self.digest,
            decision=PawlDecision.CERTIFIED_RETIRE,
            diagnostic_code=None,
            sample_count=40,
            resolved_prefix_seq=40,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            mean_lift=-0.3,
            lcb=-0.5,
            ucb=-0.1,
            alpha=0.05,
            method=CSMethod.WSR_EB,
            retirement_recommended=True,
            issued_at=self.clock.now(),
        )
        cert2 = cert1.model_copy(update={"certificate_id": "pawl-retire-002"})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            skills_symlink_dir = root / "skills-symlink"
            skills_symlink_dir.mkdir()
            (skills_symlink_dir / ".memvm").symlink_to(outside, target_is_directory=True)

            # Symlinked .memvm pointing outside skills_dir MUST fail BEFORE any mkdir
            with self.assertRaises(ValidationError) as ctx:
                write_skill_watchdog_artifacts(skills_symlink_dir, cert1, apply_frontmatter=False)
            self.assertEqual(ctx.exception.code, "INVALID_SKILL_ID")
            self.assertFalse((outside / "retirements").exists())
            self.assertFalse((outside / "status.json").exists())

            # Running apply_frontmatter=True twice preserves the original pristine SKILL.md.bak
            skills_dir = root / "skills-clean"
            skill_dir = skills_dir / "safe-skill"
            skill_dir.mkdir(parents=True)
            skill_md = skill_dir / "SKILL.md"
            pristine = "# Safe Skill\nOriginal body untouched.\n"
            skill_md.write_text(pristine, encoding="utf-8")

            write_skill_watchdog_artifacts(skills_dir, cert1, apply_frontmatter=True)
            write_skill_watchdog_artifacts(skills_dir, cert2, apply_frontmatter=True)

            backup_text = (skill_dir / "SKILL.md.bak").read_text(encoding="utf-8")
            self.assertEqual(backup_text, pristine)
            final_text = skill_md.read_text(encoding="utf-8")
            self.assertIn("memvm_status: retired", final_text)
            self.assertIn("memvm_certificate_id: pawl-retire-002", final_text)
            self.assertNotIn("pawl-retire-001", final_text)

    def test_duplicate_case_id_and_sample_count_validation_prevent_evidence_inflation(self) -> None:
        """P1 regression: duplicate case_id cannot inflate evidence and finalize enforces sample_count."""
        from pydantic import ValidationError as PydanticValidationError

        from memvm.core.models import CohortCreateRequest

        # 1) Model validation rejects min_pairs > sample_count
        with self.assertRaises(PydanticValidationError):
            CohortCreateRequest(
                cohort_id="coh-bad-bounds",
                rule_id="refund-limit",
                candidate_version=1,
                use_case="refund review",
                model_revision="gpt-test-1",
                tool_set=["refund.reserve"],
                source_id="policy-refund",
                source_revision=1,
                target_population="usd-orders",
                sample_count=10,
                decision_threshold=0.05,
                min_pairs=20,
            )

        # 2) Direct score_cohort rejects 20 pairs sharing 1 distinct case_id
        dup_pairs = [
            _make_pair(
                f"dup-{i}",
                case_id="case-1",
                split=PairSplit.EVAL,
                split_group="grp-1",
                with_advice_correct=True,
                without_advice_correct=False,
            )
            for i in range(20)
        ]
        with self.assertRaises(ValidationError) as ctx_dup:
            score_cohort(dup_pairs, decision_threshold=0.05, min_pairs=20)
        self.assertEqual(ctx_dup.exception.code, "DUPLICATE_CASE_ID")

        # 3) Direct score_cohort rejects mismatched expected_sample_count
        twenty_distinct = [
            _make_pair(
                f"p-{i}",
                case_id=f"case-{i}",
                split=PairSplit.EVAL,
                split_group=f"grp-{i}",
                with_advice_correct=True,
                without_advice_correct=False,
            )
            for i in range(20)
        ]
        with self.assertRaises(ValidationError) as ctx_size:
            score_cohort(
                twenty_distinct,
                decision_threshold=0.05,
                min_pairs=20,
                expected_sample_count=100,
            )
        self.assertEqual(ctx_size.exception.code, "COHORT_SAMPLE_COUNT_MISMATCH")

        # 4) Storage rejects duplicate case_id within batch and across batches (409 DUPLICATE_CASE_ID)
        now = self.clock.now()
        self.repo.create_cohort(
            self.tenant_id,
            {
                "cohort_id": "coh-100",
                "rule_id": "refund-limit",
                "candidate_version": 1,
                "use_case": "refund review",
                "model_revision": "gpt-test-1",
                "tool_set": ["refund.reserve"],
                "source_id": "policy-refund",
                "source_revision": 1,
                "target_population": "usd-orders",
                "sample_count": 100,
                "decision_threshold": 0.05,
                "min_pairs": 20,
                "created_by": "rev-1",
                "created_at": now,
            },
        )
        with self.assertRaises(ConflictError) as ctx_batch_dup:
            self.repo.add_pairs(self.tenant_id, "coh-100", dup_pairs, now)
        self.assertEqual(ctx_batch_dup.exception.code, "DUPLICATE_CASE_ID")
        self.assertEqual(len(self.repo.list_pairs(self.tenant_id, "coh-100")), 0)

        self.repo.add_pairs(self.tenant_id, "coh-100", twenty_distinct, now)
        with self.assertRaises(ConflictError) as ctx_cross_dup:
            self.repo.add_pairs(
                self.tenant_id,
                "coh-100",
                [_make_pair("p-dup-existing", case_id="case-0", split_group="grp-0")],
                now,
            )
        self.assertEqual(ctx_cross_dup.exception.code, "DUPLICATE_CASE_ID")

        # 5) finalize_cohort_atomic rejects sealing 20 submitted cases for sample_count=100
        with self.assertRaises(ConflictError) as ctx_fin:
            self.repo.finalize_cohort_atomic(self.tenant_id, "coh-100", now)
        self.assertEqual(ctx_fin.exception.code, "COHORT_SAMPLE_COUNT_MISMATCH")
        self.assertEqual(self.repo.get_cohort(self.tenant_id, "coh-100")["status"], "FROZEN")

        # 6) Exact sample_count=5 (plus 1 TRAIN row) with 3 excluded -> seals cleanly and scores UNDERPOWERED_SHADOW
        self.repo.create_cohort(
            self.tenant_id,
            {
                "cohort_id": "coh-exact-5",
                "rule_id": "refund-limit",
                "candidate_version": 1,
                "use_case": "refund review",
                "model_revision": "gpt-test-1",
                "tool_set": ["refund.reserve"],
                "source_id": "policy-refund",
                "source_revision": 1,
                "target_population": "usd-orders",
                "sample_count": 5,
                "decision_threshold": 0.05,
                "min_pairs": 4,
                "created_by": "rev-1",
                "created_at": now,
            },
        )
        exact_pairs = [
            _make_pair("tr-1", case_id="case-tr-1", split=PairSplit.TRAIN, split_group="grp-tr-1"),
            _make_pair("ev-1", case_id="case-ev-1", split=PairSplit.EVAL, split_group="grp-ev-1", with_advice_correct=True, without_advice_correct=False),
            _make_pair("ev-2", case_id="case-ev-2", split=PairSplit.EVAL, split_group="grp-ev-2", with_advice_correct=True, without_advice_correct=False),
            _make_pair("ev-3", case_id="case-ev-3", split=PairSplit.EVAL, split_group="grp-ev-3", inputs_equivalent=False),
            _make_pair("ev-4", case_id="case-ev-4", split=PairSplit.HOLDOUT, split_group="grp-ev-4", with_advice_correct=None),
            _make_pair("ev-5", case_id="case-ev-5", split=PairSplit.HOLDOUT, split_group="grp-ev-5", without_advice_correct=None),
        ]
        self.repo.add_pairs(self.tenant_id, "coh-exact-5", exact_pairs, now)
        job = self.repo.finalize_cohort_atomic(self.tenant_id, "coh-exact-5", now)
        self.assertEqual(job.job_type.value, "EVAL_COHORT")
        scored = score_cohort(
            self.repo.list_pairs(self.tenant_id, "coh-exact-5"),
            decision_threshold=0.05,
            min_pairs=4,
            expected_sample_count=5,
        )
        self.assertEqual(scored["distinct_cases"], 5)
        self.assertEqual(scored["valid_pairs"], 2)
        self.assertEqual(scored["excluded_pairs"], 3)
        self.assertEqual(scored["recommendation"], "UNDERPOWERED_SHADOW")

        # 7) Whitespace-padded and blank case_id rejected at model and score_cohort layers
        for bad_case in ("   ", " case-1", "case-1 ", "\tcase-1\n"):
            with self.subTest(bad_case_id=bad_case):
                with self.assertRaises(PydanticValidationError):
                    PairRecordInput(
                        pair_id="p-ws",
                        case_id=bad_case,
                        split="EVAL",
                        split_group="g-ws",
                        branch_order="WITH_FIRST",
                        inputs_equivalent=True,
                        with_advice_correct=True,
                        without_advice_correct=False,
                    )
                raw_dict_pair = {
                    "pair_id": "p-ws-dict",
                    "case_id": bad_case,
                    "split": "EVAL",
                    "split_group": "g-ws",
                    "branch_order": "WITH_FIRST",
                    "inputs_equivalent": True,
                    "with_advice_correct": True,
                    "without_advice_correct": False,
                    "critical_regression": False,
                    "exclusion_reason": None,
                    "extra_reviews": 0,
                    "cost_delta_minor": 0,
                    "latency_delta_ms": 0,
                }
                with self.assertRaises(ValidationError) as ctx_ws:
                    score_cohort([raw_dict_pair], decision_threshold=0.05, min_pairs=1)
                self.assertEqual(ctx_ws.exception.code, "INVALID_PAIR_RECORD")

        # 8) add_pairs checks cohort existence (404) and SEALED status (409 COHORT_SEALED) before batch dupes
        with self.assertRaises(NotFoundError) as ctx_404:
            self.repo.add_pairs(self.tenant_id, "missing-cohort", dup_pairs[:2], now)
        self.assertEqual(ctx_404.exception.code, "COHORT_NOT_FOUND")
        with self.assertRaises(ConflictError) as ctx_sealed:
            self.repo.add_pairs(self.tenant_id, "coh-exact-5", dup_pairs[:2], now)
        self.assertEqual(ctx_sealed.exception.code, "COHORT_SEALED")


if __name__ == "__main__":
    unittest.main()
