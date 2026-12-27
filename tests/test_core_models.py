import math
import unittest
from datetime import UTC, datetime, timedelta, timezone

from pydantic import ValidationError as PydanticValidationError

from memvm.core.canonical import (
    canonical_json,
    format_sqlite_utc,
    format_utc,
    normalize_utc,
    sha256_digest,
    typed_value_key,
)
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    MemVMError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from memvm.core.models import (
    ApplicabilityHeader,
    BranchOrder,
    CohortCreateRequest,
    CohortStatus,
    ConstraintPackage,
    CSMethod,
    EvaluationDecision,
    EvaluationReason,
    EvaluationRequest,
    EvaluationResponse,
    EventEnvelope,
    JobStatus,
    JobType,
    Operator,
    OracleType,
    PairRecordInput,
    PairSplit,
    PawlCertificateRecord,
    PawlDecision,
    PawlDiagnostic,
    PawlExperimentCreateRequest,
    PawlExperimentRecord,
    PawlTrialInput,
    PreconditionClause,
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


class TestCoreModels(unittest.TestCase):
    def test_canonical_json_and_sqlite_timestamp_ordering(self):
        self.assertEqual(canonical_json({"b": None, "a": 1}), '{"a":1,"b":null}')
        self.assertTrue(sha256_digest({"a": 1}).startswith("sha256:"))
        with self.assertRaises(ValueError):
            canonical_json({"x": math.nan})

        t0 = normalize_utc("2026-12-26T12:00:00Z")
        t1 = datetime(2026, 12, 26, 12, 0, 0, 500000, tzinfo=UTC)
        self.assertEqual(format_utc(t0), "2026-12-26T12:00:00Z")
        self.assertEqual(format_utc(t1), "2026-12-26T12:00:00.500000Z")
        # Fixed 6-digit SQLite text preserves chronological order
        self.assertEqual(format_sqlite_utc(t0), "2026-12-26T12:00:00.000000Z")
        self.assertLess(format_sqlite_utc(t0), format_sqlite_utc(t1))

    def test_canonical_additional_edge_cases(self):
        # Non-finite floats rejected recursively (including nested inside lists)
        for bad in (math.nan, math.inf, -math.inf):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                canonical_json({"nested": [1, {"v": bad}]})

        # Offset conversion to UTC and naive datetime rejection
        plus_two = datetime(2026, 12, 26, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
        self.assertEqual(format_utc(plus_two), "2026-12-26T12:00:00Z")
        self.assertEqual(format_sqlite_utc(plus_two), "2026-12-26T12:00:00.000000Z")
        self.assertEqual(len(format_sqlite_utc(plus_two)), 27)
        with self.assertRaises(ValueError):
            normalize_utc("2026-12-26T12:00:00")
        with self.assertRaises(ValueError):
            normalize_utc(datetime(2026, 12, 26, 12, 0, 0))

        # Raw bytes digest vs canonical JSON digest
        raw_digest = sha256_digest(b"hello")
        self.assertEqual(len(raw_digest), len("sha256:") + 64)
        self.assertTrue(raw_digest.startswith("sha256:"))
        self.assertNotEqual(raw_digest, sha256_digest("hello"))

    def test_domain_errors_hierarchy_and_envelopes(self):
        base = MemVMError("CUSTOM_ERR", "Something failed", 418, True)
        self.assertEqual(base.code, "CUSTOM_ERR")
        self.assertEqual(base.message, "Something failed")
        self.assertEqual(base.status_code, 418)
        self.assertTrue(base.security_event)
        self.assertEqual(
            base.to_envelope(),
            {"error": {"code": "CUSTOM_ERR", "message": "Something failed"}},
        )

        cases = [
            (ValidationError, 422),
            (ConflictError, 409),
            (ForbiddenError, 403),
            (NotFoundError, 404),
            (UnauthorizedError, 401),
        ]
        for cls, expected_status in cases:
            with self.subTest(cls=cls.__name__):
                err = cls("SOME_CODE", "Detail text", security_event=True)
                self.assertIsInstance(err, MemVMError)
                self.assertEqual(err.status_code, expected_status)
                self.assertEqual(err.code, "SOME_CODE")
                self.assertEqual(err.message, "Detail text")
                self.assertTrue(err.security_event)

                short_err = cls("ONLY_CODE")
                self.assertEqual(short_err.code, "ONLY_CODE")
                self.assertEqual(short_err.message, "ONLY_CODE")
                self.assertFalse(short_err.security_event)

    def test_strict_64bit_integers_reject_bool_float_string_and_overflow(self):
        for bad in (True, False, 5000.0, 50.5, "5000", 2**63, -1):
            with self.subTest(kind="threshold", bad=bad), self.assertRaises(
                PydanticValidationError
            ):
                SourcePublishRequest.model_validate(
                    {
                        "revision": 1,
                        "threshold_minor": bad,
                        "valid_until": "2030-01-01T00:00:00Z",
                    }
                )
        for bad in (True, False, 7000.0, 70.5, "7000", 2**63, -(2**63) - 1):
            with self.subTest(kind="amount", bad=bad), self.assertRaises(
                PydanticValidationError
            ):
                EvaluationRequest.model_validate(
                    {
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "amount_minor": bad,
                    }
                )
        for bad_rev in (True, 1.0, "1", 0, 2**63):
            with self.subTest(kind="revision", bad=bad_rev), self.assertRaises(
                PydanticValidationError
            ):
                SourcePublishRequest.model_validate(
                    {
                        "revision": bad_rev,
                        "threshold_minor": 5000,
                        "valid_until": "2030-01-01T00:00:00Z",
                    }
                )

        # Boundary signed 64-bit values succeed
        edge_eval_min = EvaluationRequest.model_validate(
            {"tool": "refund.reserve", "currency": "USD", "amount_minor": -(2**63)}
        )
        edge_eval_max = EvaluationRequest.model_validate(
            {"tool": "refund.reserve", "currency": "USD", "amount_minor": 2**63 - 1}
        )
        self.assertEqual(edge_eval_min.amount_minor, -(2**63))
        self.assertEqual(edge_eval_max.amount_minor, 2**63 - 1)

        # JSON-mode strictness rejects 5000.0, true, "5000", 2**63
        for raw_json in (
            '{"revision":1,"threshold_minor":true,"valid_until":"2030-01-01T00:00:00Z"}',
            '{"revision":1,"threshold_minor":5000.0,"valid_until":"2030-01-01T00:00:00Z"}',
            '{"revision":1,"threshold_minor":50.5,"valid_until":"2030-01-01T00:00:00Z"}',
            '{"revision":1,"threshold_minor":"5000","valid_until":"2030-01-01T00:00:00Z"}',
            '{"revision":1,"threshold_minor":9223372036854775808,"valid_until":"2030-01-01T00:00:00Z"}',
        ):
            with self.subTest(raw_json=raw_json), self.assertRaises(PydanticValidationError):
                SourcePublishRequest.model_validate_json(raw_json)

    def test_rule_input_rejects_all_six_invalid_cases_inside_assertion(self):
        base = {
            "source_id": "large-amount",
            "source_revision": 1,
            "tool": "refund.reserve",
            "currency": "USD",
            "operator": "GTE",
            "action": "SUGGEST_REVIEW",
        }
        valid = RuleInput.model_validate(base)
        self.assertEqual(valid.scope_path, "base")

        for field, patch in [
            ("script", {"script": "import os"}),
            ("operator", {"operator": "REGEX"}),
            ("action", {"action": "EXECUTE"}),
            ("scope_path", {"scope_path": "base/tenant:acme"}),
            ("parent", {"parent_rule_id": "p1"}),
            (
                "preconditions",
                {
                    "preconditions": [
                        {
                            "field": "region",
                            "operator": "EQ",
                            "value": "https://example.invalid",
                        }
                    ]
                },
            ),
        ]:
            with self.subTest(field=field), self.assertRaises(PydanticValidationError):
                RuleInput.model_validate({**base, **patch})

        # Additional checks: parent_version without parent_rule_id, >8 preconditions, shell/path injection
        with self.assertRaises(PydanticValidationError):
            RuleInput.model_validate({**base, "parent_version": 1})
        with self.assertRaises(PydanticValidationError):
            RuleInput.model_validate(
                {
                    **base,
                    "preconditions": [
                        {"field": f"k{i}", "operator": "EQ", "value": i} for i in range(9)
                    ],
                }
            )
        for dangerous in ("$(whoami)", "`id`", "/etc/passwd", "../secret", "eval('1')"):
            with self.subTest(dangerous=dangerous), self.assertRaises(PydanticValidationError):
                PreconditionClause(field="note", operator="EQ", value=dangerous)

    def test_typed_precondition_equality_distinguishes_bool_from_int_and_hashes_in_lists(self):
        self.assertNotEqual(typed_value_key(True), typed_value_key(1))
        c_bool = PreconditionClause(field="flag", operator="EQ", value=True)
        c_int = PreconditionClause(field="flag", operator="EQ", value=1)
        self.assertNotEqual(c_bool.canonical_key(), c_int.canonical_key())
        c_in1 = PreconditionClause(field="tier", operator="IN", value=["gold", "vip"])
        c_in2 = PreconditionClause(field="tier", operator="IN", value=["vip", "gold"])
        self.assertEqual(c_in1.canonical_key(), c_in2.canonical_key())
        self.assertIn(c_in1.canonical_key(), {c_in2.canonical_key()})

        # Mixed-type IN list deduplicates while keeping bool != int != str distinct
        c_mix1 = PreconditionClause(field="x", operator="IN", value=[True, 1, "1", True])
        c_mix2 = PreconditionClause(field="x", operator="IN", value=["1", 1, True])
        self.assertEqual(c_mix1.canonical_key(), c_mix2.canonical_key())

        # JSON-mode preserves exact bool vs int types in preconditions and observations
        c_json_bool = PreconditionClause.model_validate_json(
            '{"field":"flag","operator":"EQ","value":true}'
        )
        c_json_int = PreconditionClause.model_validate_json(
            '{"field":"flag","operator":"EQ","value":1}'
        )
        self.assertIs(c_json_bool.value, True)
        self.assertIs(type(c_json_int.value), int)
        self.assertNotEqual(c_json_bool.canonical_key(), c_json_int.canonical_key())
        ev_req = EvaluationRequest.model_validate_json(
            '{"tool":"refund.reserve","currency":"USD","amount_minor":5000,"observation":{"flag":true,"count":1}}'
        )
        self.assertIs(ev_req.observation["flag"], True)
        self.assertIs(type(ev_req.observation["count"]), int)

        # Operator/value shape mismatches and >16 IN items rejected
        with self.assertRaises(PydanticValidationError):
            PreconditionClause(field="x", operator="EQ", value=["a"])
        with self.assertRaises(PydanticValidationError):
            PreconditionClause(field="x", operator="IN", value="a")
        with self.assertRaises(PydanticValidationError):
            PreconditionClause(field="x", operator="IN", value=[])
        with self.assertRaises(PydanticValidationError):
            PreconditionClause(field="x", operator="IN", value=list(range(17)))

    def test_source_metadata_allowlist_forbids_unknown_and_urls(self):
        ok = SourcePublishRequest.model_validate(
            {
                "revision": 1,
                "threshold_minor": 5000,
                "valid_until": "2030-01-01T00:00:00Z",
                "metadata": {
                    "currency": "USD",
                    "clause_ref": "policy.refund.large_amount",
                },
            }
        )
        self.assertEqual(ok.metadata.currency, "USD")
        for bad_meta in (
            {"unknown_key": "x"},
            {"description": "see https://evil.example/script.sh"},
            {"description": "a" * 257},
            {"owner": "ops; rm -rf /"},
        ):
            with self.subTest(meta=bad_meta), self.assertRaises(PydanticValidationError):
                SourcePublishRequest.model_validate(
                    {
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": "2030-01-01T00:00:00Z",
                        "metadata": bad_meta,
                    }
                )

    def test_pawl_models_and_strict_float_checks(self):
        digest = "sha256:" + "a" * 64
        now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)

        exp_req = PawlExperimentCreateRequest(
            experiment_id="exp-1",
            subject_kind="SKILL",
            subject_id="refund-helper",
            subject_revision_digest=digest,
            mode=TrialMode.IPW_WITHHOLDING,
            evaluator_version="v1",
            assignment_policy="bernoulli-0.2",
        )
        self.assertEqual(exp_req.q_min, 0.10)
        self.assertEqual(exp_req.alpha, 0.05)
        self.assertEqual(exp_req.min_samples, 20)
        self.assertFalse(exp_req.authorized)

        exp_rec = PawlExperimentRecord(
            **exp_req.model_dump(),
            tenant_id="acme",
            scale_bound=10.0,
            created_by="rev-1",
            created_at=now,
        )
        self.assertEqual(exp_rec.error_scope, "PER_EXPERIMENT")

        # Valid trial input
        trial = PawlTrialInput(
            trial_id="t-1",
            assignment_seq=1,
            baseline_score=0.5,
            reward=1.0,
            outcome_delay_s=0.0,
        )
        self.assertTrue(trial.eligible)
        self.assertEqual(trial.withholding_prob, 0.0)
        self.assertFalse(trial.withheld)

        # Reject bools, out-of-range, and non-finite floats on PawlTrialInput
        for patch in [
            {"baseline_score": True},
            {"baseline_score": False},
            {"baseline_score": -0.01},
            {"baseline_score": 1.01},
            {"baseline_score": math.nan},
            {"baseline_score": math.inf},
            {"reward": True},
            {"reward": -0.1},
            {"reward": 1.1},
            {"reward": math.nan},
            {"withholding_prob": True},
            {"withholding_prob": 1.5},
            {"outcome_delay_s": True},
            {"outcome_delay_s": -1.0},
            {"outcome_delay_s": math.inf},
            {"assignment_seq": True},
            {"assignment_seq": 0},
        ]:
            with self.subTest(patch=patch):
                base_trial = {
                    "trial_id": "t-bad",
                    "assignment_seq": 1,
                    "baseline_score": 0.5,
                }
                with self.assertRaises(PydanticValidationError):
                    PawlTrialInput.model_validate({**base_trial, **patch})

        # PawlCertificateRecord works without explicit tenant_id
        cert = PawlCertificateRecord(
            certificate_id="c-1",
            experiment_id="exp-1",
            subject_kind="SKILL",
            subject_id="s1",
            subject_revision_digest=digest,
            decision=PawlDecision.PROBATION,
            diagnostic_code=PawlDiagnostic.UNDERPOWERED,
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
            method=CSMethod.WSR_EB,
            retirement_recommended=False,
            issued_at=now,
        )
        self.assertEqual(cert.decision, "PROBATION")
        self.assertIsNone(cert.tenant_id)

    def test_remaining_domain_models_and_enums_contract(self):
        now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        valid_until = datetime(2030, 1, 1, 0, 0, 0, tzinfo=UTC)
        digest = "sha256:" + "b" * 64

        src = SourceRevisionRecord(
            tenant_id="acme",
            source_id="large-amount",
            revision=1,
            threshold_minor=5000,
            valid_until=valid_until,
            metadata=SourceMetadata(currency="USD"),
            payload_digest=digest,
            created_by="pub-1",
            created_at=now,
        )
        self.assertEqual(src.threshold_minor, 5000)

        header = ApplicabilityHeader(
            source_id="large-amount",
            source_revision=1,
            source_digest=digest,
            valid_until=valid_until,
            tool="refund.reserve",
            currency="USD",
        )
        rule = RuleVersionRecord(
            tenant_id="acme",
            rule_id="r-1",
            version=1,
            source_id="large-amount",
            source_revision=1,
            tool="refund.reserve",
            currency="USD",
            operator=Operator.GTE,
            action=RuleAction.SUGGEST_REVIEW,
            applicability=header,
            compiled_digest=digest,
            state=RuleState.SHADOW,
            created_by="pub-1",
            created_at=now,
            updated_at=now,
        )
        self.assertFalse(rule.was_activated)

        t_req = TransitionRequest(
            expected_state=RuleState.SHADOW,
            target_state=RuleState.ACTIVE,
            review_id="rev-1",
        )
        t_rec = TransitionRecord(
            tenant_id="acme",
            rule_id="r-1",
            version=1,
            transition_id="tr-1",
            from_state=t_req.expected_state,
            to_state=t_req.target_state,
            review_id="rev-1",
            reviewer_id="rev-user",
            request_digest=digest,
            created_at=now,
        )
        self.assertEqual(t_rec.to_state, "ACTIVE")

        eval_resp = EvaluationResponse(
            decision=EvaluationDecision.SUGGEST_REVIEW,
            reason=EvaluationReason.MATCH,
            rule_id="r-1",
            rule_version=1,
            source_id="large-amount",
            source_revision=1,
            source_valid_until=valid_until,
            threshold_minor=5000,
            scope_path="base",
            drift_probe_triggered=False,
            evaluated_at=now,
        )
        self.assertEqual(eval_resp.source_valid_until, valid_until)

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
        self.assertEqual(ev.v, 1)
        with self.assertRaises(PydanticValidationError):
            EventEnvelope.model_validate({**ev.model_dump(), "v": True})

        cohort = CohortCreateRequest(
            cohort_id="coh-1",
            rule_id="r-1",
            candidate_version=1,
            use_case="refunds",
            model_revision="m1",
            tool_set=["refund.reserve"],
            source_id="large-amount",
            source_revision=1,
            target_population="all",
        )
        self.assertEqual(cohort.cohort_id, "coh-1")
        self.assertEqual(CohortStatus.FROZEN, "FROZEN")

        pair = PairRecordInput(
            pair_id="p-1",
            case_id="c-1",
            split=PairSplit.EVAL,
            split_group="grp-1",
            branch_order=BranchOrder.WITH_FIRST,
            inputs_equivalent=True,
            with_advice_correct=True,
            without_advice_correct=False,
            oracle_type=OracleType.FIXED_EXPECTED,
        )
        self.assertFalse(pair.critical_regression)

        trace = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-1",
            run_id="run-1",
            tool="orders.read",
            occurred_at=now,
        )
        self.assertEqual(trace.retrieval_mode, RetrievalMode.UNKNOWN)

        pkg = ConstraintPackage(
            tenant_id="acme",
            rule_id="r-1",
            rule_version=1,
            source_id="large-amount",
            source_revision=1,
            source_digest=digest,
            valid_until=valid_until,
            tool="refund.reserve",
            currency="USD",
            operator=Operator.GTE,
            threshold_minor=5000,
            scope_path="base",
            review_id="rev-1",
            reviewer_id="rev-user",
            exported_at=now,
            package_digest=digest,
        )
        self.assertEqual(pkg.package_version, "1")
        self.assertEqual(pkg.mode, "TIGHTEN_ONLY")

        rej = SecurityRejectionRecord(
            rejection_id="rej-1",
            auth_tenant_id="acme",
            auth_subject="sub-1",
            reason_code="TENANT_MISMATCH",
            endpoint="/v1/evaluations",
            occurred_at=now,
        )
        self.assertEqual(rej.sanitized_context, {})

        job = WorkerJobRecord(
            job_id="job-1",
            tenant_id="acme",
            job_type=JobType.EVAL_COHORT,
            status=JobStatus.PENDING,
            available_at=now,
            created_at=now,
            updated_at=now,
        )
        self.assertEqual(job.max_attempts, 10)

    def test_validation_regexes_reject_trailing_newlines(self):
        digest = "sha256:" + "a" * 64
        # Direct exported regex .match() checks
        from memvm.core.models import (
            CURRENCY_RE,
            IDENTIFIER_RE,
            PRECONDITION_FIELD_RE,
            SCOPE_PATH_RE,
            SHA256_DIGEST_RE,
            TOOL_NAME_RE,
        )

        for regex, sample in [
            (SCOPE_PATH_RE, "base\n"),
            (SCOPE_PATH_RE, "base/tool:refund.reserve/workflow:wf1/tenant:acme\n"),
            (TOOL_NAME_RE, "refund.reserve\n"),
            (CURRENCY_RE, "USD\n"),
            (SHA256_DIGEST_RE, digest + "\n"),
            (PRECONDITION_FIELD_RE, "region\n"),
            (IDENTIFIER_RE, "src-1\n"),
        ]:
            with self.subTest(regex=regex.pattern, sample=sample):
                self.assertIsNone(regex.match(sample))

        # Model-level rejections for trailing newlines
        for bad_eval in [
            {"tool": "refund.reserve\n", "currency": "USD", "amount_minor": 100},
            {"tool": "refund.reserve", "currency": "USD\n", "amount_minor": 100},
            {
                "tool": "refund.reserve",
                "currency": "USD",
                "scope_path": "base\n",
                "amount_minor": 100,
            },
            {
                "tool": "refund.reserve",
                "currency": "USD",
                "tool_schema_digest": digest + "\n",
                "amount_minor": 100,
            },
        ]:
            with self.subTest(bad_eval=bad_eval), self.assertRaises(PydanticValidationError):
                EvaluationRequest.model_validate(bad_eval)

        with self.assertRaises(PydanticValidationError):
            RuleInput.model_validate(
                {
                    "source_id": "src-1\n",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                }
            )
        with self.assertRaises(PydanticValidationError):
            PreconditionClause(field="region\n", operator="EQ", value="EU")

    def test_utc_datetime_rejects_numeric_epoch_strings_and_preserves_schema(self):
        for bad_ts in (
            "1700000000",
            "1700000000.5",
            "2026-12-26",
            "2026-12-26T12:00:00",
            1700000000,
            1700000000.5,
            True,
            False,
        ):
            with self.subTest(bad_ts=bad_ts), self.assertRaises(PydanticValidationError):
                SourcePublishRequest.model_validate(
                    {
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": bad_ts,
                    }
                )

        schema = SourcePublishRequest.model_json_schema()
        self.assertEqual(
            schema["properties"]["valid_until"],
            {"format": "date-time", "title": "Valid Until", "type": "string"},
        )

    def test_safe_text_rejects_zero_arg_lambda_and_subprocess_calls(self):
        for dangerous in (
            "lambda: 1",
            "lambda X: X + 1",
            "lambda *args: 1",
            "subprocess.run(['id'])",
            "subprocess.check_output('id')",
            "subprocess.Popen(['sh'])",
            "import os",
            "import sys",
            "from os import system",
            "eval('1')",
            "exec('x=1')",
            "PowerShell -Command Get-Date",
            "CMD.EXE /c dir",
        ):
            with self.subTest(dangerous=dangerous):
                with self.assertRaises(PydanticValidationError):
                    PreconditionClause(field="note", operator="EQ", value=dangerous)
                with self.assertRaises(PydanticValidationError):
                    SourceMetadata(description=dangerous)

    def test_safe_text_accepts_benign_english_metadata_descriptions(self):
        for benign in (
            "Import tax threshold for EU orders",
            "Order from US import desk",
            "Refund policy for EU import duties",
            "Escalation threshold from UK export desk",
        ):
            with self.subTest(benign=benign):
                meta = SourceMetadata(description=benign)
                self.assertEqual(meta.description, benign)

    def test_int32_and_outcome_delay_bounds_match_postgres_schema(self):
        with self.assertRaises(PydanticValidationError):
            CohortCreateRequest(
                cohort_id="c-over",
                rule_id="r-1",
                candidate_version=1,
                use_case="uc",
                model_revision="m1",
                tool_set=["refund.reserve"],
                source_id="src-1",
                source_revision=1,
                target_population="all",
                sample_count=5_000_000_000,
                min_pairs=20,
            )
        with self.assertRaises(PydanticValidationError):
            CohortCreateRequest(
                cohort_id="c-over-min",
                rule_id="r-1",
                candidate_version=1,
                use_case="uc",
                model_revision="m1",
                tool_set=["refund.reserve"],
                source_id="src-1",
                source_revision=1,
                target_population="all",
                sample_count=100,
                min_pairs=2_147_483_648,
            )
        with self.assertRaises(PydanticValidationError):
            PawlExperimentCreateRequest(
                experiment_id="exp-over",
                subject_kind="RULE",
                subject_id="r-1:v1",
                subject_revision_digest="sha256:" + "a" * 64,
                mode="PAIRED",
                evaluator_version="v1",
                assignment_policy="all",
                min_samples=2_147_483_648,
            )
        # 64-bit resolved_prefix_seq stays allowed while 32-bit counters reject > INT32_MAX
        ok_cert = PawlCertificateRecord(
            certificate_id="cert-int32",
            experiment_id="exp-1",
            subject_kind="RULE",
            subject_id="r-1:v1",
            subject_revision_digest="sha256:" + "a" * 64,
            decision="PROBATION",
            sample_count=2_147_483_647,
            resolved_prefix_seq=5_000_000_000,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            alpha=0.05,
            method="WSR_EB",
            issued_at="2026-01-01T00:00:00Z",
        )
        self.assertEqual(ok_cert.resolved_prefix_seq, 5_000_000_000)
        for counter_field in (
            "sample_count",
            "pending_count",
            "unresolved_gaps",
            "ineligible_count",
            "critical_regressions",
        ):
            with self.subTest(counter_field=counter_field), self.assertRaises(
                PydanticValidationError
            ):
                PawlCertificateRecord.model_validate(
                    {
                        **ok_cert.model_dump(mode="python"),
                        counter_field: 2_147_483_648,
                    }
                )

        with self.assertRaises(PydanticValidationError):
            WorkerJobRecord(
                job_id="j-1",
                tenant_id="acme",
                job_type="DRIFT_PROBE",
                status="PENDING",
                max_attempts=2_147_483_648,
                available_at="2026-01-01T00:00:00Z",
                created_at="2026-01-01T00:00:00Z",
                updated_at="2026-01-01T00:00:00Z",
            )

        # outcome_delay_s capped at 10 years (315_360_000s)
        valid_trial = PawlTrialInput(
            trial_id="t-ok",
            assignment_seq=1,
            baseline_score=0.5,
            outcome_delay_s=315_360_000.0,
        )
        self.assertEqual(valid_trial.outcome_delay_s, 315_360_000.0)
        for bad_delay in (315_360_001.0, 1e20):
            with self.subTest(bad_delay=bad_delay), self.assertRaises(PydanticValidationError):
                PawlTrialInput(
                    trial_id="t-bad",
                    assignment_seq=1,
                    baseline_score=0.5,
                    outcome_delay_s=bad_delay,
                )


if __name__ == "__main__":
    unittest.main()
