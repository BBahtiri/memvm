"""Comprehensive tests for the 19-route FastAPI /v1 service, error auditing, and OpenAPI 3.1.1 contract."""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from memvm.api.app import create_app
from memvm.auth.principal import HMACJWTVerifier, LocalHeaderVerifier, mint_hmac_jwt
from memvm.core.guard_export import verify_constraint_package
from memvm.core.models import (
    ConstraintPackage,
    CSMethod,
    PawlCertificateRecord,
    PawlDecision,
    PawlDiagnostic,
)
from memvm.observability.metrics import FORBIDDEN_METRIC_LABELS, MetricsRegistry
from memvm.storage.protocol import FakeClock
from memvm.storage.sqlite import SQLiteRepository
from tests.asgi_client import ASGITestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
OPENAPI_CONTRACT_PATH = REPO_ROOT / "contracts" / "memvm-openapi-v0.1.json"


class TestApiV1(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        self.clock = FakeClock(self.now)
        self.repo = SQLiteRepository(":memory:")
        self.repo.apply_migrations()
        self.jwt_secret = "memvm-api-v1-test-jwt-secret"
        self.issuer = "https://auth.memvm.example"
        self.audience = "memvm-api-v1"
        self.guard_signing_key = "memvm-epoch-hmac-signing-key"
        self.verifier = HMACJWTVerifier(
            secret=self.jwt_secret,
            issuer=self.issuer,
            audience=self.audience,
            clock=self.clock,
        )
        self.metrics = MetricsRegistry()
        self.app = create_app(
            repo=self.repo,
            auth_verifier=self.verifier,
            clock=self.clock,
            metrics=self.metrics,
            guard_signing_key=self.guard_signing_key,
            entropy_threshold=1.5,
            enforce_pawl_retirement_gate=False,
        )
        self.client = ASGITestClient(self.app)

    def tearDown(self) -> None:
        self.client.close()
        self.repo.close()

    def _auth(
        self,
        *,
        tenant_id: str = "acme",
        subject: str = "user-1",
        roles: list[str] | tuple[str, ...] = ("publisher",),
        producer: str | None = None,
        extra_headers: dict[str, str] | None = None,
        exp_offset_s: int = 3600,
    ) -> dict[str, str]:
        token = mint_hmac_jwt(
            self.jwt_secret,
            tenant_id=tenant_id,
            subject=subject,
            roles=list(roles),
            exp=self.clock.now() + timedelta(seconds=exp_offset_s),
            issuer=self.issuer,
            audience=self.audience,
            producer=producer,
        )
        headers = {"Authorization": f"Bearer {token}"}
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _assert_error_envelope(
        self,
        resp: Any,
        *,
        status_code: int,
        code: str | None = None,
    ) -> dict[str, str]:
        self.assertEqual(resp.status_code, status_code, resp.text)
        body = resp.json()
        self.assertEqual(set(body.keys()), {"error"})
        err = body["error"]
        self.assertEqual(set(err.keys()), {"code", "message"})
        self.assertIsInstance(err["code"], str)
        self.assertTrue(err["code"])
        self.assertIsInstance(err["message"], str)
        self.assertTrue(err["message"])
        if code is not None:
            self.assertEqual(err["code"], code)
        return err

    # ------------------------------------------------------------------
    # 1. Full 19-route lifecycle
    # ------------------------------------------------------------------

    def test_complete_19_route_lifecycle(self) -> None:
        pub = self._auth(subject="pub-alice", roles=["publisher"])
        rev = self._auth(subject="rev-bob", roles=["reviewer"])
        host = self._auth(subject="host-svc", roles=["host"])
        aud = self._auth(subject="aud-carol", roles=["auditor"])
        ev_prod = self._auth(
            subject="evt-case-adapter",
            roles=["event_producer"],
            producer="case_adapter",
        )
        other_tenant_aud = self._auth(
            tenant_id="globex", subject="globex-aud", roles=["auditor"]
        )

        # 18. GET /healthz (unauthenticated)
        hz = self.client.get("/healthz")
        self.assertEqual(hz.status_code, 200)
        self.assertEqual(hz.json(), {"status": "ok"})

        # 1. PUT /v1/sources/{source_id} (201 created, 200 idempotent)
        source_payload = {
            "revision": 1,
            "threshold_minor": 5000,
            "valid_until": "2026-12-26T14:00:00Z",
            "metadata": {"currency": "USD", "clause_ref": "POL-42"},
        }
        r_src1 = self.client.put("/v1/sources/large-refund", json=source_payload, headers=pub)
        self.assertEqual(r_src1.status_code, 201, r_src1.text)
        src1_body = r_src1.json()
        self.assertTrue(src1_body["created"])
        self.assertEqual(src1_body["source_id"], "large-refund")
        self.assertEqual(src1_body["current_revision"], 1)
        self.assertEqual(src1_body["revision"]["threshold_minor"], 5000)
        self.assertEqual(src1_body["quarantined_rules"], [])

        r_src1_replay = self.client.put(
            "/v1/sources/large-refund", json=source_payload, headers=pub
        )
        self.assertEqual(r_src1_replay.status_code, 200, r_src1_replay.text)
        self.assertFalse(r_src1_replay.json()["created"])
        self.assertEqual(r_src1_replay.json()["quarantined_rules"], [])

        # 2. GET /v1/sources/{source_id} (allowed roles + cross-tenant 404)
        for hdrs in (pub, rev, host, aud):
            r_get = self.client.get("/v1/sources/large-refund", headers=hdrs)
            self.assertEqual(r_get.status_code, 200)
            self.assertEqual(r_get.json()["current_revision"], 1)
            self.assertEqual(r_get.json()["revision"]["threshold_minor"], 5000)
        r_foreign_src = self.client.get("/v1/sources/large-refund", headers=other_tenant_aud)
        self._assert_error_envelope(r_foreign_src, status_code=404, code="SOURCE_NOT_FOUND")

        # 3. PUT /v1/rules/{rule_id}/versions/{version} (201 created, 200 idempotent)
        rule_payload = {
            "source_id": "large-refund",
            "source_revision": 1,
            "tool": "refund.reserve",
            "currency": "USD",
            "operator": "GTE",
            "action": "SUGGEST_REVIEW",
            "scope_path": "base/tool:refund.reserve",
            "preconditions": [
                {"field": "channel", "operator": "IN", "value": ["web", "api"]},
            ],
        }
        r_rule = self.client.put("/v1/rules/r-refund/versions/1", json=rule_payload, headers=pub)
        self.assertEqual(r_rule.status_code, 201, r_rule.text)
        rule_body = r_rule.json()
        self.assertEqual(rule_body["state"], "SHADOW")
        self.assertFalse(rule_body["was_activated"])
        self.assertEqual(rule_body["applicability"]["source_revision"], 1)
        rule_digest = rule_body["compiled_digest"]

        r_rule_replay = self.client.put(
            "/v1/rules/r-refund/versions/1", json=rule_payload, headers=pub
        )
        self.assertEqual(r_rule_replay.status_code, 200)
        self.assertEqual(r_rule_replay.json()["compiled_digest"], rule_digest)

        # 4. GET /v1/rules/{rule_id}/versions/{version}
        r_rule_get = self.client.get("/v1/rules/r-refund/versions/1", headers=aud)
        self.assertEqual(r_rule_get.status_code, 200)
        self.assertEqual(r_rule_get.json()["state"], "SHADOW")
        self.assertEqual(r_rule_get.json()["transitions"], [])
        self._assert_error_envelope(
            self.client.get("/v1/rules/r-refund/versions/1", headers=other_tenant_aud),
            status_code=404,
            code="RULE_NOT_FOUND",
        )

        # 5. PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}
        # Self-approval rejected with 403 and EXACTLY ONE audit row
        self_rev = self._auth(subject="pub-alice", roles=["reviewer"])
        r_self = self.client.put(
            "/v1/rules/r-refund/versions/1/transitions/tx-self",
            json={
                "expected_state": "SHADOW",
                "target_state": "ACTIVE",
                "review_id": "rev-self",
            },
            headers=self_rev,
        )
        self._assert_error_envelope(r_self, status_code=403, code="SELF_APPROVAL_FORBIDDEN")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 1)

        # Independent reviewer promotes SHADOW -> ACTIVE
        tx_payload = {
            "expected_state": "SHADOW",
            "target_state": "ACTIVE",
            "review_id": "rev-001",
            "reason": "Passed fixed cohort evaluation",
        }
        r_tx = self.client.put(
            "/v1/rules/r-refund/versions/1/transitions/tx-promote-1",
            json=tx_payload,
            headers=rev,
        )
        self.assertEqual(r_tx.status_code, 200, r_tx.text)
        tx_body = r_tx.json()
        self.assertTrue(tx_body["created"])
        self.assertEqual(tx_body["rule"]["state"], "ACTIVE")
        self.assertTrue(tx_body["rule"]["was_activated"])
        self.assertEqual(tx_body["transition"]["review_id"], "rev-001")

        # Idempotent transition replay
        r_tx_replay = self.client.put(
            "/v1/rules/r-refund/versions/1/transitions/tx-promote-1",
            json=tx_payload,
            headers=rev,
        )
        self.assertEqual(r_tx_replay.status_code, 200)
        self.assertFalse(r_tx_replay.json()["created"])

        # Verify GET rule now exposes transition history
        r_rule_after = self.client.get("/v1/rules/r-refund/versions/1", headers=host)
        self.assertEqual(r_rule_after.status_code, 200)
        self.assertEqual(r_rule_after.json()["state"], "ACTIVE")
        self.assertEqual(len(r_rule_after.json()["transitions"]), 1)

        # 6. POST /v1/evaluations
        self.clock.advance(10)
        r_eval_match = self.client.post(
            "/v1/evaluations",
            json={
                "rule_id": "r-refund",
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 7000,
                "scope_path": "base/tool:refund.reserve/workflow:ord-7",
                "observation": {"channel": "web"},
            },
            headers=host,
        )
        self.assertEqual(r_eval_match.status_code, 200, r_eval_match.text)
        eval_body = r_eval_match.json()
        self.assertEqual(eval_body["decision"], "SUGGEST_REVIEW")
        self.assertEqual(eval_body["reason"], "MATCH")
        self.assertEqual(eval_body["threshold_minor"], 5000)
        self.assertEqual(eval_body["source_valid_until"], "2026-12-26T14:00:00Z")

        r_eval_below = self.client.post(
            "/v1/evaluations",
            json={
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 4999,
                "scope_path": "base/tool:refund.reserve",
                "observation": {"channel": "api"},
            },
            headers=host,
        )
        self.assertEqual(r_eval_below.status_code, 200)
        self.assertEqual(r_eval_below.json()["decision"], "NO_ADVICE")
        self.assertEqual(r_eval_below.json()["reason"], "BELOW")

        # 8. GET /v1/rules/{rule_id}/versions/{version}/constraint-package
        r_pkg = self.client.get(
            "/v1/rules/r-refund/versions/1/constraint-package", headers=host
        )
        self.assertEqual(r_pkg.status_code, 200, r_pkg.text)
        pkg = ConstraintPackage.model_validate(r_pkg.json())
        self.assertEqual(pkg.mode, "TIGHTEN_ONLY")
        self.assertEqual(pkg.review_id, "rev-001")
        self.assertEqual(pkg.reviewer_id, "rev-bob")
        self.assertTrue(verify_constraint_package(pkg, signing_key=self.guard_signing_key))

        # 7. POST /v1/events (202 ACCEPTED, 200 DUPLICATE, out-of-order seq=3,1,2)
        for seq, eid in ((3, "evt-3"), (1, "evt-1"), (2, "evt-2")):
            ev = {
                "v": 1,
                "tenant_id": "acme",
                "producer": "case_adapter",
                "stream_id": "case-9",
                "seq": seq,
                "event_id": eid,
                "run_id": "run-1",
                "occurred_at": "2026-12-26T12:00:10Z",
                "type": "tool.observed",
                "data": {"tool": "refund.reserve", "amount_minor": 7000},
            }
            r_ev = self.client.post("/v1/events", json=ev, headers=ev_prod)
            self.assertEqual(r_ev.status_code, 202, r_ev.text)
            self.assertEqual(r_ev.json(), {"status": "ACCEPTED", "event_id": eid})

        # Duplicate replay -> 200 DUPLICATE
        ev_dup = {
            "v": 1,
            "tenant_id": "acme",
            "producer": "case_adapter",
            "stream_id": "case-9",
            "seq": 2,
            "event_id": "evt-2",
            "run_id": "run-1",
            "occurred_at": "2026-12-26T12:00:10Z",
            "type": "tool.observed",
            "data": {"tool": "refund.reserve", "amount_minor": 7000},
        }
        r_ev_dup = self.client.post("/v1/events", json=ev_dup, headers=ev_prod)
        self.assertEqual(r_ev_dup.status_code, 200, r_ev_dup.text)
        self.assertEqual(r_ev_dup.json(), {"status": "DUPLICATE", "event_id": "evt-2"})

        # 9. POST /v1/cohorts
        cohort_payload = {
            "cohort_id": "coh-1",
            "rule_id": "r-refund",
            "candidate_version": 1,
            "use_case": "ord-7-refund-review",
            "model_revision": "gpt-test-1",
            "tool_set": ["refund.reserve"],
            "source_id": "large-refund",
            "source_revision": 1,
            "target_population": "us-refunds",
            "sample_count": 2,
            "decision_threshold": 0.05,
            "min_pairs": 2,
        }
        r_coh = self.client.post("/v1/cohorts", json=cohort_payload, headers=rev)
        self.assertEqual(r_coh.status_code, 201, r_coh.text)
        self.assertEqual(r_coh.json()["status"], "FROZEN")

        # 10. POST /v1/cohorts/{cohort_id}/pairs (with critical regression on ACTIVE rule -> increments metric!)
        pairs_payload = {
            "pairs": [
                {
                    "pair_id": "p-1",
                    "case_id": "case-1",
                    "split": "EVAL",
                    "split_group": "grp-1",
                    "branch_order": "WITH_FIRST",
                    "inputs_equivalent": True,
                    "with_advice_correct": True,
                    "without_advice_correct": False,
                    "critical_regression": False,
                    "oracle_type": "FIXED_EXPECTED",
                },
                {
                    "pair_id": "p-2",
                    "case_id": "case-2",
                    "split": "HOLDOUT",
                    "split_group": "grp-2",
                    "branch_order": "WITHOUT_FIRST",
                    "inputs_equivalent": True,
                    "with_advice_correct": False,
                    "without_advice_correct": True,
                    "critical_regression": True,
                    "oracle_type": "VERIFIED_STATE",
                },
            ]
        }
        r_pairs = self.client.post("/v1/cohorts/coh-1/pairs", json=pairs_payload, headers=rev)
        self.assertEqual(r_pairs.status_code, 200, r_pairs.text)
        self.assertEqual(r_pairs.json(), {"cohort_id": "coh-1", "added": 2})

        # 11. POST /v1/cohorts/{cohort_id}/finalize -> 202 {"job_id", "cohort_id", "status": "SEALED"}
        r_fin = self.client.post("/v1/cohorts/coh-1/finalize", headers=rev)
        self.assertEqual(r_fin.status_code, 202, r_fin.text)
        fin_body = r_fin.json()
        self.assertEqual(set(fin_body.keys()), {"job_id", "cohort_id", "status"})
        self.assertEqual(fin_body["cohort_id"], "coh-1")
        self.assertEqual(fin_body["status"], "SEALED")
        self.assertIsNotNone(self.repo.get_job("acme", fin_body["job_id"]))

        # Appending pairs after seal -> 409 COHORT_SEALED
        r_pairs_sealed = self.client.post(
            "/v1/cohorts/coh-1/pairs",
            json={"pairs": [pairs_payload["pairs"][0] | {"pair_id": "p-3"}]},
            headers=rev,
        )
        self._assert_error_envelope(r_pairs_sealed, status_code=409, code="COHORT_SEALED")

        # 12. GET /v1/cohorts/{cohort_id}
        r_coh_get = self.client.get("/v1/cohorts/coh-1", headers=aud)
        self.assertEqual(r_coh_get.status_code, 200)
        self.assertEqual(r_coh_get.json()["status"], "SEALED")
        self._assert_error_envelope(
            self.client.get("/v1/cohorts/coh-1", headers=other_tenant_aud),
            status_code=404,
            code="COHORT_NOT_FOUND",
        )

        # 13. POST /v1/pawl/experiments
        exp_payload = {
            "experiment_id": "exp-1",
            "subject_kind": "RULE",
            "subject_id": "r-refund:v1",
            "subject_revision_digest": rule_digest,
            "mode": "PAIRED",
            "evaluator_version": "eval-v1",
            "assignment_policy": "paired-sequential",
            "q_min": 0.10,
            "alpha": 0.05,
            "min_samples": 20,
            "authorized": True,
        }
        r_exp = self.client.post("/v1/pawl/experiments", json=exp_payload, headers=rev)
        self.assertEqual(r_exp.status_code, 201, r_exp.text)
        self.assertEqual(r_exp.json()["scale_bound"], 1.0)

        # 14. POST /v1/pawl/experiments/{experiment_id}/trials (assignment 201 -> outcome 200 + enqueue_check)
        r_assign = self.client.post(
            "/v1/pawl/experiments/exp-1/trials",
            json={
                "trial_id": "t-1",
                "assignment_seq": 1,
                "eligible": True,
                "withholding_prob": 0.0,
                "withheld": False,
                "baseline_score": 0.5,
            },
            headers=rev,
        )
        self.assertEqual(r_assign.status_code, 201, r_assign.text)
        self.assertFalse(r_assign.json()["outcome_recorded"])
        self.assertIsNone(r_assign.json()["check_job_id"])

        r_outcome = self.client.post(
            "/v1/pawl/experiments/exp-1/trials",
            json={
                "trial_id": "t-1",
                "assignment_seq": 1,
                "eligible": True,
                "withholding_prob": 0.0,
                "withheld": False,
                "baseline_score": 0.5,
                "reward": 1.0,
                "outcome_delay_s": 5.0,
            },
            headers=rev,
            params={"enqueue_check": True},
        )
        self.assertEqual(r_outcome.status_code, 200, r_outcome.text)
        out_body = r_outcome.json()
        self.assertTrue(out_body["outcome_recorded"])
        self.assertEqual(out_body["reward"], 1.0)
        self.assertIsNotNone(out_body["check_job_id"])
        check_job = self.repo.get_job("acme", out_body["check_job_id"])
        self.assertIsNotNone(check_job)
        self.assertEqual(check_job.job_type.value, "PAWL_CHECK")

        # 15. GET /v1/pawl/certificates/{subject_kind}/{subject_id}
        cert = PawlCertificateRecord(
            tenant_id="acme",
            certificate_id="pawl-cert-1",
            experiment_id="exp-1",
            subject_kind="RULE",
            subject_id="r-refund:v1",
            subject_revision_digest=rule_digest,
            decision=PawlDecision.PROBATION,
            diagnostic_code=PawlDiagnostic.UNDERPOWERED,
            sample_count=1,
            resolved_prefix_seq=1,
            pending_count=0,
            unresolved_gaps=0,
            ineligible_count=0,
            critical_regressions=0,
            mean_lift=0.5,
            lcb=-1.0,
            ucb=1.0,
            alpha=0.05,
            method=CSMethod.WSR_EB,
            retirement_recommended=False,
            issued_at=self.clock.now(),
        )
        self.repo.save_pawl_certificate("acme", cert)
        r_certs = self.client.get("/v1/pawl/certificates/RULE/r-refund:v1", headers=host)
        self.assertEqual(r_certs.status_code, 200, r_certs.text)
        self.assertEqual(len(r_certs.json()["items"]), 1)
        self.assertEqual(r_certs.json()["items"][0]["certificate_id"], "pawl-cert-1")

        # 16. POST /v1/jobs/drift-probe -> 202 {"job_id", "job_type": "DRIFT_PROBE", "status": "PENDING"}
        r_dp = self.client.post("/v1/jobs/drift-probe", headers=rev)
        self.assertEqual(r_dp.status_code, 202, r_dp.text)
        dp_body = r_dp.json()
        self.assertEqual(set(dp_body.keys()), {"job_id", "job_type", "status"})
        self.assertEqual(dp_body["job_type"], "DRIFT_PROBE")
        self.assertEqual(dp_body["status"], "PENDING")
        dp_job = self.repo.get_job("acme", dp_body["job_id"])
        self.assertIsNotNone(dp_job)
        self.assertEqual(dp_job.job_type.value, "DRIFT_PROBE")

        # 17. GET /v1/security/rejections (auditor only, tenant-isolated)
        r_rej = self.client.get("/v1/security/rejections", headers=aud)
        self.assertEqual(r_rej.status_code, 200, r_rej.text)
        rej_items = r_rej.json()["items"]
        self.assertEqual(len(rej_items), 1)
        self.assertEqual(rej_items[0]["reason_code"], "SELF_APPROVAL_FORBIDDEN")

        r_rej_other = self.client.get("/v1/security/rejections", headers=other_tenant_aud)
        self.assertEqual(r_rej_other.status_code, 200)
        self.assertEqual(r_rej_other.json()["items"], [])

        # 19. GET /metrics (unauthenticated, Prometheus text, safe labels only)
        r_met = self.client.get("/metrics")
        self.assertEqual(r_met.status_code, 200)
        self.assertEqual(
            r_met.headers["content-type"],
            "text/plain; version=0.0.4; charset=utf-8",
        )
        metrics_text = r_met.text
        self.assertIn(
            'memvm_evaluations_total{decision="SUGGEST_REVIEW",reason="MATCH"} 1',
            metrics_text,
        )
        self.assertIn(
            'memvm_evaluations_total{decision="NO_ADVICE",reason="BELOW"} 1',
            metrics_text,
        )
        self.assertIn("memvm_evaluation_duration_ms_count 2", metrics_text)
        self.assertIn("memvm_source_age_seconds_count 2", metrics_text)
        self.assertIn("memvm_shadow_regressions_total 1", metrics_text)
        for forbidden in FORBIDDEN_METRIC_LABELS:
            self.assertNotIn(f"{forbidden}=", metrics_text)

    # ------------------------------------------------------------------
    # 2. HTTP strict 64-bit integer rejection with ZERO DB mutation
    # ------------------------------------------------------------------

    def test_http_strict_int_rejections_sources_and_evaluations_zero_mutation(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])
        host = self._auth(subject="host-1", roles=["host"])

        bad_json_literals = [
            "true",
            "false",
            "5000.0",
            "50.5",
            '"5000"',
            str(2**63),
            str(-(2**63) - 1),
        ]

        for raw_val in bad_json_literals:
            with self.subTest(endpoint="PUT /v1/sources/s1", threshold_minor=raw_val):
                raw_body = (
                    f'{{"revision": 1, "threshold_minor": {raw_val}, '
                    f'"valid_until": "2030-01-01T00:00:00Z"}}'
                )
                resp = self.client.put("/v1/sources/s1", content=raw_body, headers=pub)
                self._assert_error_envelope(resp, status_code=422, code="VALIDATION_ERROR")
                # ZERO DB mutation!
                self.assertIsNone(self.repo.get_source("acme", "s1"))

            with self.subTest(endpoint="POST /v1/evaluations", amount_minor=raw_val):
                raw_body = (
                    f'{{"tool": "refund.reserve", "currency": "USD", '
                    f'"amount_minor": {raw_val}}}'
                )
                resp = self.client.post("/v1/evaluations", content=raw_body, headers=host)
                self._assert_error_envelope(resp, status_code=422, code="VALIDATION_ERROR")

        # Also verify invalid revision literals on PUT /v1/sources/s1
        for raw_rev in ("true", "1.0", '"1"', "0", str(2**63)):
            with self.subTest(endpoint="PUT /v1/sources/s1", revision=raw_rev):
                raw_body = (
                    f'{{"revision": {raw_rev}, "threshold_minor": 5000, '
                    f'"valid_until": "2030-01-01T00:00:00Z"}}'
                )
                resp = self.client.put("/v1/sources/s1", content=raw_body, headers=pub)
                self._assert_error_envelope(resp, status_code=422, code="VALIDATION_ERROR")
                self.assertIsNone(self.repo.get_source("acme", "s1"))

        # Verify strict positive path version on PUT /v1/rules/.../versions/{version}
        for bad_ver in ("0", "-1", "1.0", "true", str(2**63)):
            with self.subTest(bad_version=bad_ver):
                resp = self.client.put(
                    f"/v1/rules/r1/versions/{bad_ver}",
                    json={
                        "source_id": "s1",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                    },
                    headers=pub,
                )
                self._assert_error_envelope(resp, status_code=422, code="INVALID_RULE_INPUT")

    # ------------------------------------------------------------------
    # 3. HTTP nested mixed-case secret rejection on POST /v1/events
    # ------------------------------------------------------------------

    def test_http_nested_secret_rejection_no_echo_zero_rows(self) -> None:
        ev_prod = self._auth(
            subject="evt-svc", roles=["event_producer"], producer="case_adapter"
        )
        secret_marker = "synthetic-marker"
        payload = {
            "v": 1,
            "tenant_id": "acme",
            "producer": "case_adapter",
            "stream_id": "case-9",
            "seq": 1,
            "event_id": "evt-secret-1",
            "run_id": "run-secret-1",
            "occurred_at": "2026-12-26T12:00:00Z",
            "type": "tool.observed",
            "data": {
                "tool": "orders.read",
                "debug": [{"headers": {"Authorization": secret_marker}}],
            },
        }
        resp = self.client.post("/v1/events", json=payload, headers=ev_prod)
        self._assert_error_envelope(resp, status_code=422, code="DISALLOWED_DATA_FIELD")
        self.assertNotIn(secret_marker, resp.text)

        # Confirm zero persisted inbox or raw trace rows
        self.assertEqual(self.repo.search_raw_traces("acme"), [])
        inbox_count = self.repo._conn.execute("SELECT COUNT(*) FROM event_inbox").fetchone()[0]
        self.assertEqual(inbox_count, 0)

    # ------------------------------------------------------------------
    # 4. Rollback-surviving security rejection auditing & Ruling 5 single-audit
    # ------------------------------------------------------------------

    def test_executable_rule_422_x_tenant_id_403_and_ruling5_single_audit(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])
        rev = self._auth(subject="rev-1", roles=["reviewer"])
        host = self._auth(subject="host-1", roles=["host"])
        aud = self._auth(subject="aud-1", roles=["auditor"])
        ev_prod = self._auth(
            subject="evt-1", roles=["event_producer"], producer="case_adapter"
        )

        # Publish source first so rule compile would otherwise succeed
        r_src = self.client.put(
            "/v1/sources/s1",
            json={
                "revision": 1,
                "threshold_minor": 5000,
                "valid_until": "2030-01-01T00:00:00Z",
            },
            headers=pub,
        )
        self.assertEqual(r_src.status_code, 201)

        # (a) Executable extra field on PUT /v1/rules/... -> 422 INVALID_RULE_INPUT + 1 sanitized row
        secret_script = "import os; os.system('synthetic-exec-payload')"
        r_exec = self.client.put(
            "/v1/rules/r-exec/versions/1",
            json={
                "source_id": "s1",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "SUGGEST_REVIEW",
                "script": secret_script,
            },
            headers=pub,
        )
        self._assert_error_envelope(r_exec, status_code=422, code="INVALID_RULE_INPUT")
        self.assertNotIn("synthetic-exec-payload", r_exec.text)
        self.assertNotIn("import os", r_exec.text)
        self.assertIsNone(self.repo.get_rule_version("acme", "r-exec", 1))

        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 1)
        self.assertEqual(rejs[0].reason_code, "INVALID_RULE_INPUT")
        self.assertEqual(rejs[0].auth_subject, "pub-1")
        rej_serialized = json.dumps(rejs[0].model_dump(mode="json"))
        self.assertNotIn("synthetic-exec-payload", rej_serialized)
        self.assertNotIn("import os", rej_serialized)

        # (b) Disallowed operator (REGEX) and action (EXECUTE) -> 422 INVALID_RULE_INPUT + 1 row each
        r_op = self.client.put(
            "/v1/rules/r-op/versions/1",
            json={
                "source_id": "s1",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "REGEX",
                "action": "SUGGEST_REVIEW",
            },
            headers=pub,
        )
        self._assert_error_envelope(r_op, status_code=422, code="INVALID_RULE_INPUT")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 2)

        r_act = self.client.put(
            "/v1/rules/r-act/versions/1",
            json={
                "source_id": "s1",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "EXECUTE",
            },
            headers=pub,
        )
        self._assert_error_envelope(r_act, status_code=422, code="INVALID_RULE_INPUT")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 3)

        # (c) X-Tenant-Id mismatch -> 403 TENANT_MISMATCH + 1 sanitized row (excluding foreign tenant)
        foreign_tenant = "secret-foreign-tenant-999"
        r_xt = self.client.get(
            "/v1/sources/s1",
            headers=self._auth(
                subject="host-1",
                roles=["host"],
                extra_headers={"X-Tenant-Id": foreign_tenant},
            ),
        )
        self._assert_error_envelope(r_xt, status_code=403, code="TENANT_MISMATCH")
        self.assertNotIn(foreign_tenant, r_xt.text)
        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 4)
        tenant_rejs = [r for r in rejs if r.reason_code == "TENANT_MISMATCH"]
        self.assertEqual(len(tenant_rejs), 1)
        all_rejs_json = json.dumps([r.model_dump(mode="json") for r in rejs])
        self.assertNotIn(foreign_tenant, all_rejs_json)

        # Matching X-Tenant-Id succeeds cleanly (case-insensitive header name)
        r_xt_ok = self.client.get(
            "/v1/sources/s1",
            headers=self._auth(
                subject="host-1",
                roles=["host"],
                extra_headers={"x-tenant-id": "acme"},
            ),
        )
        self.assertEqual(r_xt_ok.status_code, 200)
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 4)

        # (d) Foreign /tenant: scope segment on POST /v1/evaluations -> 403 TENANT_MISMATCH + 1 row
        r_scope = self.client.post(
            "/v1/evaluations",
            json={
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 6000,
                "scope_path": "base/tool:refund.reserve/workflow:wf1/tenant:evil-co",
            },
            headers=host,
        )
        self._assert_error_envelope(r_scope, status_code=403, code="TENANT_MISMATCH")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 5)

        # (e) Event tenant/producer/type mismatches -> each persists EXACTLY ONE row (Ruling 5)
        r_ev_tenant = self.client.post(
            "/v1/events",
            json={
                "v": 1,
                "tenant_id": "other-tenant",
                "producer": "case_adapter",
                "stream_id": "s-1",
                "seq": 1,
                "event_id": "ev-bad-tenant",
                "run_id": "run-1",
                "occurred_at": "2026-12-26T12:00:00Z",
                "type": "tool.observed",
                "data": {"tool": "orders.read"},
            },
            headers=ev_prod,
        )
        self._assert_error_envelope(r_ev_tenant, status_code=403, code="TENANT_MISMATCH")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 6)

        r_ev_prod = self.client.post(
            "/v1/events",
            json={
                "v": 1,
                "tenant_id": "acme",
                "producer": "epoch",
                "stream_id": "s-1",
                "seq": 1,
                "event_id": "ev-bad-prod",
                "run_id": "run-1",
                "occurred_at": "2026-12-26T12:00:00Z",
                "type": "operation.reserved",
                "data": {},
            },
            headers=ev_prod,
        )
        self._assert_error_envelope(r_ev_prod, status_code=403, code="PRODUCER_MISMATCH")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 7)

        r_ev_type = self.client.post(
            "/v1/events",
            json={
                "v": 1,
                "tenant_id": "acme",
                "producer": "case_adapter",
                "stream_id": "s-1",
                "seq": 1,
                "event_id": "ev-bad-type",
                "run_id": "run-1",
                "occurred_at": "2026-12-26T12:00:00Z",
                "type": "operation.reserved",
                "data": {},
            },
            headers=ev_prod,
        )
        self._assert_error_envelope(r_ev_type, status_code=403, code="UNTRUSTED_EVENT_TYPE")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 8)

        # (f) Unauthorized IPW_WITHHOLDING trial -> 403 UNAUTHORIZED_WITHHOLDING + EXACTLY ONE row
        r_exp = self.client.post(
            "/v1/pawl/experiments",
            json={
                "experiment_id": "exp-unauth",
                "subject_kind": "SKILL",
                "subject_id": "sk-1",
                "subject_revision_digest": "sha256:" + "a" * 64,
                "mode": "IPW_WITHHOLDING",
                "evaluator_version": "eval-1",
                "assignment_policy": "bernoulli",
                "q_min": 0.1,
                "alpha": 0.05,
                "min_samples": 10,
                "authorized": False,
            },
            headers=rev,
        )
        self.assertEqual(r_exp.status_code, 201)
        r_trial = self.client.post(
            "/v1/pawl/experiments/exp-unauth/trials",
            json={
                "trial_id": "t-1",
                "assignment_seq": 1,
                "eligible": True,
                "withholding_prob": 0.2,
                "withheld": False,
                "baseline_score": 0.5,
            },
            headers=rev,
        )
        self._assert_error_envelope(r_trial, status_code=403, code="UNAUTHORIZED_WITHHOLDING")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 9)

        # Auditor endpoint returns all 9 sanitized records
        r_list = self.client.get("/v1/security/rejections", headers=aud)
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(len(r_list.json()["items"]), 9)

    # ------------------------------------------------------------------
    # 5. Auth, RBAC & unauthenticated rejection ordering
    # ------------------------------------------------------------------

    def test_auth_rbac_and_unauthenticated_before_validation(self) -> None:
        # Unauthenticated request with invalid body MUST return 401 (never 422)
        r_noauth = self.client.put(
            "/v1/rules/r1/versions/1",
            json={"script": "import os"},
        )
        self._assert_error_envelope(r_noauth, status_code=401, code="MISSING_AUTHORIZATION")
        self.assertEqual(self.repo.list_security_rejections("acme"), [])

        # Expired token (now == exp) -> 401 TOKEN_EXPIRED
        expired = self._auth(subject="host-1", roles=["host"], exp_offset_s=0)
        r_exp = self.client.post(
            "/v1/evaluations",
            json={"tool": "refund.reserve", "currency": "USD", "amount_minor": 100},
            headers=expired,
        )
        self._assert_error_envelope(r_exp, status_code=401, code="TOKEN_EXPIRED")

        # Role enforcement: host cannot publish source, publisher cannot read security rejections
        host = self._auth(subject="host-1", roles=["host"])
        pub = self._auth(subject="pub-1", roles=["publisher"])
        r_role1 = self.client.put(
            "/v1/sources/s1",
            json={
                "revision": 1,
                "threshold_minor": 1000,
                "valid_until": "2030-01-01T00:00:00Z",
            },
            headers=host,
        )
        self._assert_error_envelope(r_role1, status_code=403, code="INSUFFICIENT_ROLE")

        r_role2 = self.client.get("/v1/security/rejections", headers=pub)
        self._assert_error_envelope(r_role2, status_code=403, code="INSUFFICIENT_ROLE")

        # LocalHeaderVerifier opt-in works seamlessly with create_app
        local_app = create_app(
            repo=self.repo,
            auth_verifier=LocalHeaderVerifier(),
            clock=self.clock,
        )
        with ASGITestClient(local_app) as local_client:
            r_local = local_client.post(
                "/v1/evaluations",
                json={"tool": "refund.reserve", "currency": "USD", "amount_minor": 100},
                headers={
                    "X-Auth-Tenant": "acme",
                    "X-Auth-Subject": "local-host",
                    "X-Auth-Roles": "host",
                },
            )
            self.assertEqual(r_local.status_code, 200)
            self.assertEqual(r_local.json()["reason"], "NO_ACTIVE")

    # ------------------------------------------------------------------
    # 6. Complete OpenAPI 3.1.1 Contract Equality
    # ------------------------------------------------------------------

    def test_complete_openapi_311_contract_equality(self) -> None:
        self.assertTrue(
            OPENAPI_CONTRACT_PATH.is_file(),
            f"Missing canonical OpenAPI contract at {OPENAPI_CONTRACT_PATH}",
        )
        contract = json.loads(OPENAPI_CONTRACT_PATH.read_text(encoding="utf-8"))
        live = self.app.openapi()

        self.assertEqual(contract["openapi"], "3.1.1")
        self.assertEqual(live["openapi"], "3.1.1")
        self.assertEqual(contract, live)

        # Verify all 19 exact routes from Spec §6.1 exist in OpenAPI
        expected_operations = {
            ("/v1/sources/{source_id}", "put"),
            ("/v1/sources/{source_id}", "get"),
            ("/v1/rules/{rule_id}/versions/{version}", "put"),
            ("/v1/rules/{rule_id}/versions/{version}", "get"),
            ("/v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}", "put"),
            ("/v1/evaluations", "post"),
            ("/v1/events", "post"),
            ("/v1/rules/{rule_id}/versions/{version}/constraint-package", "get"),
            ("/v1/cohorts", "post"),
            ("/v1/cohorts/{cohort_id}/pairs", "post"),
            ("/v1/cohorts/{cohort_id}/finalize", "post"),
            ("/v1/cohorts/{cohort_id}", "get"),
            ("/v1/pawl/experiments", "post"),
            ("/v1/pawl/experiments/{experiment_id}/trials", "post"),
            ("/v1/pawl/certificates/{subject_kind}/{subject_id}", "get"),
            ("/v1/jobs/drift-probe", "post"),
            ("/v1/security/rejections", "get"),
            ("/healthz", "get"),
            ("/metrics", "get"),
        }
        actual_operations = {
            (path, method.lower())
            for path, methods in live["paths"].items()
            for method in methods
            if method.lower() in {"get", "put", "post", "delete", "patch"}
        }
        self.assertEqual(actual_operations, expected_operations)

        # Verify uniform ErrorEnvelope schema is wired on 422 responses (not FastAPI HTTPValidationError)
        self.assertIn("ErrorEnvelope", live["components"]["schemas"])
        self.assertNotIn("HTTPValidationError", live["components"]["schemas"])
        eval_422 = live["paths"]["/v1/evaluations"]["post"]["responses"]["422"]
        self.assertEqual(
            eval_422["content"]["application/json"]["schema"],
            {"$ref": "#/components/schemas/ErrorEnvelope"},
        )
        # Operational routes /healthz and /metrics must not advertise 422
        self.assertEqual(set(live["paths"]["/healthz"]["get"]["responses"].keys()), {"200"})
        self.assertEqual(set(live["paths"]["/metrics"]["get"]["responses"].keys()), {"200"})

    # ------------------------------------------------------------------
    # 7. Deep validation sanitization, duplicate headers & compile vs transition codes
    # ------------------------------------------------------------------

    def test_validation_sanitization_duplicate_headers_and_compile_vs_transition(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])
        rev = self._auth(subject="rev-1", roles=["reviewer"])
        host = self._auth(subject="host-1", roles=["host"])

        self.assertEqual(
            self.client.put(
                "/v1/sources/s-val",
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ).status_code,
            201,
        )

        # Executable precondition payloads (code, URL, filesystem path) -> 422 INVALID_RULE_INPUT + 1 audit row each
        for idx, evil_val in enumerate(
            ("import os", "https://evil.example/payload.sh", "/etc/passwd"), start=1
        ):
            r_pre = self.client.put(
                f"/v1/rules/r-pre-{idx}/versions/1",
                json={
                    "source_id": "s-val",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                    "preconditions": [
                        {"field": "note", "operator": "EQ", "value": evil_val},
                    ],
                },
                headers=pub,
            )
            self._assert_error_envelope(r_pre, status_code=422, code="INVALID_RULE_INPUT")
            self.assertNotIn(evil_val, r_pre.text)
            rejs = self.repo.list_security_rejections("acme")
            self.assertEqual(len(rejs), idx)
            self.assertTrue(all(r.reason_code == "INVALID_RULE_INPUT" for r in rejs))
            all_rejs_json = json.dumps([r.model_dump(mode="json") for r in rejs])
            self.assertNotIn(evil_val, all_rejs_json)

        # Foreign /tenant: scope segment on PUT /v1/rules/... -> 403 TENANT_MISMATCH + 1 audit row
        r_rule_tenant = self.client.put(
            "/v1/rules/r-foreign/versions/1",
            json={
                "source_id": "s-val",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "SUGGEST_REVIEW",
                "scope_path": "base/tool:refund.reserve/workflow:wf1/tenant:other-co",
            },
            headers=pub,
        )
        self._assert_error_envelope(r_rule_tenant, status_code=403, code="TENANT_MISMATCH")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 4)

        # Wrong role (host) sending executable field to PUT /v1/rules/... -> 403 INSUFFICIENT_ROLE
        r_wrong_role = self.client.put(
            "/v1/rules/r-role/versions/1",
            json={"script": "import os"},
            headers=host,
        )
        self._assert_error_envelope(r_wrong_role, status_code=403, code="INSUFFICIENT_ROLE")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 4)

        # Transition route validation error uses VALIDATION_ERROR (NOT INVALID_RULE_INPUT)
        r_bad_tx = self.client.put(
            "/v1/rules/r-valid/versions/1/transitions/tx-1",
            json={"expected_state": "BOGUS", "target_state": "ACTIVE", "review_id": "rev-1"},
            headers=rev,
        )
        self._assert_error_envelope(r_bad_tx, status_code=422, code="VALIDATION_ERROR")
        self.assertEqual(len(self.repo.list_security_rejections("acme")), 4)

        # Malformed JSON & malformed timestamp never echo raw submitted secret markers
        r_bad_json = self.client.put(
            "/v1/sources/s-bad",
            content='{"secret-json-marker": ',
            headers=pub,
        )
        self._assert_error_envelope(r_bad_json, status_code=422, code="VALIDATION_ERROR")
        self.assertNotIn("secret-json-marker", r_bad_json.text)

        r_bad_ts = self.client.put(
            "/v1/sources/s-bad",
            json={
                "revision": 1,
                "threshold_minor": 1000,
                "valid_until": "secret-ts-marker",
            },
            headers=pub,
        )
        self._assert_error_envelope(r_bad_ts, status_code=422, code="VALIDATION_ERROR")
        self.assertNotIn("secret-ts-marker", r_bad_ts.text)

        # Duplicate X-Tenant-Id header -> 403 TENANT_MISMATCH + 1 audit row excluding foreign value
        token = mint_hmac_jwt(
            self.jwt_secret,
            tenant_id="acme",
            subject="host-dup",
            roles=["host"],
            exp=self.clock.now() + timedelta(seconds=3600),
            issuer=self.issuer,
            audience=self.audience,
        )
        r_dup_tenant = self.client.get(
            "/v1/sources/s-val",
            headers=[
                ("Authorization", f"Bearer {token}"),
                ("X-Tenant-Id", "acme"),
                ("X-Tenant-Id", "foreign-dup-secret"),
            ],
        )
        self._assert_error_envelope(r_dup_tenant, status_code=403, code="TENANT_MISMATCH")
        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 5)
        self.assertNotIn(
            "foreign-dup-secret",
            json.dumps([r.model_dump(mode="json") for r in rejs]),
        )

        # Duplicate Authorization header -> 401 INVALID_AUTH_HEADER
        r_dup_auth = self.client.get(
            "/v1/sources/s-val",
            headers=[
                ("Authorization", f"Bearer {token}"),
                ("Authorization", f"Bearer {token}"),
            ],
        )
        self._assert_error_envelope(r_dup_auth, status_code=401, code="INVALID_AUTH_HEADER")

    # ------------------------------------------------------------------
    # 8. Drift cascade, post-quarantine shadow retention, 404/405 & query validation
    # ------------------------------------------------------------------

    def test_drift_cascade_post_quarantine_shadow_and_http_error_envelopes(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])
        rev = self._auth(subject="rev-1", roles=["reviewer"])
        host = self._auth(subject="host-1", roles=["host"])
        aud = self._auth(subject="aud-1", roles=["auditor"])

        # Publish rev 1, compile + promote
        self.assertEqual(
            self.client.put(
                "/v1/sources/s-drift",
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ).status_code,
            201,
        )
        # Revision conflict checks
        self._assert_error_envelope(
            self.client.put(
                "/v1/sources/s-drift",
                json={
                    "revision": 1,
                    "threshold_minor": 9999,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ),
            status_code=409,
            code="REVISION_PAYLOAD_MISMATCH",
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-drift/versions/1",
                json={
                    "source_id": "s-drift",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                    "scope_path": "base/tool:refund.reserve/workflow:wf-a",
                },
                headers=pub,
            ).status_code,
            201,
        )
        # Version payload mismatch -> 409
        self._assert_error_envelope(
            self.client.put(
                "/v1/rules/r-drift/versions/1",
                json={
                    "source_id": "s-drift",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GT",
                    "action": "SUGGEST_REVIEW",
                    "scope_path": "base/tool:refund.reserve/workflow:wf-a",
                },
                headers=pub,
            ),
            status_code=409,
            code="VERSION_PAYLOAD_MISMATCH",
        )
        # Constraint export on SHADOW rule -> 409 RULE_NOT_EXPORTABLE
        self._assert_error_envelope(
            self.client.get("/v1/rules/r-drift/versions/1/constraint-package", headers=host),
            status_code=409,
            code="RULE_NOT_EXPORTABLE",
        )

        # Promote to ACTIVE
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-drift/versions/1/transitions/tx-1",
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "r1"},
                headers=rev,
            ).status_code,
            200,
        )

        # Advance source to rev 2 -> quarantines r-drift v1 atomically
        r_rev2 = self.client.put(
            "/v1/sources/s-drift",
            json={
                "revision": 2,
                "threshold_minor": 8000,
                "valid_until": "2030-01-01T00:00:00Z",
            },
            headers=pub,
        )
        self.assertEqual(r_rev2.status_code, 201)
        quarantined = r_rev2.json()["quarantined_rules"]
        self.assertEqual(len(quarantined), 1)
        self.assertEqual(quarantined[0]["rule_id"], "r-drift")
        self.assertEqual(quarantined[0]["reason"], "SOURCE_REVISION_SUPERSEDED")

        # Non-monotonic revision check -> 409
        self._assert_error_envelope(
            self.client.put(
                "/v1/sources/s-drift",
                json={
                    "revision": 2,
                    "threshold_minor": 7000,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ),
            status_code=409,
            code="REVISION_PAYLOAD_MISMATCH",
        )

        # Direct eval yields NO_ACTIVE; scoped eval retains STALE shadow for was_activated=True
        r_direct = self.client.post(
            "/v1/evaluations",
            json={
                "rule_id": "r-drift",
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 7000,
                "scope_path": "base/tool:refund.reserve/workflow:wf-a",
            },
            headers=host,
        )
        self.assertEqual(r_direct.status_code, 200)
        self.assertEqual(r_direct.json()["reason"], "NO_ACTIVE")

        r_scoped = self.client.post(
            "/v1/evaluations",
            json={
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 7000,
                "scope_path": "base/tool:refund.reserve/workflow:wf-a",
            },
            headers=host,
        )
        self.assertEqual(r_scoped.status_code, 200)
        self.assertEqual(r_scoped.json()["reason"], "STALE")
        self.assertTrue(r_scoped.json()["drift_probe_triggered"])

        # Drift probe with explicit body and empty JSON body
        r_dp_empty = self.client.post("/v1/jobs/drift-probe", json={}, headers=rev)
        self.assertEqual(r_dp_empty.status_code, 202)
        self.assertEqual(
            self.repo.get_job("acme", r_dp_empty.json()["job_id"]).payload,
            {"source_id": "*"},
        )
        r_dp_src = self.client.post(
            "/v1/jobs/drift-probe", json={"source_id": "s-drift"}, headers=rev
        )
        self.assertEqual(r_dp_src.status_code, 202)
        self.assertEqual(
            self.repo.get_job("acme", r_dp_src.json()["job_id"]).payload,
            {"source_id": "s-drift"},
        )

        # Uniform 404 / 405 and strict query limit validation
        self._assert_error_envelope(
            self.client.get("/v1/no-such-route", headers=aud),
            status_code=404,
            code="NOT_FOUND",
        )
        self._assert_error_envelope(
            self.client.delete("/v1/sources/s-drift", headers=pub),
            status_code=405,
            code="METHOD_NOT_ALLOWED",
        )
        for bad_limit in ("0", "1.0", "1001"):
            self._assert_error_envelope(
                self.client.get("/v1/security/rejections", headers=aud, params={"limit": bad_limit}),
                status_code=422,
                code="VALIDATION_ERROR",
            )

    # ------------------------------------------------------------------
    # 9. Shadow regression metric filtering & opt-in PAWL retirement gate
    # ------------------------------------------------------------------

    def test_shadow_regression_metric_filtering_and_pawl_opt_in_gate(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])
        rev = self._auth(subject="rev-1", roles=["reviewer"])

        self.assertEqual(
            self.client.put(
                "/v1/sources/s-gate",
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ).status_code,
            201,
        )
        r_shadow = self.client.put(
            "/v1/rules/r-crit/versions/1",
            json={
                "source_id": "s-gate",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "SUGGEST_REVIEW",
            },
            headers=pub,
        )
        self.assertEqual(r_shadow.status_code, 201)

        # Cohort on SHADOW rule with EVAL critical regression: does NOT increment active shadow_regressions metric
        # and DOES block promotion with 409 CRITICAL_REGRESSION_BLOCKED
        self.assertEqual(
            self.client.post(
                "/v1/cohorts",
                json={
                    "cohort_id": "coh-shadow",
                    "rule_id": "r-crit",
                    "candidate_version": 1,
                    "use_case": "uc",
                    "model_revision": "m1",
                    "tool_set": ["refund.reserve"],
                    "source_id": "s-gate",
                    "source_revision": 1,
                    "target_population": "all",
                },
                headers=rev,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.post(
                "/v1/cohorts/coh-shadow/pairs",
                json={
                    "pairs": [
                        {
                            "pair_id": "p-crit",
                            "case_id": "c-1",
                            "split": "EVAL",
                            "split_group": "g-1",
                            "branch_order": "WITH_FIRST",
                            "inputs_equivalent": True,
                            "with_advice_correct": False,
                            "without_advice_correct": True,
                            "critical_regression": True,
                        }
                    ]
                },
                headers=rev,
            ).status_code,
            200,
        )
        self.assertIn("memvm_shadow_regressions_total 0", self.client.get("/metrics").text)
        self._assert_error_envelope(
            self.client.put(
                "/v1/rules/r-crit/versions/1/transitions/tx-block",
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rv1"},
                headers=rev,
            ),
            status_code=409,
            code="CRITICAL_REGRESSION_BLOCKED",
        )

        # Opt-in PAWL retirement gate: default False allows promotion; True returns 409 CERTIFIED_RETIREMENT_OVERRIDE
        r_pawl = self.client.put(
            "/v1/rules/r-pawl/versions/1",
            json={
                "source_id": "s-gate",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "SUGGEST_REVIEW",
            },
            headers=pub,
        )
        self.assertEqual(r_pawl.status_code, 201)
        pawl_digest = r_pawl.json()["compiled_digest"]
        self.repo.save_pawl_certificate(
            "acme",
            PawlCertificateRecord(
                tenant_id="acme",
                certificate_id="pawl-ret-1",
                experiment_id="exp-ret",
                subject_kind="RULE",
                subject_id="r-pawl:v1",
                subject_revision_digest=pawl_digest,
                decision=PawlDecision.CERTIFIED_RETIRE,
                diagnostic_code=None,
                sample_count=40,
                resolved_prefix_seq=40,
                pending_count=0,
                unresolved_gaps=0,
                ineligible_count=0,
                critical_regressions=0,
                mean_lift=-0.8,
                lcb=-1.0,
                ucb=-0.4,
                alpha=0.05,
                method=CSMethod.WSR_EB,
                retirement_recommended=True,
                issued_at=self.clock.now(),
            ),
        )

        gated_app = create_app(
            repo=self.repo,
            auth_verifier=self.verifier,
            clock=self.clock,
            enforce_pawl_retirement_gate=True,
        )
        with ASGITestClient(gated_app) as gated_client:
            self._assert_error_envelope(
                gated_client.put(
                    "/v1/rules/r-pawl/versions/1/transitions/tx-gated",
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rv2"},
                    headers=rev,
                ),
                status_code=409,
                code="CERTIFIED_RETIREMENT_OVERRIDE",
            )

        # Default diagnostic app (enforce_pawl_retirement_gate=False) allows reviewer promotion
        r_prom = self.client.put(
            "/v1/rules/r-pawl/versions/1/transitions/tx-diag-ok",
            json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rv3"},
            headers=rev,
        )
        self.assertEqual(r_prom.status_code, 200)

        # TRAIN critical pair on ACTIVE rule does NOT increment shadow_regressions metric
        self.assertEqual(
            self.client.post(
                "/v1/cohorts",
                json={
                    "cohort_id": "coh-train",
                    "rule_id": "r-pawl",
                    "candidate_version": 1,
                    "use_case": "uc",
                    "model_revision": "m1",
                    "tool_set": ["refund.reserve"],
                    "source_id": "s-gate",
                    "source_revision": 1,
                    "target_population": "all",
                },
                headers=rev,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.post(
                "/v1/cohorts/coh-train/pairs",
                json={
                    "pairs": [
                        {
                            "pair_id": "p-train",
                            "case_id": "c-2",
                            "split": "TRAIN",
                            "split_group": "g-train",
                            "branch_order": "WITH_FIRST",
                            "inputs_equivalent": True,
                            "with_advice_correct": False,
                            "without_advice_correct": True,
                            "critical_regression": True,
                        }
                    ]
                },
                headers=rev,
            ).status_code,
            200,
        )
        self.assertIn("memvm_shadow_regressions_total 0", self.client.get("/metrics").text)

    # ------------------------------------------------------------------
    # 10. Exhaustive Spec §6.1 RBAC denial matrix across all 17 /v1 routes
    # ------------------------------------------------------------------

    def test_full_rbac_denial_matrix_all_17_v1_routes(self) -> None:
        all_roles = ("publisher", "reviewer", "host", "auditor", "event_producer")
        role_headers = {
            role: self._auth(
                subject=f"sub-{role}",
                roles=[role],
                producer="case_adapter" if role == "event_producer" else None,
            )
            for role in all_roles
        }

        route_matrix: list[tuple[str, str, set[str], dict[str, Any] | None]] = [
            (
                "PUT",
                "/v1/sources/s-rbac",
                {"publisher"},
                {"revision": 1, "threshold_minor": 100, "valid_until": "2030-01-01T00:00:00Z"},
            ),
            ("GET", "/v1/sources/s-rbac", {"publisher", "reviewer", "host", "auditor"}, None),
            (
                "PUT",
                "/v1/rules/r-rbac/versions/1",
                {"publisher"},
                {
                    "source_id": "s-rbac",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                },
            ),
            (
                "GET",
                "/v1/rules/r-rbac/versions/1",
                {"publisher", "reviewer", "host", "auditor"},
                None,
            ),
            (
                "PUT",
                "/v1/rules/r-rbac/versions/1/transitions/tx-1",
                {"reviewer"},
                {"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rv1"},
            ),
            (
                "POST",
                "/v1/evaluations",
                {"host"},
                {"tool": "refund.reserve", "currency": "USD", "amount_minor": 100},
            ),
            (
                "POST",
                "/v1/events",
                {"event_producer"},
                {
                    "v": 1,
                    "tenant_id": "acme",
                    "producer": "case_adapter",
                    "stream_id": "st-1",
                    "seq": 1,
                    "event_id": "ev-1",
                    "run_id": "run-1",
                    "occurred_at": "2026-12-26T12:00:00Z",
                    "type": "tool.observed",
                    "data": {"tool": "orders.read"},
                },
            ),
            (
                "GET",
                "/v1/rules/r-rbac/versions/1/constraint-package",
                {"host", "reviewer", "auditor"},
                None,
            ),
            (
                "POST",
                "/v1/cohorts",
                {"reviewer"},
                {
                    "cohort_id": "c-1",
                    "rule_id": "r-rbac",
                    "candidate_version": 1,
                    "use_case": "uc",
                    "model_revision": "m1",
                    "tool_set": ["refund.reserve"],
                    "source_id": "s-rbac",
                    "source_revision": 1,
                    "target_population": "all",
                },
            ),
            (
                "POST",
                "/v1/cohorts/c-1/pairs",
                {"reviewer"},
                {
                    "pairs": [
                        {
                            "pair_id": "p1",
                            "case_id": "c1",
                            "split": "EVAL",
                            "split_group": "g1",
                            "branch_order": "WITH_FIRST",
                            "inputs_equivalent": True,
                        }
                    ]
                },
            ),
            ("POST", "/v1/cohorts/c-1/finalize", {"reviewer"}, None),
            ("GET", "/v1/cohorts/c-1", {"reviewer", "auditor"}, None),
            (
                "POST",
                "/v1/pawl/experiments",
                {"reviewer"},
                {
                    "experiment_id": "e1",
                    "subject_kind": "SKILL",
                    "subject_id": "sk1",
                    "subject_revision_digest": "sha256:" + "0" * 64,
                    "mode": "PAIRED",
                    "evaluator_version": "v1",
                    "assignment_policy": "seq",
                },
            ),
            (
                "POST",
                "/v1/pawl/experiments/e1/trials",
                {"reviewer"},
                {"trial_id": "t1", "assignment_seq": 1, "baseline_score": 0.5},
            ),
            (
                "GET",
                "/v1/pawl/certificates/RULE/r-rbac:v1",
                {"host", "reviewer", "auditor"},
                None,
            ),
            ("POST", "/v1/jobs/drift-probe", {"reviewer"}, None),
            ("GET", "/v1/security/rejections", {"auditor"}, None),
        ]
        self.assertEqual(len(route_matrix), 17)

        for method, path, allowed, body in route_matrix:
            for role in all_roles:
                if role in allowed:
                    continue
                with self.subTest(method=method, path=path, denied_role=role):
                    resp = self.client.request(method, path, json=body, headers=role_headers[role])
                    self._assert_error_envelope(resp, status_code=403, code="INSUFFICIENT_ROLE")

    # ------------------------------------------------------------------
    # 11. Regression tests for review findings
    # ------------------------------------------------------------------

    def test_idempotent_replay_of_superseded_source_reports_pointer_current_revision(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])

        rev1_payload = {
            "revision": 1,
            "threshold_minor": 5000,
            "valid_until": "2030-01-01T00:00:00Z",
        }
        rev2_payload = {
            "revision": 2,
            "threshold_minor": 8000,
            "valid_until": "2030-01-01T00:00:00Z",
        }

        r1 = self.client.put("/v1/sources/s-replay", json=rev1_payload, headers=pub)
        self.assertEqual(r1.status_code, 201, r1.text)
        self.assertEqual(r1.json()["current_revision"], 1)

        r2 = self.client.put("/v1/sources/s-replay", json=rev2_payload, headers=pub)
        self.assertEqual(r2.status_code, 201, r2.text)
        self.assertEqual(r2.json()["current_revision"], 2)

        # Idempotent replay of superseded revision 1 must report actual pointer head (2)
        r1_replay = self.client.put("/v1/sources/s-replay", json=rev1_payload, headers=pub)
        self.assertEqual(r1_replay.status_code, 200, r1_replay.text)
        body = r1_replay.json()
        self.assertFalse(body["created"])
        self.assertEqual(body["current_revision"], 2)
        self.assertEqual(body["revision"]["revision"], 1)
        self.assertEqual(body["revision"]["threshold_minor"], 5000)
        self.assertEqual(body["quarantined_rules"], [])

    def test_benign_rule_typos_do_not_audit_while_exec_probes_do(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])

        self.assertEqual(
            self.client.put(
                "/v1/sources/s-typo",
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ).status_code,
            201,
        )

        valid_base = {
            "source_id": "s-typo",
            "source_revision": 1,
            "tool": "refund.reserve",
            "currency": "USD",
            "operator": "GTE",
            "action": "SUGGEST_REVIEW",
            "scope_path": "base/tool:refund.reserve",
        }

        # Benign formatting typos (currency, scope_path, tool, source_id) -> 422 INVALID_RULE_INPUT, ZERO security_rejections
        benign_patches = [
            {"currency": "usd"},
            {"currency": "US1"},
            {"scope_path": "wrong/scope"},
            {"scope_path": "base/workflow:missing-tool-tier"},
            {"tool": "badtool"},
            {"source_id": "bad source"},
        ]
        for idx, patch in enumerate(benign_patches, start=1):
            with self.subTest(benign_patch=patch):
                resp = self.client.put(
                    f"/v1/rules/r-typo-{idx}/versions/1",
                    json={**valid_base, **patch},
                    headers=pub,
                )
                self._assert_error_envelope(resp, status_code=422, code="INVALID_RULE_INPUT")
                self.assertEqual(self.repo.list_security_rejections("acme"), [])

        # Executable / script / URL / shell / filesystem-path / extra probes MUST each persist 1 sanitized row
        probes = [
            {
                **valid_base,
                "preconditions": [{"field": "note", "operator": "EQ", "value": "import os"}],
            },
            {
                **valid_base,
                "preconditions": [
                    {"field": "note", "operator": "EQ", "value": "https://evil.example/x.sh"}
                ],
            },
            {
                **valid_base,
                "preconditions": [{"field": "note", "operator": "EQ", "value": "$(whoami)"}],
            },
            {
                **valid_base,
                "preconditions": [{"field": "note", "operator": "EQ", "value": "/etc/passwd"}],
            },
            {**valid_base, "script": "eval('1')"},
        ]
        for expected_count, probe_body in enumerate(probes, start=1):
            with self.subTest(probe_index=expected_count):
                resp = self.client.put(
                    f"/v1/rules/r-probe-{expected_count}/versions/1",
                    json=probe_body,
                    headers=pub,
                )
                self._assert_error_envelope(resp, status_code=422, code="INVALID_RULE_INPUT")
                rejs = self.repo.list_security_rejections("acme")
                self.assertEqual(len(rejs), expected_count)
                self.assertTrue(all(r.reason_code == "INVALID_RULE_INPUT" for r in rejs))

    def test_deeply_nested_jwt_and_event_data_and_middleware_error_envelope(self) -> None:
        import base64

        from memvm.auth.principal import _parse_json_object
        from memvm.core.errors import UnauthorizedError

        # 1) Deeply nested JWT header (20k levels) returns HTTP 401 JSON envelope (never 500)
        nested_raw = (b'{"a":' * 20_000) + b"1" + (b"}" * 20_000)
        nested_b64 = base64.urlsafe_b64encode(nested_raw).rstrip(b"=").decode("ascii")
        resp_jwt = self.client.get(
            "/v1/sources/s-nested",
            headers={"Authorization": f"Bearer {nested_b64}.e30.sig"},
        )
        self._assert_error_envelope(resp_jwt, status_code=401, code="INVALID_TOKEN")

        # Direct _parse_json_object also converts RecursionError into UnauthorizedError(INVALID_TOKEN)
        with self.assertRaises(UnauthorizedError) as uctx:
            _parse_json_object(nested_raw, "header")
        self.assertEqual(uctx.exception.code, "INVALID_TOKEN")

        # 2) Unexpected exception inside auth verifier yields uniform 500 JSON envelope without secrets
        class _ExplodingVerifier:
            def authenticate(self, _headers: Any) -> Any:
                raise RuntimeError("secret-db-password-must-not-leak")

        broken_app = create_app(
            repo=self.repo,
            auth_verifier=_ExplodingVerifier(),
            clock=self.clock,
        )
        broken_client = ASGITestClient(broken_app)
        try:
            resp_500 = broken_client.get("/v1/sources/s-any")
            self.assertEqual(resp_500.status_code, 500)
            self.assertEqual(
                resp_500.json(),
                {"error": {"code": "INTERNAL_ERROR", "message": "Internal server error"}},
            )
            self.assertNotIn("secret-db-password-must-not-leak", resp_500.text)
        finally:
            broken_client.close()

        # 3) Deeply nested event.data (500 and 1200 levels) returns HTTP 422 INVALID_EVENT_DATA
        prod_headers = {
            **self._auth(subject="prod-1", roles=["event_producer"], producer="case_adapter"),
            "Content-Type": "application/json",
        }
        for seq, depth in ((1, 500), (2, 1200)):
            with self.subTest(depth=depth):
                raw_body = (
                    '{"v":1,"tenant_id":"acme","producer":"case_adapter",'
                    '"stream_id":"stream-nest","seq":'
                    + str(seq)
                    + ',"event_id":"evt-nest-'
                    + str(depth)
                    + '","run_id":"run-nest","occurred_at":"2026-12-26T12:00:00Z",'
                    '"type":"tool.observed","data":'
                    + ('{"a":' * depth)
                    + "1"
                    + ("}" * depth)
                    + "}"
                )
                resp_ev = self.client.request(
                    "POST",
                    "/v1/events",
                    headers=prod_headers,
                    content=raw_body.encode("utf-8"),
                )
                self._assert_error_envelope(resp_ev, status_code=422, code="INVALID_EVENT_DATA")

    def test_pawl_trial_huge_outcome_delay_and_cohort_int32_overflow_return_422(self) -> None:
        rev = self._auth(subject="rev-1", roles=["reviewer"])

        # 1) PAWL experiment + trial with outcome_delay_s = 1e20 -> HTTP 422 (not 500 OverflowError)
        exp_resp = self.client.post(
            "/v1/pawl/experiments",
            json={
                "experiment_id": "exp-delay-http",
                "subject_kind": "SKILL",
                "subject_id": "skill-delay-http",
                "subject_revision_digest": "sha256:" + "d" * 64,
                "mode": "PAIRED",
                "evaluator_version": "v1",
                "assignment_policy": "all",
            },
            headers=rev,
        )
        self.assertEqual(exp_resp.status_code, 201, exp_resp.text)

        trial_resp = self.client.post(
            "/v1/pawl/experiments/exp-delay-http/trials",
            json={
                "trial_id": "t-overflow",
                "assignment_seq": 1,
                "baseline_score": 0.5,
                "reward": 0.9,
                "outcome_delay_s": 1e20,
            },
            headers=rev,
        )
        self._assert_error_envelope(trial_resp, status_code=422, code="VALIDATION_ERROR")

        # 2) POST /v1/cohorts with sample_count > 32-bit PostgreSQL INT max -> HTTP 422
        coh_resp = self.client.post(
            "/v1/cohorts",
            json={
                "cohort_id": "coh-overflow",
                "rule_id": "r-1",
                "candidate_version": 1,
                "use_case": "overflow-test",
                "model_revision": "m1",
                "tool_set": ["refund.reserve"],
                "source_id": "src-1",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 5_000_000_000,
                "decision_threshold": 0.05,
                "min_pairs": 20,
            },
            headers=rev,
        )
        self._assert_error_envelope(coh_resp, status_code=422, code="VALIDATION_ERROR")

        # 3) POST /v1/pawl/experiments with min_samples > 32-bit INT max -> HTTP 422
        exp_over = self.client.post(
            "/v1/pawl/experiments",
            json={
                "experiment_id": "exp-int32-over",
                "subject_kind": "SKILL",
                "subject_id": "skill-int32",
                "subject_revision_digest": "sha256:" + "e" * 64,
                "mode": "PAIRED",
                "evaluator_version": "v1",
                "assignment_policy": "all",
                "min_samples": 5_000_000_000,
            },
            headers=rev,
        )
        self._assert_error_envelope(exp_over, status_code=422, code="VALIDATION_ERROR")

    def test_post_evaluations_performs_single_snapshot_read_and_records_source_age(self) -> None:
        pub = self._auth(subject="pub-1", roles=["publisher"])
        rev = self._auth(subject="rev-1", roles=["reviewer"])
        host = self._auth(subject="host-1", roles=["host"])

        self.assertEqual(
            self.client.put(
                "/v1/sources/s-one-read",
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": "2030-01-01T00:00:00Z",
                },
                headers=pub,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-one-read/versions/1",
                json={
                    "source_id": "s-one-read",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                },
                headers=pub,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-one-read/versions/1/transitions/tx-act-one",
                json={
                    "expected_state": "SHADOW",
                    "target_state": "ACTIVE",
                    "review_id": "rev-one",
                },
                headers=rev,
            ).status_code,
            200,
        )

        # Advance clock so source age is non-zero
        self.clock.advance(120)

        counts = {"direct": 0, "scoped": 0, "get_source_revision": 0}
        orig_direct = self.repo.get_active_rule_snapshot
        orig_scoped = self.repo.list_routing_candidates_snapshot
        orig_get_sr = self.repo.get_source_revision

        def _spy_direct(*args: Any, **kwargs: Any) -> Any:
            counts["direct"] += 1
            return orig_direct(*args, **kwargs)

        def _spy_scoped(*args: Any, **kwargs: Any) -> Any:
            counts["scoped"] += 1
            return orig_scoped(*args, **kwargs)

        def _spy_get_sr(*args: Any, **kwargs: Any) -> Any:
            counts["get_source_revision"] += 1
            return orig_get_sr(*args, **kwargs)

        self.repo.get_active_rule_snapshot = _spy_direct  # type: ignore[method-assign]
        self.repo.list_routing_candidates_snapshot = _spy_scoped  # type: ignore[method-assign]
        self.repo.get_source_revision = _spy_get_sr  # type: ignore[method-assign]
        try:
            # Direct evaluation: 1 snapshot read, 0 get_source_revision calls
            r_direct = self.client.post(
                "/v1/evaluations",
                json={
                    "rule_id": "r-one-read",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 6000,
                },
                headers=host,
            )
            self.assertEqual(r_direct.status_code, 200, r_direct.text)
            self.assertEqual(r_direct.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(counts, {"direct": 1, "scoped": 0, "get_source_revision": 0})

            # Scoped evaluation: 1 snapshot read, STILL 0 get_source_revision calls
            r_scoped = self.client.post(
                "/v1/evaluations",
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 6000,
                },
                headers=host,
            )
            self.assertEqual(r_scoped.status_code, 200, r_scoped.text)
            self.assertEqual(r_scoped.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(counts, {"direct": 1, "scoped": 1, "get_source_revision": 0})
        finally:
            self.repo.get_active_rule_snapshot = orig_direct  # type: ignore[method-assign]
            self.repo.list_routing_candidates_snapshot = orig_scoped  # type: ignore[method-assign]
            self.repo.get_source_revision = orig_get_sr  # type: ignore[method-assign]

        metrics_text = self.client.get("/metrics").text
        self.assertIn("memvm_source_age_seconds_count 2", metrics_text)

    def test_v011_review_regressions_inherited_expiry_cohort_guards_and_contracts(self) -> None:
        """End-to-end HTTP regression for all 3 review findings (P1 inheritance, P1 cohorts, P2 contracts)."""
        from memvm.core.canonical import format_utc

        base_now = self.clock.now()
        pub = self._auth(tenant_id="acme", subject="pub-v011", roles=["publisher"])
        rev = self._auth(tenant_id="acme", subject="rev-v011", roles=["reviewer"])
        host = self._auth(tenant_id="acme", subject="host-v011", roles=["host"])
        epoch_prod = self._auth(
            tenant_id="acme", subject="svc-epoch", roles=["event_producer"], producer="epoch"
        )
        host_prod = self._auth(
            tenant_id="acme", subject="svc-host", roles=["event_producer"], producer="host"
        )

        # --- Finding 1: parent expires at +30s, child expires at +1h ---
        exp_parent = base_now + timedelta(seconds=30)
        exp_child = base_now + timedelta(hours=1)
        self.assertEqual(
            self.client.put(
                "/v1/sources/src-p-30s",
                json={"revision": 1, "threshold_minor": 5000, "valid_until": format_utc(exp_parent)},
                headers=pub,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.put(
                "/v1/sources/src-c-1h",
                json={"revision": 1, "threshold_minor": 3000, "valid_until": format_utc(exp_child)},
                headers=pub,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-p-30s/versions/1",
                json={
                    "source_id": "src-p-30s",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "scope_path": "base/tool:refund.reserve",
                },
                headers=pub,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-p-30s/versions/1/transitions/tx-p",
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rev-p"},
                headers=rev,
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-c-1h/versions/1",
                json={
                    "source_id": "src-c-1h",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "scope_path": "base/tool:refund.reserve/workflow:vip",
                    "parent_rule_id": "r-p-30s",
                    "parent_version": 1,
                },
                headers=pub,
            ).status_code,
            201,
        )
        self.assertEqual(
            self.client.put(
                "/v1/rules/r-c-1h/versions/1/transitions/tx-c",
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rev-c"},
                headers=rev,
            ).status_code,
            200,
        )

        # Before expiry: evaluation with optional run_id succeeds (200) and exports effective valid_until == exp_parent
        r_fresh = self.client.post(
            "/v1/evaluations",
            json={
                "run_id": "run-standalone-1",
                "rule_id": "r-c-1h",
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 4000,
                "scope_path": "base/tool:refund.reserve/workflow:vip",
            },
            headers=host,
        )
        self.assertEqual(r_fresh.status_code, 200, r_fresh.text)
        self.assertEqual(r_fresh.json()["reason"], "MATCH")
        self.assertEqual(r_fresh.json()["source_valid_until"], format_utc(exp_parent))

        r_pkg_fresh = self.client.get("/v1/rules/r-c-1h/versions/1/constraint-package", headers=host)
        self.assertEqual(r_pkg_fresh.status_code, 200, r_pkg_fresh.text)
        self.assertEqual(r_pkg_fresh.json()["valid_until"], format_utc(exp_parent))

        # After parent expiry (t0 + 30s), before drift worker: direct, scoped, and export all fail closed
        self.clock.set(exp_parent)
        r_child_direct = self.client.post(
            "/v1/evaluations",
            json={
                "run_id": "run-standalone-2",
                "rule_id": "r-c-1h",
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 4000,
                "scope_path": "base/tool:refund.reserve/workflow:vip",
            },
            headers=host,
        )
        self.assertEqual(r_child_direct.status_code, 200)
        self.assertEqual(r_child_direct.json()["decision"], "NO_ADVICE")
        self.assertEqual(r_child_direct.json()["reason"], "STALE")
        self.assertEqual(r_child_direct.json()["source_valid_until"], format_utc(exp_parent))

        r_child_scoped = self.client.post(
            "/v1/evaluations",
            json={
                "run_id": "run-standalone-3",
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 4000,
                "scope_path": "base/tool:refund.reserve/workflow:vip",
            },
            headers=host,
        )
        self.assertEqual(r_child_scoped.status_code, 200)
        self.assertEqual(r_child_scoped.json()["decision"], "NO_ADVICE")
        self.assertEqual(r_child_scoped.json()["reason"], "STALE")

        r_pkg_stale = self.client.get("/v1/rules/r-c-1h/versions/1/constraint-package", headers=host)
        self._assert_error_envelope(r_pkg_stale, status_code=409, code="STALE_SOURCE")

        # --- Finding 2: duplicate case_id rejected (409) & under-filled cohort finalize rejected (409) ---
        r_bad_coh = self.client.post(
            "/v1/cohorts",
            json={
                "cohort_id": "coh-invalid-min",
                "rule_id": "r-p-30s",
                "candidate_version": 1,
                "use_case": "review",
                "model_revision": "m1",
                "tool_set": ["refund.reserve"],
                "source_id": "src-p-30s",
                "source_revision": 1,
                "target_population": "all",
                "sample_count": 10,
                "min_pairs": 20,
            },
            headers=rev,
        )
        self.assertEqual(r_bad_coh.status_code, 422)

        self.assertEqual(
            self.client.post(
                "/v1/cohorts",
                json={
                    "cohort_id": "coh-v011-100",
                    "rule_id": "r-p-30s",
                    "candidate_version": 1,
                    "use_case": "review",
                    "model_revision": "m1",
                    "tool_set": ["refund.reserve"],
                    "source_id": "src-p-30s",
                    "source_revision": 1,
                    "target_population": "all",
                    "sample_count": 100,
                    "min_pairs": 20,
                },
                headers=rev,
            ).status_code,
            201,
        )
        dup_batch = {
            "pairs": [
                {
                    "pair_id": f"p-dup-{i}",
                    "case_id": "case-same",
                    "split": "EVAL",
                    "split_group": "g-same",
                    "branch_order": "WITH_FIRST",
                    "inputs_equivalent": True,
                    "with_advice_correct": True,
                    "without_advice_correct": False,
                }
                for i in range(20)
            ]
        }
        r_dup_case = self.client.post("/v1/cohorts/coh-v011-100/pairs", json=dup_batch, headers=rev)
        self._assert_error_envelope(r_dup_case, status_code=409, code="DUPLICATE_CASE_ID")

        distinct_20 = {
            "pairs": [
                {
                    "pair_id": f"p-dist-{i}",
                    "case_id": f"case-dist-{i}",
                    "split": "EVAL",
                    "split_group": f"g-dist-{i}",
                    "branch_order": "WITH_FIRST",
                    "inputs_equivalent": True,
                    "with_advice_correct": True,
                    "without_advice_correct": False,
                }
                for i in range(20)
            ]
        }
        self.assertEqual(
            self.client.post("/v1/cohorts/coh-v011-100/pairs", json=distinct_20, headers=rev).status_code,
            200,
        )
        r_underfilled = self.client.post("/v1/cohorts/coh-v011-100/finalize", headers=rev)
        self._assert_error_envelope(r_underfilled, status_code=409, code="COHORT_SAMPLE_COUNT_MISMATCH")

        # --- Finding 3: standalone host events + epoch.resolved + operation.reserved all accepted ---
        for idx, (hdrs, prod, ev_type) in enumerate(
            [
                (host_prod, "host", "tool.observed"),
                (epoch_prod, "epoch", "epoch.resolved"),
                (epoch_prod, "epoch", "operation.reserved"),
            ],
            start=1,
        ):
            r_ev = self.client.post(
                "/v1/events",
                json={
                    "v": 1,
                    "tenant_id": "acme",
                    "producer": prod,
                    "stream_id": f"stream-v011-{idx}",
                    "seq": 1,
                    "event_id": f"evt-v011-{idx}",
                    "run_id": f"run-v011-{idx}",
                    "occurred_at": format_utc(base_now),
                    "type": ev_type,
                    "data": {"tool": "refund.reserve"},
                },
                headers=hdrs,
            )
            self.assertEqual(r_ev.status_code, 202, r_ev.text)


if __name__ == "__main__":
    unittest.main()
