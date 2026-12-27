"""Tests for authentication (HS256 JWT + opt-in local headers), RBAC, safe-label Prometheus metrics, structured logging, and OpenTelemetry spans."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import threading
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock

from memvm.auth.principal import (
    VALID_ROLES,
    AuthVerifier,
    HMACJWTVerifier,
    LocalHeaderVerifier,
    Principal,
    mint_hmac_jwt,
    require_role,
)
from memvm.core.errors import ForbiddenError, UnauthorizedError
from memvm.core.events import DISALLOWED_DATA_KEYS
from memvm.core.models import EvaluationDecision, EvaluationReason
from memvm.observability.metrics import (
    EVALUATION_DURATION_MS_BUCKETS,
    FORBIDDEN_METRIC_LABELS,
    SOURCE_AGE_SECONDS_BUCKETS,
    MetricsRegistry,
    emit_structured_log,
    sanitize_span_attributes,
    start_span,
)
from memvm.storage.protocol import FakeClock


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _raw_jwt(header: dict[str, Any], payload: dict[str, Any], secret: bytes | None) -> str:
    h = _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h}.{p}".encode("ascii")
    if secret is None:
        sig = ""
    else:
        sig = _b64url(hmac.new(secret, signing_input, hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


class TestAuthAndObservability(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        self.clock = FakeClock(self.now)
        self.secret = "super-secret-hmac-key-for-tests-only"
        self.issuer = "https://auth.memvm.example"
        self.audience = "memvm-v1"
        self.verifier = HMACJWTVerifier(
            secret=self.secret,
            issuer=self.issuer,
            audience=self.audience,
            clock=self.clock,
        )

    def _mint(self, **overrides: Any) -> str:
        params: dict[str, Any] = {
            "secret": self.secret,
            "tenant_id": "acme",
            "subject": "alice@acme.example",
            "roles": ["publisher", "reviewer"],
            "issuer": self.issuer,
            "audience": self.audience,
            "exp": self.now + timedelta(minutes=5),
        }
        params.update(overrides)
        return mint_hmac_jwt(**params)

    # ------------------------------------------------------------------
    # HS256 JWT Authentication
    # ------------------------------------------------------------------

    def test_valid_hs256_jwt_and_case_insensitive_headers(self) -> None:
        token = self._mint(producer="case_adapter")
        self.assertIsInstance(self.verifier, AuthVerifier)

        for header_name, scheme in (
            ("Authorization", "Bearer"),
            ("authorization", "Bearer"),
            ("AUTHORIZATION", "bearer"),
        ):
            with self.subTest(header_name=header_name, scheme=scheme):
                principal = self.verifier.authenticate({header_name: f"{scheme} {token}"})
                self.assertEqual(principal.tenant_id, "acme")
                self.assertEqual(principal.subject, "alice@acme.example")
                self.assertEqual(principal.roles, frozenset({"publisher", "reviewer"}))
                self.assertEqual(principal.producer, "case_adapter")

    def test_valid_jwt_with_list_audience_and_omitted_producer(self) -> None:
        token = self._mint(audience=["other-service", self.audience], producer=None)
        principal = self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(principal.tenant_id, "acme")
        self.assertIsNone(principal.producer)

    def test_valid_jwt_with_non_ascii_utf8_secret(self) -> None:
        utf8_secret = "cl\u00e9-secr\u00e8te-\U0001f511"
        verifier = HMACJWTVerifier(
            secret=utf8_secret,
            issuer=self.issuer,
            audience=self.audience,
            clock=self.clock,
        )
        token = mint_hmac_jwt(
            utf8_secret,
            tenant_id="acme",
            subject="svc:host-1",
            roles=["host"],
            issuer=self.issuer,
            audience=self.audience,
            exp=self.now + timedelta(seconds=60),
        )
        principal = verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(principal.subject, "svc:host-1")
        self.assertEqual(principal.roles, frozenset({"host"}))

    def test_jwt_verifier_repr_omits_secret(self) -> None:
        rendered = repr(self.verifier)
        self.assertNotIn(self.secret, rendered)
        self.assertIn(self.issuer, rendered)
        self.assertIn(self.audience, rendered)

    def test_jwt_exp_strict_rfc7519_boundary(self) -> None:
        exp_ts = int(self.now.timestamp()) + 10
        token = self._mint(exp=exp_ts)

        # 1 microsecond before exp -> VALID
        self.clock.set(datetime.fromtimestamp(exp_ts, tz=UTC) - timedelta(microseconds=1))
        principal = self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(principal.tenant_id, "acme")

        # Exact now == exp -> 401 TOKEN_EXPIRED
        self.clock.set(datetime.fromtimestamp(exp_ts, tz=UTC))
        with self.assertRaises(UnauthorizedError) as ctx_eq:
            self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(ctx_eq.exception.status_code, 401)
        self.assertEqual(ctx_eq.exception.code, "TOKEN_EXPIRED")

        # 1 microsecond after exp -> 401 TOKEN_EXPIRED
        self.clock.advance_us(1)
        with self.assertRaises(UnauthorizedError) as ctx_gt:
            self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(ctx_gt.exception.status_code, 401)
        self.assertEqual(ctx_gt.exception.code, "TOKEN_EXPIRED")

    def test_jwt_float_exp_boundary(self) -> None:
        exp_float = self.now.timestamp() + 0.5
        token = self._mint(exp=exp_float)

        self.clock.set(self.now + timedelta(microseconds=499_999))
        principal = self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(principal.tenant_id, "acme")

        self.clock.set(self.now + timedelta(microseconds=500_000))
        with self.assertRaises(UnauthorizedError) as ctx:
            self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.code, "TOKEN_EXPIRED")

    def test_jwt_wrong_issuer_returns_401(self) -> None:
        token = self._mint(issuer="https://evil.example")
        with self.assertRaises(UnauthorizedError) as ctx:
            self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.code, "INVALID_ISSUER")

    def test_jwt_wrong_audience_returns_401(self) -> None:
        for bad_aud in ("other-api", ["other-api"], [], [self.audience, 123], 123):
            with self.subTest(bad_aud=bad_aud):
                payload = {
                    "iss": self.issuer,
                    "aud": bad_aud,
                    "sub": "alice",
                    "tenant_id": "acme",
                    "roles": ["host"],
                    "exp": int(self.now.timestamp()) + 300,
                }
                token = _raw_jwt({"alg": "HS256", "typ": "JWT"}, payload, self.secret.encode("utf-8"))
                with self.assertRaises(UnauthorizedError) as ctx:
                    self.verifier.authenticate({"Authorization": f"Bearer {token}"})
                self.assertEqual(ctx.exception.status_code, 401)
                self.assertEqual(ctx.exception.code, "INVALID_AUDIENCE")

    def test_jwt_wrong_signature_and_non_ascii_signature_return_401(self) -> None:
        wrong_secret_token = self._mint(secret="completely-different-secret")
        with self.assertRaises(UnauthorizedError) as ctx:
            self.verifier.authenticate({"Authorization": f"Bearer {wrong_secret_token}"})
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertNotIn(self.secret, ctx.exception.message)
        self.assertNotIn(wrong_secret_token, ctx.exception.message)

        # Tampered payload
        good = self._mint()
        h, p, s = good.split(".")
        tampered_payload = _b64url(
            json.dumps(
                {
                    "iss": self.issuer,
                    "aud": self.audience,
                    "sub": "mallory",
                    "tenant_id": "other-tenant",
                    "roles": ["publisher"],
                    "exp": int(self.now.timestamp()) + 300,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        with self.assertRaises(UnauthorizedError) as ctx_tamper:
            self.verifier.authenticate({"Authorization": f"Bearer {h}.{tampered_payload}.{s}"})
        self.assertEqual(ctx_tamper.exception.status_code, 401)

        # Non-ASCII signature must NEVER crash hmac.compare_digest with TypeError
        non_ascii_token = f"{h}.{p}.non-ascii-\u00e9-\U0001f680"
        with self.assertRaises(UnauthorizedError) as ctx_non_ascii:
            self.verifier.authenticate({"Authorization": f"Bearer {non_ascii_token}"})
        self.assertEqual(ctx_non_ascii.exception.status_code, 401)

    def test_jwt_rejects_disallowed_algorithms(self) -> None:
        base_payload = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": "alice",
            "tenant_id": "acme",
            "roles": ["host"],
            "exp": int(self.now.timestamp()) + 300,
        }
        for header in (
            {"alg": "none", "typ": "JWT"},
            {"alg": "None", "typ": "JWT"},
            {"alg": "HS384", "typ": "JWT"},
            {"alg": "RS256", "typ": "JWT"},
            {"typ": "JWT"},
            {"alg": 256},
        ):
            with self.subTest(header=header):
                token = _raw_jwt(header, base_payload, self.secret.encode("utf-8"))
                with self.assertRaises(UnauthorizedError) as ctx:
                    self.verifier.authenticate({"Authorization": f"Bearer {token}"})
                self.assertEqual(ctx.exception.status_code, 401)

    def test_jwt_rejects_missing_or_malformed_headers_and_structure(self) -> None:
        good = self._mint()
        bad_header_maps: list[dict[str, str]] = [
            {},
            {"Authorization": ""},
            {"Authorization": "Basic dXNlcjpwYXNz"},
            {"Authorization": "Bearer"},
            {"Authorization": "Bearer   "},
            {"Authorization": f"Bearer {good} extra"},
            {"Authorization": f"Bearer {good}\r\nX-Injected: 1"},
            {"Authorization": f"Bearer {good}", "authorization": f"Bearer {good}"},
            {"Authorization": "Bearer only.two"},
            {"Authorization": "Bearer a.b.c.d"},
            {"Authorization": "Bearer .."},
            {"Authorization": "Bearer not+valid/b64=.payload.sig"},
            {"Authorization": f"Bearer {_b64url(b'not-json')}.{_b64url(b'{}')}.sig"},
            {"Authorization": f"Bearer {_b64url(b'[]')}.{_b64url(b'{}')}.sig"},
        ]
        for hdrs in bad_header_maps:
            with self.subTest(hdrs=hdrs):
                with self.assertRaises(UnauthorizedError) as ctx:
                    self.verifier.authenticate(hdrs)
                self.assertEqual(ctx.exception.status_code, 401)

    def test_jwt_rejects_invalid_claims_and_bool_or_nonfinite_exp(self) -> None:
        valid_exp = int(self.now.timestamp()) + 300
        base = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": "alice",
            "tenant_id": "acme",
            "roles": ["host"],
            "exp": valid_exp,
        }
        mutations: list[dict[str, Any]] = [
            {"exp": True},
            {"exp": False},
            {"exp": str(valid_exp)},
            {"exp": None},
            {"sub": ""},
            {"sub": "alice\nbob"},
            {"sub": "alice bob"},
            {"sub": 123},
            {"tenant_id": ""},
            {"tenant_id": "acme/other"},
            {"tenant_id": "acme\x00"},
            {"tenant_id": "a" * 129},
            {"roles": "host"},
            {"roles": None},
            {"roles": ["host", ""]},
            {"roles": ["host", 1]},
            {"roles": ["bad\nrole"]},
            {"producer": ""},
            {"producer": "bad producer"},
            {"producer": 42},
            {"nbf": valid_exp},  # future nbf
            {"nbf": True},
            {"iat": True},
        ]
        for mod in mutations:
            with self.subTest(mod=mod):
                payload = dict(base)
                payload.update(mod)
                token = _raw_jwt({"alg": "HS256", "typ": "JWT"}, payload, self.secret.encode("utf-8"))
                with self.assertRaises(UnauthorizedError) as ctx:
                    self.verifier.authenticate({"Authorization": f"Bearer {token}"})
                self.assertEqual(ctx.exception.status_code, 401)

        # Raw JSON containing NaN/Infinity in exp
        h = _b64url(b'{"alg":"HS256","typ":"JWT"}')
        p_nan = _b64url(
            f'{{"iss":"{self.issuer}","aud":"{self.audience}","sub":"alice","tenant_id":"acme","roles":["host"],"exp":Infinity}}'.encode()
        )
        sig = _b64url(
            hmac.new(
                self.secret.encode("utf-8"),
                f"{h}.{p_nan}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        with self.assertRaises(UnauthorizedError) as ctx_inf:
            self.verifier.authenticate({"Authorization": f"Bearer {h}.{p_nan}.{sig}"})
        self.assertEqual(ctx_inf.exception.status_code, 401)

    def test_jwt_empty_roles_authenticates_then_fails_require_role_with_403(self) -> None:
        token = self._mint(roles=[])
        principal = self.verifier.authenticate({"Authorization": f"Bearer {token}"})
        self.assertEqual(principal.roles, frozenset())
        with self.assertRaises(ForbiddenError) as ctx:
            require_role(principal, {"publisher"})
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_ROLE")
        self.assertFalse(ctx.exception.security_event)

    # ------------------------------------------------------------------
    # LocalHeaderVerifier (opt-in local/test verifier)
    # ------------------------------------------------------------------

    def test_local_header_verifier_valid_and_case_insensitive(self) -> None:
        local = LocalHeaderVerifier()
        self.assertIsInstance(local, AuthVerifier)

        p1 = local.authenticate(
            {
                "X-Auth-Tenant": "acme",
                "X-Auth-Subject": "dev-user",
                "X-Auth-Roles": "publisher, reviewer",
                "X-Auth-Producer": "case_adapter",
            }
        )
        self.assertEqual(p1.tenant_id, "acme")
        self.assertEqual(p1.subject, "dev-user")
        self.assertEqual(p1.roles, frozenset({"publisher", "reviewer"}))
        self.assertEqual(p1.producer, "case_adapter")

        p2 = local.authenticate(
            {
                "x-auth-tenant": "acme",
                "x-auth-subject": "host-1",
                "x-auth-roles": "host",
            }
        )
        self.assertEqual(p2.roles, frozenset({"host"}))
        self.assertIsNone(p2.producer)

    def test_local_header_verifier_rejects_missing_or_invalid_headers(self) -> None:
        local = LocalHeaderVerifier()
        bad_cases = [
            {"X-Auth-Subject": "alice", "X-Auth-Roles": "host"},
            {"X-Auth-Tenant": "acme", "X-Auth-Roles": "host"},
            {"X-Auth-Tenant": "acme", "X-Auth-Subject": "alice"},
            {"X-Auth-Tenant": "acme", "X-Auth-Subject": "alice", "X-Auth-Roles": ""},
            {"X-Auth-Tenant": "acme", "X-Auth-Subject": "alice", "X-Auth-Roles": " , "},
            {"X-Auth-Tenant": "acme\n", "X-Auth-Subject": "alice", "X-Auth-Roles": "host"},
            {"X-Auth-Tenant": "acme", "X-Auth-Subject": "alice", "X-Auth-Roles": "host", "X-Auth-Producer": "bad prod"},
            {
                "X-Auth-Tenant": "acme",
                "x-auth-tenant": "other",
                "X-Auth-Subject": "alice",
                "X-Auth-Roles": "host",
            },
        ]
        for hdrs in bad_cases:
            with self.subTest(hdrs=hdrs):
                with self.assertRaises(UnauthorizedError) as ctx:
                    local.authenticate(hdrs)
                self.assertEqual(ctx.exception.status_code, 401)

    # ------------------------------------------------------------------
    # RBAC require_role
    # ------------------------------------------------------------------

    def test_require_role_allows_matching_and_rejects_missing_with_403(self) -> None:
        self.assertEqual(
            VALID_ROLES,
            frozenset({"publisher", "reviewer", "host", "auditor", "event_producer"}),
        )
        principal = Principal(
            tenant_id="acme",
            subject="bob",
            roles=frozenset({"host"}),
        )
        require_role(principal, {"host", "reviewer"})

        with self.assertRaises(ForbiddenError) as ctx:
            require_role(principal, {"publisher"})
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_ROLE")
        self.assertFalse(ctx.exception.security_event)

        with self.assertRaises(TypeError):
            require_role(principal, "host")  # type: ignore[arg-type]

    # ------------------------------------------------------------------
    # MetricsRegistry: forbidden labels, Spec §9.3 metrics & Prometheus
    # ------------------------------------------------------------------

    def test_forbidden_metric_labels_rejected_at_registration(self) -> None:
        self.assertEqual(
            FORBIDDEN_METRIC_LABELS,
            frozenset({"tenant_id", "order_id", "operation_id"}),
        )
        registry = MetricsRegistry()

        for bad_label in (
            "tenant_id",
            "TENANT_ID",
            "order_id",
            "Order_Id",
            "operation_id",
            "OPERATION_ID",
        ):
            with self.subTest(kind="counter", label=bad_label), self.assertRaises(ValueError):
                registry.register_counter(f"custom_c_{bad_label.lower()}", (bad_label,))
            with self.subTest(kind="histogram", label=bad_label), self.assertRaises(ValueError):
                registry.register_histogram(
                    f"custom_h_{bad_label.lower()}", (1.0, 5.0), (bad_label,)
                )

        # Invalid metric/label shapes & reserved 'le' histogram label
        with self.assertRaises(ValueError):
            registry.register_counter("123invalid", ())
        with self.assertRaises(ValueError):
            registry.register_counter("valid_c", ("1bad",))
        with self.assertRaises(ValueError):
            registry.register_counter("valid_c2", ("dup", "dup"))
        with self.assertRaises(ValueError):
            registry.register_histogram("valid_h", (1.0,), ("le",))
        with self.assertRaises(ValueError):
            registry.register_histogram("valid_h2", (5.0, 1.0), ())
        with self.assertRaises(ValueError):
            registry.register_histogram("valid_h3", (), ())
        with self.assertRaises(TypeError):
            registry.register_counter("valid_c3", "decision")  # type: ignore[arg-type]

    def test_preregistered_spec_metrics_and_prometheus_rendering(self) -> None:
        self.assertEqual(
            EVALUATION_DURATION_MS_BUCKETS,
            (1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 1000.0),
        )
        self.assertEqual(
            SOURCE_AGE_SECONDS_BUCKETS,
            (1.0, 60.0, 300.0, 3600.0, 86400.0, 604800.0),
        )
        registry = MetricsRegistry()
        registry.inc_evaluation(EvaluationDecision.SUGGEST_REVIEW, EvaluationReason.MATCH)
        registry.inc_evaluation("NO_ADVICE", "STALE", amount=2)
        registry.observe_evaluation_ms(4.5)
        registry.observe_evaluation_ms(1200.0)
        registry.observe_source_age_seconds(120.0)
        registry.inc_shadow_regression()
        registry.inc_advisory_timeout(3)
        registry.inc_worker_job("EVAL_COHORT", "COMPLETED")

        text = registry.render_prometheus()

        # All 6 Spec §9.3 metric families present with valid TYPE lines
        for name, mtype in (
            ("memvm_evaluations_total", "counter"),
            ("memvm_evaluation_duration_ms", "histogram"),
            ("memvm_source_age_seconds", "histogram"),
            ("memvm_shadow_regressions_total", "counter"),
            ("memvm_advisory_timeouts_total", "counter"),
            ("memvm_worker_jobs_total", "counter"),
        ):
            self.assertIn(f"# TYPE {name} {mtype}", text)

        self.assertIn(
            'memvm_evaluations_total{decision="SUGGEST_REVIEW",reason="MATCH"} 1', text
        )
        self.assertIn('memvm_evaluations_total{decision="NO_ADVICE",reason="STALE"} 2', text)
        self.assertIn("memvm_shadow_regressions_total 1", text)
        self.assertIn("memvm_advisory_timeouts_total 3", text)
        self.assertIn('memvm_worker_jobs_total{job_type="EVAL_COHORT",status="COMPLETED"} 1', text)

        # Cumulative histogram checks for 4.5 ms and 1200.0 ms
        self.assertIn('memvm_evaluation_duration_ms_bucket{le="1.0"} 0', text)
        self.assertIn('memvm_evaluation_duration_ms_bucket{le="5.0"} 1', text)
        self.assertIn('memvm_evaluation_duration_ms_bucket{le="1000.0"} 1', text)
        self.assertIn('memvm_evaluation_duration_ms_bucket{le="+Inf"} 2', text)
        self.assertIn("memvm_evaluation_duration_ms_sum 1204.5", text)
        self.assertIn("memvm_evaluation_duration_ms_count 2", text)

        # Source age histogram check for 120.0s
        self.assertIn('memvm_source_age_seconds_bucket{le="60.0"} 0', text)
        self.assertIn('memvm_source_age_seconds_bucket{le="300.0"} 1', text)
        self.assertIn('memvm_source_age_seconds_bucket{le="+Inf"} 1', text)
        self.assertIn("memvm_source_age_seconds_sum 120.0", text)
        self.assertIn("memvm_source_age_seconds_count 1", text)

        # Forbidden labels NEVER appear in Prometheus exposition
        for forbidden in FORBIDDEN_METRIC_LABELS:
            self.assertNotIn(f"{forbidden}=", text)

    def test_prometheus_label_escaping_and_thread_safety(self) -> None:
        registry = MetricsRegistry()
        registry.inc_worker_job("DRIFT_PROBE", 'err"quote\\slash\nnewline')
        rendered = registry.render_prometheus()
        self.assertIn(
            'memvm_worker_jobs_total{job_type="DRIFT_PROBE",status="err\\"quote\\\\slash\\nnewline"} 1',
            rendered,
        )

        # Reject invalid numeric values
        with self.assertRaises(ValueError):
            registry.observe_evaluation_ms(-1.0)
        with self.assertRaises(ValueError):
            registry.observe_evaluation_ms(float("nan"))
        with self.assertRaises(ValueError):
            registry.observe_evaluation_ms(True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            registry.inc_shadow_regression(-1)

        # Concurrent multi-threaded safety check
        conc_registry = MetricsRegistry()
        threads: list[threading.Thread] = []

        def worker() -> None:
            for _ in range(50):
                conc_registry.inc_evaluation("SUGGEST_REVIEW", "MATCH")
                conc_registry.observe_evaluation_ms(2.0)

        for _ in range(8):
            t = threading.Thread(target=worker)
            threads.append(t)
            t.start()
        for t in threads:
            t.join()

        out = conc_registry.render_prometheus()
        self.assertIn('memvm_evaluations_total{decision="SUGGEST_REVIEW",reason="MATCH"} 400', out)
        self.assertIn("memvm_evaluation_duration_ms_count 400", out)
        self.assertIn("memvm_evaluation_duration_ms_sum 800.0", out)

    # ------------------------------------------------------------------
    # Structured JSON Logging
    # ------------------------------------------------------------------

    def test_emit_structured_log_contains_trace_id_and_strips_disallowed_secrets(self) -> None:
        secret_marker = "SYNTHETIC-SECRET-DO-NOT-LEAK-991"
        line = emit_structured_log(
            "rule.evaluated",
            trace_id="trace-abc-123",
            decision="SUGGEST_REVIEW",
            reason="MATCH",
            latency_ms=3.25,
            occurred_at=self.now,
            prompt=secret_marker,
            raw_reasoning=secret_marker,
            api_key=secret_marker,
            password=secret_marker,
            token=secret_marker,
            secret=secret_marker,
            authorization=secret_marker,
            nested={
                "safe_key": "ok",
                "Authorization": f"Bearer {secret_marker}",
                "deep_list": [
                    {"API_KEY": secret_marker, "status": "ok"},
                    {"  Secret  ": secret_marker, "Prompt": secret_marker},
                ],
            },
        )

        # Single-line valid JSON
        self.assertNotIn("\n", line)
        parsed = json.loads(line)
        self.assertEqual(parsed["event"], "rule.evaluated")
        self.assertEqual(parsed["trace_id"], "trace-abc-123")
        self.assertEqual(parsed["decision"], "SUGGEST_REVIEW")
        self.assertEqual(parsed["reason"], "MATCH")
        self.assertEqual(parsed["latency_ms"], 3.25)
        self.assertEqual(parsed["occurred_at"], "2026-12-26T12:00:00Z")
        self.assertEqual(parsed["nested"]["safe_key"], "ok")
        self.assertEqual(parsed["nested"]["deep_list"][0], {"status": "ok"})
        self.assertEqual(parsed["nested"]["deep_list"][1], {})

        # Zero secret keys or marker values anywhere in output
        self.assertNotIn(secret_marker, line)
        for key in DISALLOWED_DATA_KEYS:
            self.assertNotIn(key, parsed)
            self.assertNotIn(key, parsed["nested"])

    def test_emit_structured_log_omits_trace_id_when_absent_and_emits_to_logger(self) -> None:
        records: list[str] = []

        class _ListHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record.getMessage())

        logger = logging.getLogger("memvm.structured")
        handler = _ListHandler()
        logger.addHandler(handler)
        prev_level = logger.level
        logger.setLevel(logging.INFO)
        try:
            line = emit_structured_log(
                "worker.job",
                job_type="DRIFT_PROBE",
                nan_val=float("nan"),
            )
        finally:
            logger.removeHandler(handler)
            logger.setLevel(prev_level)

        parsed = json.loads(line)
        self.assertEqual(parsed["event"], "worker.job")
        self.assertNotIn("trace_id", parsed)
        self.assertEqual(parsed["job_type"], "DRIFT_PROBE")
        self.assertEqual(records, [line])

    # ------------------------------------------------------------------
    # OpenTelemetry Span Helper
    # ------------------------------------------------------------------

    def test_start_span_strips_forbidden_labels_and_secrets(self) -> None:
        captured: dict[str, Any] = {}

        class _FakeTracer:
            @contextmanager
            def start_as_current_span(
                self, name: str, attributes: dict[str, Any] | None = None
            ):
                captured["name"] = name
                captured["attributes"] = dict(attributes or {})
                yield object()

        safe_direct = sanitize_span_attributes(
            {
                "decision": "MATCH",
                "tenant_id": "acme",
                "order_id": "ord-7",
                "operation_id": "op-1",
                "memvm.tenant_id": "acme",
                "api_key": "sk-secret",
                "http.authorization": "Bearer xyz",
                "raw_reasoning": "chain-of-thought",
                "count": 2,
            }
        )
        self.assertEqual(safe_direct, {"decision": "MATCH", "count": 2})

        with (
            mock.patch(
                "memvm.observability.metrics.trace.get_tracer", return_value=_FakeTracer()
            ) as m,
            start_span(
                "memvm.evaluate",
                trace_id="tr-99",
                attributes={
                    "decision": EvaluationDecision.SUGGEST_REVIEW,
                    "tenant_id": "acme",
                    "order_id": "ord-7",
                    "operation_id": "op-1",
                    "token": "secret-jwt",
                },
            ),
        ):
            pass

        m.assert_called_once_with("memvm")
        self.assertEqual(captured["name"], "memvm.evaluate")
        self.assertEqual(
            captured["attributes"],
            {"decision": "SUGGEST_REVIEW", "memvm.trace_id": "tr-99"},
        )

        # Also works cleanly against real opentelemetry.trace.get_tracer("memvm")
        with start_span("memvm.health", trace_id="tr-real", attributes={"ok": True}) as span:
            self.assertIsNotNone(span)

    def test_start_span_sanitizes_nested_secret_values_in_attributes(self) -> None:
        secret_marker = "NESTED-SPAN-SECRET-42"
        safe = sanitize_span_attributes(
            {
                "debug": [
                    {
                        "Authorization": f"Bearer {secret_marker}",
                        "tenant_id": "acme",
                        "order_id": "ord-7",
                        "operation_id": "op-1",
                        "status": "ok",
                    }
                ]
            }
        )
        self.assertEqual(safe, {"debug": '[{"status":"ok"}]'})
        self.assertNotIn(secret_marker, safe["debug"])
        self.assertNotIn("acme", safe["debug"])

    def test_custom_labelled_histogram_and_error_guards(self) -> None:
        registry = MetricsRegistry()
        registry.register_histogram("memvm_custom_latency_ms", (1.0, 10.0), ("route",))
        registry.observe_histogram("memvm_custom_latency_ms", 5.0, {"route": "/v1/evaluations"})

        out = registry.render_prometheus()
        self.assertIn("# TYPE memvm_custom_latency_ms histogram", out)
        self.assertIn('memvm_custom_latency_ms_bucket{route="/v1/evaluations",le="1.0"} 0', out)
        self.assertIn('memvm_custom_latency_ms_bucket{route="/v1/evaluations",le="10.0"} 1', out)
        self.assertIn('memvm_custom_latency_ms_bucket{route="/v1/evaluations",le="+Inf"} 1', out)
        self.assertIn('memvm_custom_latency_ms_sum{route="/v1/evaluations"} 5.0', out)
        self.assertIn('memvm_custom_latency_ms_count{route="/v1/evaluations"} 1', out)

        with self.assertRaises(ValueError):
            registry.register_counter("memvm_evaluations_total", ())
        with self.assertRaises(ValueError):
            registry.inc_counter("nonexistent_counter")
        with self.assertRaises(ValueError):
            registry.observe_histogram("nonexistent_hist", 1.0)
        with self.assertRaises(ValueError):
            registry.inc_counter("memvm_evaluations_total", {"decision": "MATCH"})
        with self.assertRaises(ValueError):
            registry.observe_source_age_seconds(-0.1)

    def test_jwt_lone_surrogate_claims_and_segments_return_401(self) -> None:
        h = _b64url(b'{"alg":"HS256","typ":"JWT"}')
        raw_payload = (
            f'{{"iss":"\\ud800","aud":"{self.audience}","sub":"alice",'
            f'"tenant_id":"acme","roles":["host"],"exp":{int(self.now.timestamp()) + 300}}}'
        ).encode()
        p = _b64url(raw_payload)
        sig = _b64url(
            hmac.new(
                self.secret.encode("utf-8"),
                f"{h}.{p}".encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        with self.assertRaises(UnauthorizedError) as ctx:
            self.verifier.authenticate({"Authorization": f"Bearer {h}.{p}.{sig}"})
        self.assertEqual(ctx.exception.status_code, 401)

        with self.assertRaises(UnauthorizedError):
            self.verifier.verify_token(f"{h}.{p}.\ud800")

    def test_structured_log_cycles_dotted_secrets_and_otel_active_trace(self) -> None:
        cyclic: dict[str, Any] = {"ok": True, "http.authorization": "Bearer SECRET-DOT"}
        cyclic["self"] = cyclic
        line = emit_structured_log("debug.event", payload=cyclic)
        self.assertNotIn("SECRET-DOT", line)
        parsed = json.loads(line)
        self.assertEqual(parsed["payload"]["ok"], True)
        self.assertEqual(parsed["payload"]["self"], "<cycle>")
        self.assertNotIn("http.authorization", parsed["payload"])

        # Active recording OTel span propagates trace_id when trace_id=None
        fake_ctx = mock.Mock(is_valid=True, trace_id=0x1234ABCD)
        fake_span = mock.Mock()
        fake_span.get_span_context.return_value = fake_ctx
        with mock.patch("memvm.observability.metrics.trace.get_current_span", return_value=fake_span):
            otel_line = emit_structured_log("otel.event", ok=True)
        self.assertEqual(json.loads(otel_line)["trace_id"], f"{0x1234ABCD:032x}")

    def test_package_top_level_exports(self) -> None:
        import memvm.auth as auth_pkg
        import memvm.observability as obs_pkg

        self.assertIs(auth_pkg.HMACJWTVerifier, HMACJWTVerifier)
        self.assertIs(auth_pkg.LocalHeaderVerifier, LocalHeaderVerifier)
        self.assertIs(auth_pkg.require_role, require_role)
        self.assertIs(auth_pkg.mint_hmac_jwt, mint_hmac_jwt)
        self.assertIs(obs_pkg.MetricsRegistry, MetricsRegistry)
        self.assertIs(obs_pkg.FORBIDDEN_METRIC_LABELS, FORBIDDEN_METRIC_LABELS)
        self.assertIs(obs_pkg.emit_structured_log, emit_structured_log)
        self.assertIs(obs_pkg.start_span, start_span)


if __name__ == "__main__":
    unittest.main()
