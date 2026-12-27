"""Dedicated scoped warm-evaluation latency benchmark (Spec §9.3 & CONTRACT-01: p95 < 25 ms)."""

from __future__ import annotations

import math
import time
import unittest
from dataclasses import dataclass
from datetime import timedelta

from memvm.api.app import create_app
from memvm.auth.principal import HMACJWTVerifier, mint_hmac_jwt
from memvm.observability.metrics import MetricsRegistry
from memvm.storage.protocol import FakeClock
from memvm.storage.sqlite import SQLiteRepository
from tests.asgi_client import ASGITestClient

_BENCH_SECRET = "memvm-benchmark-jwt-secret"
_BENCH_ISSUER = "memvm-bench"
_BENCH_AUDIENCE = "memvm-api"


@dataclass(frozen=True)
class BenchmarkReport:
    """Structured scoped benchmark report with explicit environment and timing boundary."""

    backend: str
    runner: str
    concurrency: int
    dataset: str
    timing_boundary: str
    warmup_calls: int
    measured_calls: int
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float

    def format_summary(self) -> str:
        return (
            f"MemVM Warm Evaluation Benchmark | backend={self.backend} | runner={self.runner} | "
            f"concurrency={self.concurrency} | dataset={self.dataset} | "
            f"boundary={self.timing_boundary} | warmup={self.warmup_calls} | "
            f"n={self.measured_calls} | min={self.min_ms:.3f}ms p50={self.p50_ms:.3f}ms "
            f"p95={self.p95_ms:.3f}ms p99={self.p99_ms:.3f}ms max={self.max_ms:.3f}ms"
        )


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute nearest-rank percentile on a non-empty ascending list of floats."""
    if not sorted_values:
        raise ValueError("sorted_values must be non-empty")
    rank = max(1, min(len(sorted_values), math.ceil((pct / 100.0) * len(sorted_values))))
    return sorted_values[rank - 1]


def run_warm_evaluation_benchmark(
    *,
    warmup_calls: int = 10,
    measured_calls: int = 200,
) -> BenchmarkReport:
    """Measure warm POST /v1/evaluations latency on SQLite :memory: via ASGITestClient."""
    if warmup_calls < 0 or measured_calls < 1:
        raise ValueError("warmup_calls must be >= 0 and measured_calls must be >= 1")

    repo = SQLiteRepository(":memory:")
    repo.apply_migrations()
    clock = FakeClock("2026-12-26T12:00:00Z")
    metrics = MetricsRegistry()
    verifier = HMACJWTVerifier(
        secret=_BENCH_SECRET,
        issuer=_BENCH_ISSUER,
        audience=_BENCH_AUDIENCE,
        clock=clock,
    )
    app = create_app(repo=repo, auth_verifier=verifier, clock=clock, metrics=metrics)
    client = ASGITestClient(app)

    try:
        tenant_id = "bench-tenant"
        exp = clock.now() + timedelta(days=7)

        pub_token = mint_hmac_jwt(
            _BENCH_SECRET,
            tenant_id=tenant_id,
            subject="bench-pub",
            roles=["publisher"],
            exp=exp,
            issuer=_BENCH_ISSUER,
            audience=_BENCH_AUDIENCE,
        )
        rev_token = mint_hmac_jwt(
            _BENCH_SECRET,
            tenant_id=tenant_id,
            subject="bench-rev",
            roles=["reviewer"],
            exp=exp,
            issuer=_BENCH_ISSUER,
            audience=_BENCH_AUDIENCE,
        )
        # Pre-mint host JWT strictly OUTSIDE the measured timing boundary
        host_token = mint_hmac_jwt(
            _BENCH_SECRET,
            tenant_id=tenant_id,
            subject="bench-host",
            roles=["host"],
            exp=exp,
            issuer=_BENCH_ISSUER,
            audience=_BENCH_AUDIENCE,
        )
        pub_headers = {"Authorization": f"Bearer {pub_token}"}
        rev_headers = {"Authorization": f"Bearer {rev_token}"}
        host_headers = {"Authorization": f"Bearer {host_token}"}

        # Seed 1 source revision and 1 ACTIVE rule
        r_src = client.put(
            "/v1/sources/ord-7",
            headers=pub_headers,
            json={
                "revision": 1,
                "threshold_minor": 5000,
                "valid_until": "2027-01-10T00:00:00Z",
                "metadata": {"currency": "USD", "clause_ref": "ord-7"},
            },
        )
        if r_src.status_code != 201:
            raise RuntimeError(f"Benchmark setup source publish failed: {r_src.text}")

        r_rule = client.put(
            "/v1/rules/refund-high/versions/1",
            headers=pub_headers,
            json={
                "source_id": "ord-7",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "SUGGEST_REVIEW",
                "scope_path": "base/tool:refund.reserve",
            },
        )
        if r_rule.status_code != 201:
            raise RuntimeError(f"Benchmark setup rule compile failed: {r_rule.text}")

        r_prom = client.put(
            "/v1/rules/refund-high/versions/1/transitions/tx-bench-1",
            headers=rev_headers,
            json={
                "expected_state": "SHADOW",
                "target_state": "ACTIVE",
                "review_id": "rev-bench-1",
            },
        )
        if r_prom.status_code != 200:
            raise RuntimeError(f"Benchmark setup promotion failed: {r_prom.text}")

        eval_payload = {
            "rule_id": "refund-high",
            "tool": "refund.reserve",
            "currency": "USD",
            "amount_minor": 7000,
            "scope_path": "base/tool:refund.reserve",
        }

        # Warm-up calls
        for _ in range(warmup_calls):
            w_resp = client.post("/v1/evaluations", headers=host_headers, json=eval_payload)
            if w_resp.status_code != 200 or w_resp.json().get("reason") != "MATCH":
                raise RuntimeError(f"Warmup evaluation failed: {w_resp.status_code} {w_resp.text}")

        # Measured calls (JWT already minted)
        durations_ms: list[float] = []
        for _ in range(measured_calls):
            t0 = time.perf_counter()
            resp = client.post("/v1/evaluations", headers=host_headers, json=eval_payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status_code != 200:
                raise RuntimeError(f"Evaluation failed: {resp.status_code} {resp.text}")
            body = resp.json()
            if body.get("decision") != "SUGGEST_REVIEW" or body.get("reason") != "MATCH":
                raise RuntimeError(f"Unexpected benchmark verdict: {body}")
            durations_ms.append(elapsed_ms)

        durations_ms.sort()
        return BenchmarkReport(
            backend="SQLite :memory:",
            runner="ASGITestClient",
            concurrency=1,
            dataset="1 active rule",
            timing_boundary=(
                f"{measured_calls} warm POST /v1/evaluations calls excluding JWT minting"
            ),
            warmup_calls=warmup_calls,
            measured_calls=measured_calls,
            min_ms=durations_ms[0],
            p50_ms=_percentile(durations_ms, 50.0),
            p95_ms=_percentile(durations_ms, 95.0),
            p99_ms=_percentile(durations_ms, 99.0),
            max_ms=durations_ms[-1],
        )
    finally:
        client.close()
        repo.close()


class TestWarmEvaluationLatencyBenchmark(unittest.TestCase):
    """Scoped warm POST /v1/evaluations p95 < 25 ms pilot target verification."""

    def test_warm_evaluation_p95_under_25ms(self) -> None:
        report = run_warm_evaluation_benchmark(warmup_calls=10, measured_calls=200)
        self.assertEqual(report.backend, "SQLite :memory:")
        self.assertEqual(report.runner, "ASGITestClient")
        self.assertEqual(report.concurrency, 1)
        self.assertEqual(report.dataset, "1 active rule")
        self.assertEqual(report.warmup_calls, 10)
        self.assertEqual(report.measured_calls, 200)
        self.assertLessEqual(report.min_ms, report.p50_ms)
        self.assertLessEqual(report.p50_ms, report.p95_ms)
        self.assertLessEqual(report.p95_ms, report.p99_ms)
        self.assertLessEqual(report.p99_ms, report.max_ms)
        self.assertLess(
            report.p95_ms,
            25.0,
            msg=f"Warm evaluation p95 exceeded 25 ms target: {report.format_summary()}",
        )


if __name__ == "__main__":
    print(run_warm_evaluation_benchmark().format_summary())
