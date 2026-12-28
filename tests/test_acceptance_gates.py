"""Full release acceptance gate suite (Spec §10: M-01, M-02, P-01, P-02, PAWL-01, SCOPE-01, CONTRACT-01)."""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from memvm.api.app import create_app
from memvm.auth.principal import HMACJWTVerifier, mint_hmac_jwt
from memvm.core.canonical import format_utc, normalize_utc, sha256_digest
from memvm.core.compiler import RuleCompiler
from memvm.core.guard_export import verify_constraint_package
from memvm.core.lifecycle import LifecycleService
from memvm.core.models import (
    AmountMinor,
    ConstraintPackage,
    EvaluationDecision,
    EvaluationReason,
    EventEnvelope,
    Operator,
    PairRecordInput,
    PairSplit,
    PawlDecision,
    PawlDiagnostic,
    PawlExperimentCreateRequest,
    PawlTrialInput,
    RuleAction,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    StrictModel,
    StrictPositiveInt,
    TransitionRequest,
    TrialMode,
)
from memvm.evaluation.confidence import (
    howard_empirical_bernstein_cs,
    wsr_empirical_bernstein_cs,
)
from memvm.evaluation.pairs import score_cohort
from memvm.evaluation.pawl import PawlWatchdog
from memvm.evaluation.simulation import (
    exact_binomial_upper_alarm,
    run_coverage_simulation,
)
from memvm.observability.metrics import MetricsRegistry
from memvm.storage.protocol import FakeClock, JobEffectBatch, SystemClock
from memvm.storage.sqlite import SQLiteRepository
from memvm.worker.evaluator_worker import EvaluationWorker
from tests.asgi_client import ASGITestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
OPENAPI_CONTRACT_PATH = REPO_ROOT / "contracts" / "memvm-openapi-v0.1.json"
EVENT_SCHEMA_PATH = REPO_ROOT / "contracts" / "shared-event-v1.schema.json"
CANONICAL_DRIFT_FIXTURE_PATH = REPO_ROOT / "examples" / "canonical_ord7_drift.json"
PAIRED_COHORT_FIXTURE_PATH = REPO_ROOT / "examples" / "paired_cohort_sample.jsonl"

_JWT_SECRET = "memvm-acceptance-gate-jwt-secret"
_JWT_ISSUER = "memvm-auth"
_JWT_AUDIENCE = "memvm-api"
_RFC3339_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z")


# ---------------------------------------------------------------------------
# Strict Scenario Fixture Schema (CONTRACT-01 validation of canonical_ord7_drift.json)
# ---------------------------------------------------------------------------


class ScenarioSourceEntry(StrictModel):
    """Strict source publication entry inside canonical_ord7_drift.json."""

    source_id: str = Field(min_length=1, max_length=128)
    request: SourcePublishRequest


class ScenarioRuleEntry(StrictModel):
    """Strict rule compilation entry inside canonical_ord7_drift.json."""

    rule_id: str = Field(min_length=1, max_length=128)
    version: StrictPositiveInt
    input: RuleInput


class ScenarioBoundaryVector(StrictModel):
    """Expected evaluation decision at a specific lifecycle phase of the canonical scenario."""

    name: str = Field(min_length=1, max_length=128)
    phase: Literal["rev1_active", "after_rev2_drift", "rev2_active"]
    rule_id: str | None = None
    tool: str
    currency: str
    amount_minor: AmountMinor
    scope_path: str = "base"
    expected_decision: EvaluationDecision
    expected_reason: EvaluationReason
    expected_rule_version: StrictPositiveInt | None = None
    expected_source_revision: StrictPositiveInt | None = None
    expected_threshold_minor: int | None = None


class CanonicalDriftScenario(StrictModel):
    """Strict scenario schema validating examples/canonical_ord7_drift.json."""

    scenario_id: str = Field(min_length=1, max_length=128)
    description: str = Field(min_length=1, max_length=512)
    reference_now: str
    tenant_id: str = Field(min_length=1, max_length=128)
    case_id: str = Field(min_length=1, max_length=128)
    sources_initial: list[ScenarioSourceEntry] = Field(min_length=2)
    source_drift_update: ScenarioSourceEntry
    rules_initial: list[ScenarioRuleEntry] = Field(min_length=2)
    rule_after_drift: ScenarioRuleEntry
    boundary_vectors: list[ScenarioBoundaryVector] = Field(min_length=6)
    event_envelope: EventEnvelope


# ---------------------------------------------------------------------------
# Test Harness Helpers
# ---------------------------------------------------------------------------


@dataclass
class _Harness:
    repo: SQLiteRepository
    clock: FakeClock
    metrics: MetricsRegistry
    verifier: HMACJWTVerifier
    app: Any
    client: ASGITestClient

    def close(self) -> None:
        self.client.close()
        self.repo.close()

    def auth_headers(
        self,
        *,
        tenant_id: str,
        subject: str,
        roles: list[str],
        producer: str | None = None,
        exp: datetime | None = None,
        issuer: str = _JWT_ISSUER,
        audience: str = _JWT_AUDIENCE,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        resolved_exp = (self.clock.now() + timedelta(days=30)) if exp is None else exp
        token = mint_hmac_jwt(
            _JWT_SECRET,
            tenant_id=tenant_id,
            subject=subject,
            roles=roles,
            exp=resolved_exp,
            issuer=issuer,
            audience=audience,
            producer=producer,
        )
        headers = {"Authorization": f"Bearer {token}"}
        if extra_headers:
            headers.update(extra_headers)
        return headers


def _make_harness(
    *,
    now: str = "2026-12-26T12:00:00Z",
    db_path: str | Path = ":memory:",
    guard_signing_key: str | None = None,
    enforce_pawl_retirement_gate: bool = False,
) -> _Harness:
    repo = SQLiteRepository(db_path)
    repo.apply_migrations()
    clock = FakeClock(now)
    metrics = MetricsRegistry()
    verifier = HMACJWTVerifier(
        secret=_JWT_SECRET,
        issuer=_JWT_ISSUER,
        audience=_JWT_AUDIENCE,
        clock=clock,
    )
    app = create_app(
        repo=repo,
        auth_verifier=verifier,
        clock=clock,
        metrics=metrics,
        guard_signing_key=guard_signing_key,
        enforce_pawl_retirement_gate=enforce_pawl_retirement_gate,
    )
    client = ASGITestClient(app)
    return _Harness(
        repo=repo,
        clock=clock,
        metrics=metrics,
        verifier=verifier,
        app=app,
        client=client,
    )


class _LogCaptureHandler(logging.Handler):
    """Captures formatted log records during secret-redaction checks."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


def _validate_event_against_json_schema(
    event_dict: dict[str, Any], schema: dict[str, Any]
) -> None:
    """Validate event_dict against contracts/shared-event-v1.schema.json (structural + Draft 2020-12)."""
    # Always execute deterministic structural check against schema rules
    if not isinstance(event_dict, dict):
        raise TypeError("Event must be a JSON object")
    required = set(schema["required"])
    props = schema["properties"]
    allowed = set(props.keys())
    actual = set(event_dict.keys())
    if not required.issubset(actual):
        raise AssertionError(f"Missing required event fields: {sorted(required - actual)}")
    if schema.get("additionalProperties") is False and not actual.issubset(allowed):
        raise AssertionError(f"Unexpected extra event fields: {sorted(actual - allowed)}")
    if type(event_dict["v"]) is not int or event_dict["v"] != props["v"]["const"]:
        raise AssertionError(f"v must be strict integer 1, got {event_dict['v']!r}")
    seq = event_dict["seq"]
    if type(seq) is not int or not (props["seq"]["minimum"] <= seq <= props["seq"]["maximum"]):
        raise AssertionError(f"seq out of schema bounds: {seq!r}")
    for key in ("tenant_id", "producer", "stream_id", "event_id", "run_id", "type"):
        val = event_dict[key]
        if type(val) is not str or not (props[key]["minLength"] <= len(val) <= props[key]["maxLength"]):
            raise AssertionError(f"Invalid string field {key!r}: {val!r}")
    occ = event_dict["occurred_at"]
    if type(occ) is not str or _RFC3339_UTC_RE.fullmatch(occ) is None:
        raise AssertionError(f"Invalid RFC3339 occurred_at: {occ!r}")
    if "trace_id" in event_dict and event_dict["trace_id"] is not None:
        tid = event_dict["trace_id"]
        if type(tid) is not str or not (1 <= len(tid) <= 128):
            raise AssertionError(f"Invalid trace_id: {tid!r}")
    if not isinstance(event_dict["data"], dict):
        raise TypeError("data must be a JSON object")
    if "enum" in props["producer"] and event_dict["producer"] not in props["producer"]["enum"]:
        raise AssertionError(f"producer not in schema enum: {event_dict['producer']!r}")
    for rule in schema.get("allOf", []):
        cond_prod = rule.get("if", {}).get("properties", {}).get("producer", {}).get("const")
        if cond_prod == event_dict["producer"]:
            allowed_types = rule.get("then", {}).get("properties", {}).get("type", {}).get("enum")
            if isinstance(allowed_types, list) and event_dict["type"] not in allowed_types:
                raise AssertionError(
                    f"Event type {event_dict['type']!r} not allowed for producer {cond_prod!r}"
                )

    # When jsonschema is installed (always in CI), also run Draft202012Validator + FORMAT_CHECKER
    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        return
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
    )
    validator.validate(event_dict)


def _count_sqlite_rows(repo: SQLiteRepository, table: str, tenant_id: str) -> int:
    row = repo._conn.execute(
        f"SELECT COUNT(*) FROM {table} WHERE tenant_id = ?", (tenant_id,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def _dump_sqlite_table(db_path: Path, table: str, order_by: str) -> list[dict[str, Any]]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(f"SELECT * FROM {table} ORDER BY {order_by}").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("MEMVM_TENANT_ID", None)
    env.pop("MEMVM_SUBJECT", None)
    env.pop("MEMVM_DB", None)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    return env


# ---------------------------------------------------------------------------
# Acceptance Gate Suite (M-01 through CONTRACT-01)
# ---------------------------------------------------------------------------


class TestAcceptanceGates(unittest.TestCase):
    """End-to-end release acceptance verification covering all seven Spec §10 gates."""

    # ------------------------------------------------------------------
    # Gate M-01: Zero Stale Advice (Separate Expiry & Live Drift Fixtures)
    # ------------------------------------------------------------------

    def test_gate_m01_separate_expiry_and_live_drift_fixtures(self) -> None:
        # ---- Fixture A: Clock expiry (independent tenant & DB) ----
        h_exp = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            tenant_exp = "tenant-m01-expiry"
            pub_hdr = h_exp.auth_headers(tenant_id=tenant_exp, subject="pub-exp", roles=["publisher"])
            rev_hdr = h_exp.auth_headers(tenant_id=tenant_exp, subject="rev-exp", roles=["reviewer"])
            # Long-lived host bearer token remains valid past clause expiry
            host_hdr = h_exp.auth_headers(
                tenant_id=tenant_exp,
                subject="host-exp",
                roles=["host"],
                exp=normalize_utc("2026-12-27T12:00:00Z"),
            )

            valid_until = "2026-12-26T12:05:00Z"
            r_src = h_exp.client.put(
                "/v1/sources/ord-7-exp",
                headers=pub_hdr,
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": valid_until,
                    "metadata": {"currency": "USD", "clause_ref": "ord-7-exp"},
                },
            )
            self.assertEqual(r_src.status_code, 201, r_src.text)

            r_rule = h_exp.client.put(
                "/v1/rules/refund-exp/versions/1",
                headers=pub_hdr,
                json={
                    "source_id": "ord-7-exp",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(r_rule.status_code, 201, r_rule.text)

            r_tx = h_exp.client.put(
                "/v1/rules/refund-exp/versions/1/transitions/tx-promote",
                headers=rev_hdr,
                json={
                    "expected_state": "SHADOW",
                    "target_state": "ACTIVE",
                    "review_id": "review-exp-1",
                    "reason": "Promote expiry fixture rule",
                },
            )
            self.assertEqual(r_tx.status_code, 200, r_tx.text)

            eval_body = {
                "rule_id": "refund-exp",
                "tool": "refund.reserve",
                "currency": "USD",
                "amount_minor": 7000,
                "scope_path": "base/tool:refund.reserve",
            }

            # valid_until - 1 us -> MATCH (bearer token valid)
            h_exp.clock.set("2026-12-26T12:04:59.999999Z")
            r_before = h_exp.client.post("/v1/evaluations", headers=host_hdr, json=eval_body)
            self.assertEqual(r_before.status_code, 200, r_before.text)
            body_before = r_before.json()
            self.assertEqual(body_before["decision"], "SUGGEST_REVIEW")
            self.assertEqual(body_before["reason"], "MATCH")
            self.assertFalse(body_before["drift_probe_triggered"])

            # exact valid_until -> STALE (bearer token still valid!)
            h_exp.clock.set("2026-12-26T12:05:00Z")
            r_exact = h_exp.client.post("/v1/evaluations", headers=host_hdr, json=eval_body)
            self.assertEqual(r_exact.status_code, 200, r_exact.text)
            body_exact = r_exact.json()
            self.assertEqual(body_exact["decision"], "NO_ADVICE")
            self.assertEqual(body_exact["reason"], "STALE")
            self.assertTrue(body_exact["drift_probe_triggered"])

            # valid_until + 1 us -> STALE
            h_exp.clock.set("2026-12-26T12:05:00.000001Z")
            r_after = h_exp.client.post("/v1/evaluations", headers=host_hdr, json=eval_body)
            self.assertEqual(r_after.status_code, 200, r_after.text)
            body_after = r_after.json()
            self.assertEqual(body_after["decision"], "NO_ADVICE")
            self.assertEqual(body_after["reason"], "STALE")
            self.assertTrue(body_after["drift_probe_triggered"])

            # Separate 401 exact token-expiry check (now == exp)
            exact_exp_time = normalize_utc("2026-12-26T12:06:00Z")
            short_hdr = h_exp.auth_headers(
                tenant_id=tenant_exp,
                subject="host-short",
                roles=["host"],
                exp=exact_exp_time,
            )
            h_exp.clock.set(exact_exp_time)
            r_tok_exp = h_exp.client.post("/v1/evaluations", headers=short_hdr, json=eval_body)
            self.assertEqual(r_tok_exp.status_code, 401, r_tok_exp.text)
            self.assertEqual(r_tok_exp.json()["error"]["code"], "TOKEN_EXPIRED")
        finally:
            h_exp.close()

        # ---- Fixture B: Live revision drift with independent activated sibling ----
        h_drift = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            tenant_drift = "tenant-m01-drift"
            pub_hdr = h_drift.auth_headers(tenant_id=tenant_drift, subject="pub-1", roles=["publisher"])
            rev_hdr = h_drift.auth_headers(tenant_id=tenant_drift, subject="rev-1", roles=["reviewer"])
            host_hdr = h_drift.auth_headers(tenant_id=tenant_drift, subject="host-1", roles=["host"])
            far_valid_until = "2027-01-10T00:00:00Z"

            # Publish ord-7 rev 1 (5000) and independent sibling source ord-sibling rev 1 (2000)
            r_ord1 = h_drift.client.put(
                "/v1/sources/ord-7",
                headers=pub_hdr,
                json={
                    "revision": 1,
                    "threshold_minor": 5000,
                    "valid_until": far_valid_until,
                    "metadata": {"currency": "USD", "clause_ref": "ord-7"},
                },
            )
            self.assertEqual(r_ord1.status_code, 201)
            r_sib_src = h_drift.client.put(
                "/v1/sources/ord-sibling",
                headers=pub_hdr,
                json={
                    "revision": 1,
                    "threshold_minor": 2000,
                    "valid_until": far_valid_until,
                    "metadata": {"currency": "USD", "clause_ref": "ord-sibling"},
                },
            )
            self.assertEqual(r_sib_src.status_code, 201)
            self.assertNotEqual(
                r_ord1.json()["revision"]["payload_digest"],
                r_sib_src.json()["revision"]["payload_digest"],
            )

            # Compile and promote both rules to ACTIVE
            for rid, sid, tool, tx_id in (
                ("refund-high", "ord-7", "refund.reserve", "tx-act-ord7-v1"),
                ("sibling-rule", "ord-sibling", "shipping.approve", "tx-act-sib-v1"),
            ):
                rc = h_drift.client.put(
                    f"/v1/rules/{rid}/versions/1",
                    headers=pub_hdr,
                    json={
                        "source_id": sid,
                        "source_revision": 1,
                        "tool": tool,
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": f"base/tool:{tool}",
                    },
                )
                self.assertEqual(rc.status_code, 201, rc.text)
                rp = h_drift.client.put(
                    f"/v1/rules/{rid}/versions/1/transitions/{tx_id}",
                    headers=rev_hdr,
                    json={
                        "expected_state": "SHADOW",
                        "target_state": "ACTIVE",
                        "review_id": f"rev-{rid}-1",
                    },
                )
                self.assertEqual(rp.status_code, 200, rp.text)

            # 5000 threshold matches 7000; sibling 2000 matches 2500
            ev1 = h_drift.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "refund-high",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 7000,
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(ev1.status_code, 200)
            self.assertEqual(ev1.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev1.json()["reason"], "MATCH")

            ev_sib_before = h_drift.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "sibling-rule",
                    "tool": "shipping.approve",
                    "currency": "USD",
                    "amount_minor": 2500,
                    "scope_path": "base/tool:shipping.approve",
                },
            )
            self.assertEqual(ev_sib_before.status_code, 200)
            self.assertEqual(ev_sib_before.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_sib_before.json()["reason"], "MATCH")

            # Publish ord-7 rev 2 (8000) -> atomically quarantines refund-high v1 ONLY
            r_ord2 = h_drift.client.put(
                "/v1/sources/ord-7",
                headers=pub_hdr,
                json={
                    "revision": 2,
                    "threshold_minor": 8000,
                    "valid_until": far_valid_until,
                    "metadata": {"currency": "USD", "clause_ref": "ord-7"},
                },
            )
            self.assertEqual(r_ord2.status_code, 201, r_ord2.text)
            q_list = r_ord2.json()["quarantined_rules"]
            self.assertEqual(len(q_list), 1)
            self.assertEqual(q_list[0]["rule_id"], "refund-high")
            self.assertEqual(q_list[0]["version"], 1)
            self.assertEqual(q_list[0]["to_state"], "QUARANTINED")
            self.assertEqual(q_list[0]["reason"], "SOURCE_REVISION_SUPERSEDED")

            # Direct eval of quarantined refund-high yields NO_ACTIVE
            ev_quar = h_drift.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "refund-high",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 7000,
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(ev_quar.status_code, 200)
            self.assertEqual(ev_quar.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_quar.json()["reason"], "NO_ACTIVE")

            # Activated sibling built from its own source digest stays ACTIVE and keeps serving MATCH at 2500
            sib_detail = h_drift.client.get("/v1/rules/sibling-rule/versions/1", headers=host_hdr)
            self.assertEqual(sib_detail.status_code, 200)
            self.assertEqual(sib_detail.json()["state"], "ACTIVE")
            self.assertTrue(sib_detail.json()["was_activated"])

            ev_sib_after = h_drift.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "sibling-rule",
                    "tool": "shipping.approve",
                    "currency": "USD",
                    "amount_minor": 2500,
                    "scope_path": "base/tool:shipping.approve",
                },
            )
            self.assertEqual(ev_sib_after.status_code, 200)
            self.assertEqual(ev_sib_after.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_sib_after.json()["reason"], "MATCH")

            # Compile and promote refund-high v2 on ord-7 rev 2 (8000)
            rc2 = h_drift.client.put(
                "/v1/rules/refund-high/versions/2",
                headers=pub_hdr,
                json={
                    "source_id": "ord-7",
                    "source_revision": 2,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(rc2.status_code, 201, rc2.text)
            rp2 = h_drift.client.put(
                "/v1/rules/refund-high/versions/2/transitions/tx-act-ord7-v2",
                headers=rev_hdr,
                json={
                    "expected_state": "SHADOW",
                    "target_state": "ACTIVE",
                    "review_id": "rev-ord7-2",
                },
            )
            self.assertEqual(rp2.status_code, 200, rp2.text)

            # 7000 -> BELOW, 8000 -> MATCH
            ev_7000 = h_drift.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "refund-high",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 7000,
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(ev_7000.status_code, 200)
            self.assertEqual(ev_7000.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_7000.json()["reason"], "BELOW")
            self.assertEqual(ev_7000.json()["rule_version"], 2)
            self.assertEqual(ev_7000.json()["source_revision"], 2)
            self.assertEqual(ev_7000.json()["threshold_minor"], 8000)

            ev_8000 = h_drift.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "refund-high",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 8000,
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(ev_8000.status_code, 200)
            self.assertEqual(ev_8000.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_8000.json()["reason"], "MATCH")
            self.assertEqual(ev_8000.json()["rule_version"], 2)
            self.assertEqual(ev_8000.json()["source_revision"], 2)
            self.assertEqual(ev_8000.json()["threshold_minor"], 8000)
        finally:
            h_drift.close()

    # ------------------------------------------------------------------
    # Gate M-02: Lifecycle Governance, Strict 64-bit Ints & Exec Rejections
    # ------------------------------------------------------------------

    def test_gate_m02_reject_multi_active_self_approval_strict_ints_and_exec_fields(self) -> None:
        h = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            tenant = "tenant-m02"
            pub_hdr = h.auth_headers(tenant_id=tenant, subject="pub-alice", roles=["publisher"])
            self_rev_hdr = h.auth_headers(tenant_id=tenant, subject="pub-alice", roles=["reviewer"])
            rev_hdr = h.auth_headers(tenant_id=tenant, subject="rev-bob", roles=["reviewer"])
            host_hdr = h.auth_headers(tenant_id=tenant, subject="host-1", roles=["host"])
            aud_hdr = h.auth_headers(tenant_id=tenant, subject="aud-1", roles=["auditor"])
            valid_until = "2027-01-10T00:00:00Z"

            self.assertEqual(
                h.client.put(
                    "/v1/sources/ord-7",
                    headers=pub_hdr,
                    json={
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": valid_until,
                    },
                ).status_code,
                201,
            )

            valid_rule = {
                "source_id": "ord-7",
                "source_revision": 1,
                "tool": "refund.reserve",
                "currency": "USD",
                "operator": "GTE",
                "action": "SUGGEST_REVIEW",
                "scope_path": "base/tool:refund.reserve",
            }
            self.assertEqual(
                h.client.put("/v1/rules/refund-m02/versions/1", headers=pub_hdr, json=valid_rule).status_code,
                201,
            )
            self.assertEqual(
                h.client.put(
                    "/v1/rules/refund-m02/versions/1/transitions/tx-v1-act",
                    headers=rev_hdr,
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "r-1"},
                ).status_code,
                200,
            )

            # Compile candidate v2 by pub-alice
            self.assertEqual(
                h.client.put("/v1/rules/refund-m02/versions/2", headers=pub_hdr, json=valid_rule).status_code,
                201,
            )

            # 1. Self-approval rejected (403 SELF_APPROVAL_FORBIDDEN)
            r_self = h.client.put(
                "/v1/rules/refund-m02/versions/2/transitions/tx-self",
                headers=self_rev_hdr,
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "r-self"},
            )
            self.assertEqual(r_self.status_code, 403, r_self.text)
            self.assertEqual(r_self.json()["error"]["code"], "SELF_APPROVAL_FORBIDDEN")

            # 2. Second ACTIVE version rejected (409 ACTIVE_VERSION_EXISTS)
            r_multi = h.client.put(
                "/v1/rules/refund-m02/versions/2/transitions/tx-multi",
                headers=rev_hdr,
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "r-multi"},
            )
            self.assertEqual(r_multi.status_code, 409, r_multi.text)
            self.assertEqual(r_multi.json()["error"]["code"], "ACTIVE_VERSION_EXISTS")

            # 3. Unknown operator (REGEX), executable field (script), disallowed action (EXECUTE) -> 422
            r_regex = h.client.put(
                "/v1/rules/bad-regex/versions/1",
                headers=pub_hdr,
                json={**valid_rule, "operator": "REGEX"},
            )
            self.assertEqual(r_regex.status_code, 422, r_regex.text)
            self.assertEqual(r_regex.json()["error"]["code"], "INVALID_RULE_INPUT")

            r_script = h.client.put(
                "/v1/rules/bad-script/versions/1",
                headers=pub_hdr,
                json={**valid_rule, "script": "import os; os.system('whoami')"},
            )
            self.assertEqual(r_script.status_code, 422, r_script.text)
            self.assertEqual(r_script.json()["error"]["code"], "INVALID_RULE_INPUT")
            self.assertNotIn("os.system", r_script.text)
            self.assertNotIn("whoami", r_script.text)

            r_exec = h.client.put(
                "/v1/rules/bad-exec/versions/1",
                headers=pub_hdr,
                json={**valid_rule, "action": "EXECUTE"},
            )
            self.assertEqual(r_exec.status_code, 422, r_exec.text)
            self.assertEqual(r_exec.json()["error"]["code"], "INVALID_RULE_INPUT")

            # 4. Raw-JSON strict 64-bit integer rejections on BOTH PUT /v1/sources & POST /v1/evaluations
            bad_int_literals = [
                "true",
                "false",
                "5000.0",
                "50.5",
                '"5000"',
                str(2**63),
                str(-(2**63) - 1),
            ]
            for literal in bad_int_literals:
                raw_src = (
                    f'{{"revision": 1, "threshold_minor": {literal}, '
                    f'"valid_until": "{valid_until}"}}'
                )
                r_bad_src = h.client.put(
                    "/v1/sources/strict-int-probe",
                    headers=pub_hdr,
                    content=raw_src,
                )
                self.assertEqual(
                    r_bad_src.status_code,
                    422,
                    f"PUT /v1/sources accepted bad threshold_minor {literal}: {r_bad_src.text}",
                )

                raw_eval = (
                    f'{{"rule_id": "refund-m02", "tool": "refund.reserve", '
                    f'"currency": "USD", "amount_minor": {literal}, '
                    f'"scope_path": "base/tool:refund.reserve"}}'
                )
                r_bad_eval = h.client.post(
                    "/v1/evaluations",
                    headers=host_hdr,
                    content=raw_eval,
                )
                self.assertEqual(
                    r_bad_eval.status_code,
                    422,
                    f"POST /v1/evaluations accepted bad amount_minor {literal}: {r_bad_eval.text}",
                )

            # Verify zero DB mutation from all strict-int probes
            self.assertEqual(
                h.client.get("/v1/sources/strict-int-probe", headers=host_hdr).status_code,
                404,
            )
            ord7_after = h.client.get("/v1/sources/ord-7", headers=host_hdr).json()
            self.assertEqual(ord7_after["current_revision"], 1)
            self.assertEqual(ord7_after["revision"]["threshold_minor"], 5000)

            # 5. Invalid transitions: QUARANTINED -> ACTIVE (409) and RETIRED -> SHADOW (409)
            self.assertEqual(
                h.client.put(
                    "/v1/rules/refund-m02/versions/2/transitions/tx-quar",
                    headers=rev_hdr,
                    json={"expected_state": "SHADOW", "target_state": "QUARANTINED", "review_id": "rq"},
                ).status_code,
                200,
            )
            r_q_to_a = h.client.put(
                "/v1/rules/refund-m02/versions/2/transitions/tx-bad-qa",
                headers=rev_hdr,
                json={"expected_state": "QUARANTINED", "target_state": "ACTIVE", "review_id": "rqa"},
            )
            self.assertEqual(r_q_to_a.status_code, 409, r_q_to_a.text)
            self.assertEqual(r_q_to_a.json()["error"]["code"], "INVALID_TRANSITION")

            self.assertEqual(
                h.client.put(
                    "/v1/rules/refund-m02/versions/2/transitions/tx-ret",
                    headers=rev_hdr,
                    json={"expected_state": "QUARANTINED", "target_state": "RETIRED", "review_id": "rr"},
                ).status_code,
                200,
            )
            r_r_to_s = h.client.put(
                "/v1/rules/refund-m02/versions/2/transitions/tx-bad-rs",
                headers=rev_hdr,
                json={"expected_state": "RETIRED", "target_state": "SHADOW", "review_id": "rrs"},
            )
            self.assertEqual(r_r_to_s.status_code, 409, r_r_to_s.text)
            self.assertEqual(r_r_to_s.json()["error"]["code"], "INVALID_TRANSITION")

            # 6. Active v1 stayed intact throughout all rejected calls
            v1_detail = h.client.get("/v1/rules/refund-m02/versions/1", headers=host_hdr)
            self.assertEqual(v1_detail.status_code, 200)
            self.assertEqual(v1_detail.json()["state"], "ACTIVE")
            ev_ok = h.client.post(
                "/v1/evaluations",
                headers=host_hdr,
                json={
                    "rule_id": "refund-m02",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 7000,
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(ev_ok.status_code, 200)
            self.assertEqual(ev_ok.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_ok.json()["reason"], "MATCH")

            # 7. Sanitized security_rejections survived rollback with exact counts & zero raw value leaks
            r_rej = h.client.get("/v1/security/rejections", headers=aud_hdr)
            self.assertEqual(r_rej.status_code, 200, r_rej.text)
            items = r_rej.json()["items"]
            reason_counts: dict[str, int] = {}
            for item in items:
                code = item["reason_code"]
                reason_counts[code] = reason_counts.get(code, 0) + 1
            self.assertEqual(
                reason_counts,
                {"SELF_APPROVAL_FORBIDDEN": 1, "INVALID_RULE_INPUT": 3},
            )
            raw_audit_text = r_rej.text
            for leaked_marker in ("os.system", "whoami", "import os", "REGEX", "EXECUTE"):
                self.assertNotIn(leaked_marker, raw_audit_text)
        finally:
            h.close()

    # ------------------------------------------------------------------
    # Gate P-01: Auth, Tenant, Producer & Nested Mixed-Case Secret Matrix
    # ------------------------------------------------------------------

    def test_gate_p01_auth_tenant_producer_and_nested_secret_matrix(self) -> None:
        h = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            pub_a = h.auth_headers(tenant_id="tenant-a", subject="pub-a", roles=["publisher"])
            rev_a = h.auth_headers(tenant_id="tenant-a", subject="rev-a", roles=["reviewer"])
            host_a = h.auth_headers(tenant_id="tenant-a", subject="host-a", roles=["host"])
            aud_a = h.auth_headers(tenant_id="tenant-a", subject="aud-a", roles=["auditor"])
            ev_a = h.auth_headers(
                tenant_id="tenant-a",
                subject="adapter-a",
                roles=["event_producer"],
                producer="case_adapter",
            )
            host_b = h.auth_headers(tenant_id="tenant-b", subject="host-b", roles=["host"])

            # Seed Tenant A source + ACTIVE rule
            self.assertEqual(
                h.client.put(
                    "/v1/sources/src-a",
                    headers=pub_a,
                    json={
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": "2027-01-10T00:00:00Z",
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h.client.put(
                    "/v1/rules/rule-a/versions/1",
                    headers=pub_a,
                    json={
                        "source_id": "src-a",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve",
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h.client.put(
                    "/v1/rules/rule-a/versions/1/transitions/tx-a-1",
                    headers=rev_a,
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "ra-1"},
                ).status_code,
                200,
            )

            # 1. Wrong iss, wrong aud, exact exp -> 401
            wrong_iss = h.auth_headers(
                tenant_id="tenant-a", subject="host-a", roles=["host"], issuer="evil-issuer"
            )
            self.assertEqual(
                h.client.get("/v1/sources/src-a", headers=wrong_iss).status_code, 401
            )
            wrong_aud = h.auth_headers(
                tenant_id="tenant-a", subject="host-a", roles=["host"], audience="wrong-aud"
            )
            self.assertEqual(
                h.client.get("/v1/sources/src-a", headers=wrong_aud).status_code, 401
            )
            exact_exp = h.auth_headers(
                tenant_id="tenant-a",
                subject="host-a",
                roles=["host"],
                exp=h.clock.now(),
            )
            r_exp = h.client.get("/v1/sources/src-a", headers=exact_exp)
            self.assertEqual(r_exp.status_code, 401)
            self.assertEqual(r_exp.json()["error"]["code"], "TOKEN_EXPIRED")

            # 2. Missing role -> 403
            r_role = h.client.put(
                "/v1/sources/unauth-src",
                headers=host_a,
                json={
                    "revision": 1,
                    "threshold_minor": 1000,
                    "valid_until": "2027-01-10T00:00:00Z",
                },
            )
            self.assertEqual(r_role.status_code, 403)
            self.assertEqual(r_role.json()["error"]["code"], "INSUFFICIENT_ROLE")

            # 3. Cross-tenant reads -> 404 & eval -> NO_ACTIVE (zero disclosure)
            self.assertEqual(
                h.client.get("/v1/sources/src-a", headers=host_b).status_code, 404
            )
            self.assertEqual(
                h.client.get("/v1/rules/rule-a/versions/1", headers=host_b).status_code, 404
            )
            ev_b = h.client.post(
                "/v1/evaluations",
                headers=host_b,
                json={
                    "rule_id": "rule-a",
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 7000,
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(ev_b.status_code, 200)
            self.assertEqual(ev_b.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_b.json()["reason"], "NO_ACTIVE")

            # 4. X-Tenant-Id header mismatch -> 403 TENANT_MISMATCH
            hdr_mismatch = {**host_a, "X-Tenant-Id": "tenant-b"}
            r_xhdr = h.client.get("/v1/sources/src-a", headers=hdr_mismatch)
            self.assertEqual(r_xhdr.status_code, 403)
            self.assertEqual(r_xhdr.json()["error"]["code"], "TENANT_MISMATCH")

            # 5. Event body tenant_id, producer, disallowed type mismatches -> 403
            base_event = {
                "v": 1,
                "tenant_id": "tenant-a",
                "producer": "case_adapter",
                "stream_id": "stream-p01",
                "seq": 1,
                "event_id": "ev-p01-1",
                "run_id": "run-p01",
                "occurred_at": "2026-12-26T12:00:00Z",
                "type": "tool.observed",
                "data": {"tool": "orders.read"},
            }
            r_ev_tenant = h.client.post(
                "/v1/events", headers=ev_a, json={**base_event, "tenant_id": "tenant-b"}
            )
            self.assertEqual(r_ev_tenant.status_code, 403)
            self.assertEqual(r_ev_tenant.json()["error"]["code"], "TENANT_MISMATCH")

            r_ev_prod = h.client.post(
                "/v1/events", headers=ev_a, json={**base_event, "producer": "epoch"}
            )
            self.assertEqual(r_ev_prod.status_code, 403)
            self.assertEqual(r_ev_prod.json()["error"]["code"], "PRODUCER_MISMATCH")

            r_ev_type = h.client.post(
                "/v1/events", headers=ev_a, json={**base_event, "type": "operation.committed"}
            )
            self.assertEqual(r_ev_type.status_code, 403)
            self.assertEqual(r_ev_type.json()["error"]["code"], "UNTRUSTED_EVENT_TYPE")

            # 6. Foreign /tenant: scope_path -> 403 TENANT_MISMATCH
            r_scope = h.client.post(
                "/v1/evaluations",
                headers=host_a,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 7000,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-1/tenant:tenant-b",
                },
            )
            self.assertEqual(r_scope.status_code, 403)
            self.assertEqual(r_scope.json()["error"]["code"], "TENANT_MISMATCH")

            # 7. Nested list/dict mixed-case Authorization secret -> 422 DISALLOWED_DATA_FIELD
            secret_marker = "synthetic-marker"
            log_capture = _LogCaptureHandler()
            root_logger = logging.getLogger()
            struct_logger = logging.getLogger("memvm.structured")
            root_logger.addHandler(log_capture)
            struct_logger.addHandler(log_capture)
            try:
                r_secret = h.client.post(
                    "/v1/events",
                    headers=ev_a,
                    json={
                        **base_event,
                        "event_id": "ev-secret-probe",
                        "data": {
                            "tool": "orders.read",
                            "debug": [{"headers": {"Authorization": secret_marker}}],
                        },
                    },
                )
            finally:
                root_logger.removeHandler(log_capture)
                struct_logger.removeHandler(log_capture)

            self.assertEqual(r_secret.status_code, 422, r_secret.text)
            self.assertEqual(r_secret.json()["error"]["code"], "DISALLOWED_DATA_FIELD")
            self.assertNotIn(secret_marker, r_secret.text)
            for msg in log_capture.messages:
                self.assertNotIn(secret_marker, msg)

            # Zero inbox & trace rows persisted for tenant-a
            self.assertEqual(_count_sqlite_rows(h.repo, "event_inbox", "tenant-a"), 0)
            self.assertEqual(h.repo.search_raw_traces("tenant-a"), [])

            # Audit trail contains the 5 explicit 403 rejections and never echoes secret_marker
            r_rej = h.client.get("/v1/security/rejections", headers=aud_a)
            self.assertEqual(r_rej.status_code, 200)
            self.assertNotIn(secret_marker, r_rej.text)
            counts: dict[str, int] = {}
            for item in r_rej.json()["items"]:
                counts[item["reason_code"]] = counts.get(item["reason_code"], 0) + 1
            self.assertEqual(
                counts,
                {
                    "TENANT_MISMATCH": 3,
                    "PRODUCER_MISMATCH": 1,
                    "UNTRUSTED_EVENT_TYPE": 1,
                },
            )
        finally:
            h.close()

    # ------------------------------------------------------------------
    # Gate P-02: Fenced Lease Timeline, Out-of-Order Events & Deep Backup/Restore
    # ------------------------------------------------------------------

    def test_gate_p02_fenced_lease_timeline_out_of_order_events_and_deep_backup_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            primary_db = Path(tmpdir) / "primary.db"
            backup_db = Path(tmpdir) / "restored.db"
            h = _make_harness(now="2026-12-26T12:00:00Z", db_path=primary_db)
            h_restored: _Harness | None = None
            try:
                tenant = "tenant-p02"
                pub_hdr = h.auth_headers(tenant_id=tenant, subject="pub-1", roles=["publisher"])
                rev_hdr = h.auth_headers(tenant_id=tenant, subject="rev-1", roles=["reviewer"])
                ev_hdr = h.auth_headers(
                    tenant_id=tenant,
                    subject="adapter-1",
                    roles=["event_producer"],
                    producer="case_adapter",
                )
                far_valid_until = "2027-01-10T00:00:00Z"

                # ---- Part A: 4-step fenced worker lease timeline (0s, 30s, 31s, 32s) ----
                self.assertEqual(
                    h.client.post(
                        "/v1/cohorts",
                        headers=rev_hdr,
                        json={
                            "cohort_id": "coh-p02",
                            "rule_id": "refund-high",
                            "candidate_version": 1,
                            "use_case": "refund review",
                            "model_revision": "m-1",
                            "tool_set": ["refund.reserve"],
                            "source_id": "ord-7",
                            "source_revision": 1,
                            "target_population": "usd",
                            "sample_count": 2,
                            "decision_threshold": 0.05,
                            "min_pairs": 1,
                        },
                    ).status_code,
                    201,
                )
                self.assertEqual(
                    h.client.post(
                        "/v1/cohorts/coh-p02/pairs",
                        headers=rev_hdr,
                        json={
                            "pairs": [
                                {
                                    "pair_id": "p1",
                                    "case_id": "c1",
                                    "split": "EVAL",
                                    "split_group": "g1",
                                    "branch_order": "WITH_FIRST",
                                    "inputs_equivalent": True,
                                    "with_advice_correct": True,
                                    "without_advice_correct": False,
                                },
                                {
                                    "pair_id": "p2",
                                    "case_id": "c2",
                                    "split": "EVAL",
                                    "split_group": "g2",
                                    "branch_order": "WITHOUT_FIRST",
                                    "inputs_equivalent": True,
                                    "with_advice_correct": True,
                                    "without_advice_correct": True,
                                },
                            ]
                        },
                    ).status_code,
                    200,
                )
                r_fin = h.client.post("/v1/cohorts/coh-p02/finalize", headers=rev_hdr)
                self.assertEqual(r_fin.status_code, 202, r_fin.text)
                job_id = r_fin.json()["job_id"]

                # Step 1 (t = 0s): Worker A leases job
                job_a = h.repo.lease_next_job_privileged(now=h.clock.now(), lease_seconds=30)
                self.assertIsNotNone(job_a)
                assert job_a is not None and job_a.lease_token is not None
                self.assertEqual(job_a.job_id, job_id)
                token_a = job_a.lease_token
                self.assertEqual(job_a.attempts, 1)

                stale_effects = JobEffectBatch(
                    cohort_update={
                        "cohort_id": "coh-p02",
                        "status": "COMPLETED",
                        "summary": {"writer": "stale-worker-A", "valid_pairs": 999},
                    }
                )
                valid_effects = JobEffectBatch(
                    cohort_update={
                        "cohort_id": "coh-p02",
                        "status": "COMPLETED",
                        "summary": {"writer": "worker-B", "valid_pairs": 2, "paired_difference": 0.5},
                    }
                )

                # Step 2 (t = 30s): Lease expired BEFORE reclaim -> complete/renew/fail ALL denied with zero side effects
                h.clock.advance(30.0)
                self.assertFalse(
                    h.repo.commit_job_result_atomic(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_a,
                        result={"writer": "A-pre-reclaim"},
                        effects=stale_effects,
                        now=h.clock.now(),
                    )
                )
                self.assertFalse(
                    h.repo.renew_job_lease(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_a,
                        now=h.clock.now(),
                        lease_seconds=30,
                    )
                )
                self.assertIsNone(
                    h.repo.fail_job(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_a,
                        error="stale fail at 30s",
                        retry_after_s=5.0,
                        permanent_reject=False,
                        now=h.clock.now(),
                    )
                )
                cohort_t30 = h.repo.get_cohort(tenant, "coh-p02")
                self.assertIsNotNone(cohort_t30)
                assert cohort_t30 is not None
                self.assertEqual(cohort_t30["status"], "SEALED")
                self.assertIsNone(cohort_t30["summary"])

                # Step 3 (t = 31s): Worker B reclaims job; delayed Worker A still denied
                h.clock.advance(1.0)
                job_b = h.repo.lease_next_job_privileged(now=h.clock.now(), lease_seconds=30)
                self.assertIsNotNone(job_b)
                assert job_b is not None and job_b.lease_token is not None
                self.assertEqual(job_b.job_id, job_id)
                self.assertEqual(job_b.attempts, 2)
                token_b = job_b.lease_token
                self.assertNotEqual(token_b, token_a)

                self.assertFalse(
                    h.repo.commit_job_result_atomic(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_a,
                        result={"writer": "A-post-reclaim"},
                        effects=stale_effects,
                        now=h.clock.now(),
                    )
                )
                self.assertFalse(
                    h.repo.renew_job_lease(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_a,
                        now=h.clock.now(),
                        lease_seconds=30,
                    )
                )
                self.assertIsNone(
                    h.repo.fail_job(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_a,
                        error="stale fail at 31s",
                        retry_after_s=5.0,
                        permanent_reject=False,
                        now=h.clock.now(),
                    )
                )
                cohort_t31 = h.repo.get_cohort(tenant, "coh-p02")
                assert cohort_t31 is not None
                self.assertEqual(cohort_t31["status"], "SEALED")
                self.assertIsNone(cohort_t31["summary"])

                # Step 4 (t = 32s): Worker B completes twice -> single effect
                h.clock.advance(1.0)
                self.assertTrue(
                    h.repo.commit_job_result_atomic(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_b,
                        result={"writer": "B-first"},
                        effects=valid_effects,
                        now=h.clock.now(),
                    )
                )
                dup_effects = JobEffectBatch(
                    cohort_update={
                        "cohort_id": "coh-p02",
                        "status": "COMPLETED",
                        "summary": {"writer": "B-duplicate-should-not-apply"},
                    }
                )
                self.assertFalse(
                    h.repo.commit_job_result_atomic(
                        tenant_id=tenant,
                        job_id=job_id,
                        lease_token=token_b,
                        result={"writer": "B-second"},
                        effects=dup_effects,
                        now=h.clock.now(),
                    )
                )
                cohort_t32 = h.repo.get_cohort(tenant, "coh-p02")
                assert cohort_t32 is not None
                self.assertEqual(cohort_t32["status"], "COMPLETED")
                self.assertEqual(cohort_t32["summary"]["writer"], "worker-B")
                job_final = h.repo.get_job(tenant, job_id)
                assert job_final is not None
                self.assertEqual(job_final.status.value, "COMPLETED")
                self.assertIsNone(job_final.lease_token)
                self.assertIsNone(job_final.lease_expires_at)
                self.assertEqual(job_final.result, {"writer": "B-first"})

                # ---- Part B: Out-of-order events seq=3,1,2 + DUPLICATE + COLLISION + SEQUENCE_CONFLICT ----
                def _ev_payload(seq: int, event_id: str, amount: int) -> dict[str, Any]:
                    return {
                        "v": 1,
                        "tenant_id": tenant,
                        "producer": "case_adapter",
                        "stream_id": "case-9",
                        "seq": seq,
                        "event_id": event_id,
                        "run_id": "run-9",
                        "occurred_at": "2026-12-26T12:00:32Z",
                        "type": "tool.observed",
                        "trace_id": f"tr-{seq}",
                        "data": {
                            "tool": "refund.reserve",
                            "workflow": "refunds",
                            "amount_minor": amount,
                            "used_compiled_rule": True,
                            "independent_success": True,
                        },
                    }

                ev3 = _ev_payload(3, "ev-3", 9000)
                ev1 = _ev_payload(1, "ev-1", 5000)
                ev2 = _ev_payload(2, "ev-2", 7000)

                for ev in (ev3, ev1, ev2):
                    r = h.client.post("/v1/events", headers=ev_hdr, json=ev)
                    self.assertEqual(r.status_code, 202, r.text)
                    self.assertEqual(r.json()["status"], "ACCEPTED")

                # Exact duplicate replay -> 200 DUPLICATE with unchanged trace count
                r_dup = h.client.post("/v1/events", headers=ev_hdr, json=ev2)
                self.assertEqual(r_dup.status_code, 200, r_dup.text)
                self.assertEqual(r_dup.json()["status"], "DUPLICATE")
                self.assertEqual(len(h.repo.search_raw_traces(tenant)), 3)

                # Same event_id, different payload -> 409 EVENT_KEY_COLLISION
                r_col = h.client.post(
                    "/v1/events", headers=ev_hdr, json=_ev_payload(2, "ev-2", 7777)
                )
                self.assertEqual(r_col.status_code, 409, r_col.text)
                self.assertEqual(r_col.json()["error"]["code"], "EVENT_KEY_COLLISION")

                # New event_id reusing seq=2 -> 409 SEQUENCE_CONFLICT
                r_seq = h.client.post(
                    "/v1/events", headers=ev_hdr, json=_ev_payload(2, "ev-2-other", 7000)
                )
                self.assertEqual(r_seq.status_code, 409, r_seq.text)
                self.assertEqual(r_seq.json()["error"]["code"], "SEQUENCE_CONFLICT")

                # ---- Part C: Drift invalidation + live sibling + SQLite backup_to & deep restore ----
                self.assertEqual(
                    h.client.put(
                        "/v1/sources/ord-7",
                        headers=pub_hdr,
                        json={"revision": 1, "threshold_minor": 5000, "valid_until": far_valid_until},
                    ).status_code,
                    201,
                )
                self.assertEqual(
                    h.client.put(
                        "/v1/sources/ord-sib",
                        headers=pub_hdr,
                        json={"revision": 1, "threshold_minor": 2000, "valid_until": far_valid_until},
                    ).status_code,
                    201,
                )
                for rid, sid, tool, tx_id in (
                    ("refund-high", "ord-7", "refund.reserve", "tx-r1"),
                    ("sibling-rule", "ord-sib", "shipping.approve", "tx-s1"),
                ):
                    self.assertEqual(
                        h.client.put(
                            f"/v1/rules/{rid}/versions/1",
                            headers=pub_hdr,
                            json={
                                "source_id": sid,
                                "source_revision": 1,
                                "tool": tool,
                                "currency": "USD",
                                "operator": "GTE",
                                "action": "SUGGEST_REVIEW",
                                "scope_path": f"base/tool:{tool}",
                            },
                        ).status_code,
                        201,
                    )
                    self.assertEqual(
                        h.client.put(
                            f"/v1/rules/{rid}/versions/1/transitions/{tx_id}",
                            headers=rev_hdr,
                            json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": tx_id},
                        ).status_code,
                        200,
                    )

                # Drift ord-7 to rev 2 (8000) -> quarantines refund-high v1 while sibling stays ACTIVE
                self.assertEqual(
                    h.client.put(
                        "/v1/sources/ord-7",
                        headers=pub_hdr,
                        json={"revision": 2, "threshold_minor": 8000, "valid_until": far_valid_until},
                    ).status_code,
                    201,
                )
                # Compile & promote refund-high v2
                self.assertEqual(
                    h.client.put(
                        "/v1/rules/refund-high/versions/2",
                        headers=pub_hdr,
                        json={
                            "source_id": "ord-7",
                            "source_revision": 2,
                            "tool": "refund.reserve",
                            "currency": "USD",
                            "operator": "GTE",
                            "action": "SUGGEST_REVIEW",
                            "scope_path": "base/tool:refund.reserve",
                        },
                    ).status_code,
                    201,
                )
                self.assertEqual(
                    h.client.put(
                        "/v1/rules/refund-high/versions/2/transitions/tx-r2",
                        headers=rev_hdr,
                        json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "tx-r2"},
                    ).status_code,
                    200,
                )

                # Backup primary SQLite DB to separate file and restore into fresh harness
                h.repo.backup_to(str(backup_db))
                h_restored = _make_harness(now=format_utc(h.clock.now()), db_path=backup_db)

                # Deep table-by-table parity check across all critical tables
                table_order_pairs = [
                    ("source_pointers", "tenant_id, source_id"),
                    ("source_revisions", "tenant_id, source_id, revision"),
                    ("rule_versions", "tenant_id, rule_id, version"),
                    ("rule_transitions", "tenant_id, rule_id, version, transition_id"),
                    ("event_inbox", "tenant_id, producer, event_id"),
                    ("raw_traces", "tenant_id, trace_record_id"),
                ]
                for table, order_by in table_order_pairs:
                    primary_rows = _dump_sqlite_table(primary_db, table, order_by)
                    restored_rows = _dump_sqlite_table(backup_db, table, order_by)
                    self.assertGreater(len(primary_rows), 0, f"Table {table} unexpectedly empty")
                    self.assertEqual(
                        restored_rows,
                        primary_rows,
                        f"Restored table {table} diverged from primary backup",
                    )

                # Live evaluations of BOTH rules against restored DB
                restored_host = h_restored.auth_headers(
                    tenant_id=tenant, subject="host-restored", roles=["host"]
                )
                restored_ev = h_restored.auth_headers(
                    tenant_id=tenant,
                    subject="adapter-restored",
                    roles=["event_producer"],
                    producer="case_adapter",
                )
                r_eval_7k = h_restored.client.post(
                    "/v1/evaluations",
                    headers=restored_host,
                    json={
                        "rule_id": "refund-high",
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "amount_minor": 7000,
                        "scope_path": "base/tool:refund.reserve",
                    },
                )
                self.assertEqual(r_eval_7k.status_code, 200)
                self.assertEqual(r_eval_7k.json()["decision"], "NO_ADVICE")
                self.assertEqual(r_eval_7k.json()["reason"], "BELOW")

                r_eval_8k = h_restored.client.post(
                    "/v1/evaluations",
                    headers=restored_host,
                    json={
                        "rule_id": "refund-high",
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "amount_minor": 8000,
                        "scope_path": "base/tool:refund.reserve",
                    },
                )
                self.assertEqual(r_eval_8k.status_code, 200)
                self.assertEqual(r_eval_8k.json()["decision"], "SUGGEST_REVIEW")
                self.assertEqual(r_eval_8k.json()["reason"], "MATCH")

                r_eval_sib = h_restored.client.post(
                    "/v1/evaluations",
                    headers=restored_host,
                    json={
                        "rule_id": "sibling-rule",
                        "tool": "shipping.approve",
                        "currency": "USD",
                        "amount_minor": 2500,
                        "scope_path": "base/tool:shipping.approve",
                    },
                )
                self.assertEqual(r_eval_sib.status_code, 200)
                self.assertEqual(r_eval_sib.json()["decision"], "SUGGEST_REVIEW")
                self.assertEqual(r_eval_sib.json()["reason"], "MATCH")

                # Duplicate event replay against restored DB -> 200 DUPLICATE & unchanged trace count
                traces_before = len(h_restored.repo.search_raw_traces(tenant))
                r_replay = h_restored.client.post("/v1/events", headers=restored_ev, json=ev2)
                self.assertEqual(r_replay.status_code, 200, r_replay.text)
                self.assertEqual(r_replay.json()["status"], "DUPLICATE")
                self.assertEqual(len(h_restored.repo.search_raw_traces(tenant)), traces_before)
            finally:
                if h_restored is not None:
                    h_restored.close()
                h.close()

    # ------------------------------------------------------------------
    # Gate PAWL-01: Reference Vectors, Contiguous Prefix, IPW Auth, Alarm & Opt-In Gate
    # ------------------------------------------------------------------

    def test_gate_pawl01_reference_vectors_contiguous_prefix_binomial_alarm_and_opt_in_gate(
        self,
    ) -> None:
        # 1. Exact WSR Theorem 2 reference vectors + Howard cross-check
        wsr_40 = wsr_empirical_bernstein_cs([1.0] * 40, alpha=0.05, scale_bound=1.0, c=0.5)
        self.assertFalse(wsr_40.empty_intersection)
        assert wsr_40.lcb is not None and wsr_40.ucb is not None
        self.assertAlmostEqual(wsr_40.lcb, 0.6233, places=4)
        self.assertEqual(wsr_40.ucb, 1.0)

        wsr_empty_int = wsr_empirical_bernstein_cs(
            [1.0] * 40 + [0.0] * 40, alpha=0.05, scale_bound=1.0, c=0.5
        )
        self.assertTrue(wsr_empty_int.empty_intersection)
        self.assertIsNone(wsr_empty_int.lcb)
        self.assertIsNone(wsr_empty_int.ucb)

        wsr_alt = wsr_empirical_bernstein_cs([1.0, 0.0] * 40, alpha=0.05, scale_bound=1.0, c=0.5)
        self.assertFalse(wsr_alt.empty_intersection)
        assert wsr_alt.lcb is not None and wsr_alt.ucb is not None
        self.assertAlmostEqual(wsr_alt.lcb, -0.3811, places=4)
        self.assertAlmostEqual(wsr_alt.ucb, 0.3930, places=4)

        howard_harm = howard_empirical_bernstein_cs([0.0] * 60, alpha=0.05, scale_bound=1.0)
        self.assertFalse(howard_harm.empty_intersection)
        assert howard_harm.ucb is not None
        self.assertLess(howard_harm.ucb, 0.0)
        howard_zero = howard_empirical_bernstein_cs([], alpha=0.05, scale_bound=1.0)
        self.assertEqual(howard_zero.sample_count, 0)
        self.assertIsNone(howard_zero.lcb)
        self.assertIsNone(howard_zero.ucb)

        # 2. Contiguous resolved prefix (80-trial outcome-delay counterexample) & EMPTY_INTERSECTION cert
        h_diag = _make_harness(now="2026-12-26T12:00:00Z", enforce_pawl_retirement_gate=False)
        try:
            tenant = "tenant-pawl"
            pub_hdr = h_diag.auth_headers(tenant_id=tenant, subject="pub-1", roles=["publisher"])
            rev_hdr = h_diag.auth_headers(tenant_id=tenant, subject="rev-1", roles=["reviewer"])
            watchdog = PawlWatchdog(h_diag.repo, h_diag.clock)
            digest = sha256_digest({"pawl": "v1"})

            # Empty intersection experiment -> PROBATION / EMPTY_INTERSECTION
            watchdog.register_experiment(
                tenant,
                PawlExperimentCreateRequest(
                    experiment_id="exp-empty-int",
                    subject_kind="SKILL",
                    subject_id="nonstationary-skill",
                    subject_revision_digest=digest,
                    mode=TrialMode.PAIRED,
                    evaluator_version="eval-v1",
                    assignment_policy="paired",
                    min_samples=20,
                ),
                actor="rev-1",
            )
            for seq in range(1, 81):
                is_first_half = seq <= 40
                watchdog.record_trial(
                    tenant,
                    "exp-empty-int",
                    PawlTrialInput(
                        trial_id=f"ei-{seq}",
                        assignment_seq=seq,
                        baseline_score=0.0 if is_first_half else 1.0,
                        reward=1.0 if is_first_half else 0.0,
                    ),
                )
            cert_empty = watchdog.evaluate_experiment(tenant, "exp-empty-int")
            self.assertEqual(cert_empty.decision, PawlDecision.PROBATION)
            self.assertEqual(cert_empty.diagnostic_code, PawlDiagnostic.EMPTY_INTERSECTION)
            self.assertIsNone(cert_empty.lcb)
            self.assertIsNone(cert_empty.ucb)

            # Outcome-dependent delay counterexample (odd -1 delayed 60s, even +1 immediate)
            watchdog.register_experiment(
                tenant,
                PawlExperimentCreateRequest(
                    experiment_id="exp-delay",
                    subject_kind="SKILL",
                    subject_id="delayed-skill",
                    subject_revision_digest=digest,
                    mode=TrialMode.PAIRED,
                    evaluator_version="eval-v1",
                    assignment_policy="paired",
                    min_samples=20,
                ),
                actor="rev-1",
            )
            for seq in range(1, 81):
                if seq % 2 == 1:
                    t = PawlTrialInput(
                        trial_id=f"d-{seq}",
                        assignment_seq=seq,
                        baseline_score=1.0,
                        reward=0.0,
                        outcome_delay_s=60.0,
                    )
                else:
                    t = PawlTrialInput(
                        trial_id=f"d-{seq}",
                        assignment_seq=seq,
                        baseline_score=0.0,
                        reward=1.0,
                        outcome_delay_s=0.0,
                    )
                watchdog.record_trial(tenant, "exp-delay", t)

            cert_gap = watchdog.evaluate_experiment(tenant, "exp-delay")
            self.assertEqual(cert_gap.resolved_prefix_seq, 0)
            self.assertEqual(cert_gap.sample_count, 0)
            self.assertEqual(cert_gap.pending_count, 40)
            self.assertEqual(cert_gap.unresolved_gaps, 40)
            self.assertEqual(cert_gap.decision, PawlDecision.PROBATION)
            self.assertEqual(cert_gap.diagnostic_code, PawlDiagnostic.UNRESOLVED_PREFIX_GAP)

            h_diag.clock.advance(60.0)
            cert_matured = watchdog.evaluate_experiment(tenant, "exp-delay")
            self.assertEqual(cert_matured.resolved_prefix_seq, 80)
            self.assertEqual(cert_matured.sample_count, 80)
            self.assertEqual(cert_matured.pending_count, 0)
            self.assertEqual(cert_matured.unresolved_gaps, 0)
            self.assertEqual(cert_matured.decision, PawlDecision.PROBATION)
            assert cert_matured.lcb is not None and cert_matured.ucb is not None
            # Odd=-1 (x=0.0), even=+1 (x=1.0) is exact reflection of [1.0, 0.0]*40 -> [-0.3930, 0.3811]
            self.assertAlmostEqual(cert_matured.lcb, -0.3930, places=4)
            self.assertAlmostEqual(cert_matured.ucb, 0.3811, places=4)

            # 3. Registered IPW_WITHHOLDING auth on BOTH arms + q_min bounds via HTTP
            self.assertEqual(
                h_diag.client.post(
                    "/v1/pawl/experiments",
                    headers=rev_hdr,
                    json={
                        "experiment_id": "exp-ipw-unauth",
                        "subject_kind": "SKILL",
                        "subject_id": "sk-ipw",
                        "subject_revision_digest": digest,
                        "mode": "IPW_WITHHOLDING",
                        "evaluator_version": "eval-v1",
                        "assignment_policy": "bernoulli",
                        "q_min": 0.10,
                        "alpha": 0.05,
                        "min_samples": 10,
                        "authorized": False,
                    },
                ).status_code,
                201,
            )
            for seq, withheld in ((1, True), (2, False)):
                r_unauth = h_diag.client.post(
                    "/v1/pawl/experiments/exp-ipw-unauth/trials",
                    headers=rev_hdr,
                    json={
                        "trial_id": f"unauth-{seq}",
                        "assignment_seq": seq,
                        "withholding_prob": 0.20,
                        "withheld": withheld,
                        "baseline_score": 0.5,
                    },
                )
                self.assertEqual(r_unauth.status_code, 403, r_unauth.text)
                self.assertEqual(r_unauth.json()["error"]["code"], "UNAUTHORIZED_WITHHOLDING")

            self.assertEqual(
                h_diag.client.post(
                    "/v1/pawl/experiments",
                    headers=rev_hdr,
                    json={
                        "experiment_id": "exp-ipw-auth",
                        "subject_kind": "SKILL",
                        "subject_id": "sk-ipw",
                        "subject_revision_digest": digest,
                        "mode": "IPW_WITHHOLDING",
                        "evaluator_version": "eval-v1",
                        "assignment_policy": "bernoulli",
                        "q_min": 0.10,
                        "alpha": 0.05,
                        "min_samples": 10,
                        "authorized": True,
                    },
                ).status_code,
                201,
            )
            for bad_q in (0.05, 0.95):
                r_bad_q = h_diag.client.post(
                    "/v1/pawl/experiments/exp-ipw-auth/trials",
                    headers=rev_hdr,
                    json={
                        "trial_id": f"bad-q-{bad_q}",
                        "assignment_seq": 1,
                        "withholding_prob": bad_q,
                        "withheld": False,
                        "baseline_score": 0.5,
                    },
                )
                self.assertEqual(r_bad_q.status_code, 422, r_bad_q.text)
                self.assertEqual(r_bad_q.json()["error"]["code"], "INVALID_WITHHOLDING_PROB")

            # Valid two-step authorized IPW assignment then outcome
            r_assign = h_diag.client.post(
                "/v1/pawl/experiments/exp-ipw-auth/trials",
                headers=rev_hdr,
                json={
                    "trial_id": "ok-ipw-1",
                    "assignment_seq": 1,
                    "withholding_prob": 0.20,
                    "withheld": True,
                    "baseline_score": 0.5,
                },
            )
            self.assertEqual(r_assign.status_code, 201, r_assign.text)
            r_outcome = h_diag.client.post(
                "/v1/pawl/experiments/exp-ipw-auth/trials",
                headers=rev_hdr,
                json={
                    "trial_id": "ok-ipw-1",
                    "assignment_seq": 1,
                    "withholding_prob": 0.20,
                    "withheld": True,
                    "baseline_score": 0.5,
                    "reward": 0.8,
                },
            )
            self.assertEqual(r_outcome.status_code, 200, r_outcome.text)

            # 4. Exact binomial 1% null alarm (<= 12/120 misses, explicit DGP + 95% Wilson CIs)
            max_misses, tail_prob = exact_binomial_upper_alarm(runs=120, alpha=0.05, alarm_tail=0.01)
            self.assertEqual(max_misses, 12)
            self.assertLess(tail_prob, 0.01)
            self.assertAlmostEqual(tail_prob, 0.00719267, places=5)

            sim = run_coverage_simulation(runs=120, trials_per_run=150, alpha=0.05, seed=7)
            self.assertLessEqual(sim["null_misses"], 12)
            self.assertFalse(sim["binomial_alarm_triggered"])
            self.assertEqual(sim["dgp"]["harmful_p_with"], 0.20)
            self.assertEqual(sim["dgp"]["harmful_p_without"], 0.80)
            self.assertAlmostEqual(sim["dgp"]["harmful_true_lift"], -0.60, places=9)
            self.assertEqual(sim["dgp"]["grader_false_pass_rates"], [0.45, 0.70])
            for ci_key, rate_key in (
                ("null_empirical_miscoverage_ci95", "null_empirical_miscoverage_rate"),
                ("harmful_retire_rate_45_fp_ci95", "harmful_retire_rate_45_fp"),
                ("harmful_retire_rate_70_fp_ci95", "harmful_retire_rate_70_fp"),
            ):
                lo, hi = sim[ci_key]
                self.assertGreaterEqual(lo, 0.0)
                self.assertLessEqual(lo, sim[rate_key])
                self.assertLessEqual(sim[rate_key], hi)
                self.assertLessEqual(hi, 1.0)
            self.assertGreaterEqual(sim["harmful_retire_rate_45_fp"], 0.85)
            self.assertGreaterEqual(sim["harmful_retire_rate_70_fp"], 0.50)
            self.assertGreaterEqual(sim["naive_retention_rate_70_fp"], 0.90)

            # 5. Diagnostic default (enforce_pawl_retirement_gate=False) allows promotion
            self.assertEqual(
                h_diag.client.put(
                    "/v1/sources/src-pawl",
                    headers=pub_hdr,
                    json={
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": "2027-01-10T00:00:00Z",
                    },
                ).status_code,
                201,
            )
            r_comp = h_diag.client.put(
                "/v1/rules/rule-pawl/versions/1",
                headers=pub_hdr,
                json={
                    "source_id": "src-pawl",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(r_comp.status_code, 201)
            compiled_digest = r_comp.json()["compiled_digest"]

            watchdog.register_experiment(
                tenant,
                PawlExperimentCreateRequest(
                    experiment_id="exp-rule-harmful",
                    subject_kind="RULE",
                    subject_id="rule-pawl:v1",
                    subject_revision_digest=compiled_digest,
                    mode=TrialMode.PAIRED,
                    evaluator_version="eval-v1",
                    assignment_policy="paired",
                    min_samples=20,
                ),
                actor="rev-1",
            )
            for seq in range(1, 41):
                watchdog.record_trial(
                    tenant,
                    "exp-rule-harmful",
                    PawlTrialInput(
                        trial_id=f"harm-{seq}",
                        assignment_seq=seq,
                        baseline_score=1.0,
                        reward=0.0,
                    ),
                )
            cert_retire = watchdog.evaluate_experiment(tenant, "exp-rule-harmful")
            self.assertEqual(cert_retire.decision, PawlDecision.CERTIFIED_RETIRE)
            self.assertTrue(cert_retire.retirement_recommended)

            # Default diagnostic mode allows promotion despite CERTIFIED_RETIRE
            r_prom_diag = h_diag.client.put(
                "/v1/rules/rule-pawl/versions/1/transitions/tx-diag-prom",
                headers=rev_hdr,
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "r-diag"},
            )
            self.assertEqual(r_prom_diag.status_code, 200, r_prom_diag.text)
            self.assertEqual(r_prom_diag.json()["rule"]["state"], "ACTIVE")
        finally:
            h_diag.close()

        # 6. Opt-in enforcement (enforce_pawl_retirement_gate=True) blocks with 409 CERTIFIED_RETIREMENT_OVERRIDE
        h_gate = _make_harness(now="2026-12-26T12:00:00Z", enforce_pawl_retirement_gate=True)
        try:
            tenant = "tenant-pawl-gated"
            pub_hdr = h_gate.auth_headers(tenant_id=tenant, subject="pub-1", roles=["publisher"])
            rev_hdr = h_gate.auth_headers(tenant_id=tenant, subject="rev-1", roles=["reviewer"])
            watchdog = PawlWatchdog(h_gate.repo, h_gate.clock)

            self.assertEqual(
                h_gate.client.put(
                    "/v1/sources/src-pawl-g",
                    headers=pub_hdr,
                    json={
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": "2027-01-10T00:00:00Z",
                    },
                ).status_code,
                201,
            )
            r_comp_g = h_gate.client.put(
                "/v1/rules/rule-gated/versions/1",
                headers=pub_hdr,
                json={
                    "source_id": "src-pawl-g",
                    "source_revision": 1,
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "operator": "GTE",
                    "action": "SUGGEST_REVIEW",
                    "scope_path": "base/tool:refund.reserve",
                },
            )
            self.assertEqual(r_comp_g.status_code, 201)

            watchdog.register_experiment(
                tenant,
                PawlExperimentCreateRequest(
                    experiment_id="exp-rule-gated",
                    subject_kind="RULE",
                    subject_id="rule-gated:v1",
                    subject_revision_digest=r_comp_g.json()["compiled_digest"],
                    mode=TrialMode.PAIRED,
                    evaluator_version="eval-v1",
                    assignment_policy="paired",
                    min_samples=20,
                ),
                actor="rev-1",
            )
            for seq in range(1, 41):
                watchdog.record_trial(
                    tenant,
                    "exp-rule-gated",
                    PawlTrialInput(
                        trial_id=f"gharm-{seq}",
                        assignment_seq=seq,
                        baseline_score=1.0,
                        reward=0.0,
                    ),
                )
            cert_g = watchdog.evaluate_experiment(tenant, "exp-rule-gated")
            self.assertEqual(cert_g.decision, PawlDecision.CERTIFIED_RETIRE)

            r_blocked = h_gate.client.put(
                "/v1/rules/rule-gated/versions/1/transitions/tx-gated-prom",
                headers=rev_hdr,
                json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "r-gated"},
            )
            self.assertEqual(r_blocked.status_code, 409, r_blocked.text)
            self.assertEqual(r_blocked.json()["error"]["code"], "CERTIFIED_RETIREMENT_OVERRIDE")
            self.assertEqual(
                h_gate.client.get("/v1/rules/rule-gated/versions/1", headers=rev_hdr).json()["state"],
                "SHADOW",
            )
        finally:
            h_gate.close()

    # ------------------------------------------------------------------
    # Gate SCOPE-01: 4 Independent Fixtures, Whole-Segment & Post-Cleanup Shadow
    # ------------------------------------------------------------------

    def test_gate_scope01_four_independent_fixtures_whole_segment_and_post_cleanup_shadow(
        self,
    ) -> None:
        far_valid = "2027-01-10T00:00:00Z"

        # ---- Fixture 1: Two applicable workflow rules -> AMBIGUOUS_SCOPE ----
        h1 = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            t1 = "scope-f1-ambiguous"
            pub1 = h1.auth_headers(tenant_id=t1, subject="pub-1", roles=["publisher"])
            rev1 = h1.auth_headers(tenant_id=t1, subject="rev-1", roles=["reviewer"])
            host1 = h1.auth_headers(tenant_id=t1, subject="host-1", roles=["host"])
            self.assertEqual(
                h1.client.put(
                    "/v1/sources/src-amb",
                    headers=pub1,
                    json={"revision": 1, "threshold_minor": 4000, "valid_until": far_valid},
                ).status_code,
                201,
            )
            for rid in ("wf-rule-a", "wf-rule-b"):
                self.assertEqual(
                    h1.client.put(
                        f"/v1/rules/{rid}/versions/1",
                        headers=pub1,
                        json={
                            "source_id": "src-amb",
                            "source_revision": 1,
                            "tool": "refund.reserve",
                            "currency": "USD",
                            "operator": "GTE",
                            "action": "SUGGEST_REVIEW",
                            "scope_path": "base/tool:refund.reserve/workflow:wf-amb",
                        },
                    ).status_code,
                    201,
                )
                self.assertEqual(
                    h1.client.put(
                        f"/v1/rules/{rid}/versions/1/transitions/tx-{rid}",
                        headers=rev1,
                        json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": rid},
                    ).status_code,
                    200,
                )
            ev_amb = h1.client.post(
                "/v1/evaluations",
                headers=host1,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 5500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-amb",
                },
            )
            self.assertEqual(ev_amb.status_code, 200)
            self.assertEqual(ev_amb.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_amb.json()["reason"], "AMBIGUOUS_SCOPE")
        finally:
            h1.close()

        # ---- Fixture 2: Expired child + live parent at 5500 (before & after cleanup; never-activated SHADOW never suppresses) ----
        h2 = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            t2 = "scope-f2-shadow"
            pub2 = h2.auth_headers(tenant_id=t2, subject="pub-2", roles=["publisher"])
            rev2 = h2.auth_headers(tenant_id=t2, subject="rev-2", roles=["reviewer"])
            host2 = h2.auth_headers(tenant_id=t2, subject="host-2", roles=["host"])
            child_expiry = "2026-12-26T13:00:00Z"

            self.assertEqual(
                h2.client.put(
                    "/v1/sources/src-parent",
                    headers=pub2,
                    json={"revision": 1, "threshold_minor": 5000, "valid_until": far_valid},
                ).status_code,
                201,
            )
            self.assertEqual(
                h2.client.put(
                    "/v1/sources/src-child-exp",
                    headers=pub2,
                    json={"revision": 1, "threshold_minor": 3000, "valid_until": child_expiry},
                ).status_code,
                201,
            )
            # Parent rule (ACTIVE)
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/parent-refund/versions/1",
                    headers=pub2,
                    json={
                        "source_id": "src-parent",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve",
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/parent-refund/versions/1/transitions/tx-p1",
                    headers=rev2,
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rp1"},
                ).status_code,
                200,
            )
            # Activated workflow child (ACTIVE -> was_activated=True)
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/child-exp/versions/1",
                    headers=pub2,
                    json={
                        "source_id": "src-child-exp",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve/workflow:wf-exp",
                        "parent_rule_id": "parent-refund",
                        "parent_version": 1,
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/child-exp/versions/1/transitions/tx-c1",
                    headers=rev2,
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rc1"},
                ).status_code,
                200,
            )
            # Never-activated SHADOW rule quarantined directly (was_activated=False) -> MUST NEVER suppress parent!
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/child-never/versions/1",
                    headers=pub2,
                    json={
                        "source_id": "src-child-exp",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve/workflow:wf-never",
                        "parent_rule_id": "parent-refund",
                        "parent_version": 1,
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/child-never/versions/1/transitions/tx-never-q",
                    headers=rev2,
                    json={
                        "expected_state": "SHADOW",
                        "target_state": "QUARANTINED",
                        "review_id": "r-never",
                    },
                ).status_code,
                200,
            )

            ev_never = h2.client.post(
                "/v1/evaluations",
                headers=host2,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 5500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-never",
                },
            )
            self.assertEqual(ev_never.status_code, 200)
            self.assertEqual(ev_never.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_never.json()["reason"], "MATCH")
            self.assertEqual(ev_never.json()["rule_id"], "parent-refund")

            # Advance past child expiry (parent stays live)
            h2.clock.set("2026-12-26T13:30:00Z")

            # Before DRIFT_PROBE cleanup: expired workflow child shadows parent -> STALE
            ev_before_cleanup = h2.client.post(
                "/v1/evaluations",
                headers=host2,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 5500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-exp",
                },
            )
            self.assertEqual(ev_before_cleanup.status_code, 200)
            self.assertEqual(ev_before_cleanup.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_before_cleanup.json()["reason"], "STALE")
            self.assertTrue(ev_before_cleanup.json()["drift_probe_triggered"])

            # Enqueue & run DRIFT_PROBE cleanup -> child transitions ACTIVE -> QUARANTINED (was_activated=True)
            self.assertEqual(
                h2.client.post("/v1/jobs/drift-probe", headers=rev2, json={"source_id": "*"}).status_code,
                202,
            )
            worker2 = EvaluationWorker(h2.repo, clock=h2.clock)
            self.assertEqual(worker2.run_until_idle(), 1)
            child_after_probe = h2.client.get("/v1/rules/child-exp/versions/1", headers=rev2).json()
            self.assertEqual(child_after_probe["state"], "QUARANTINED")
            self.assertTrue(child_after_probe["was_activated"])

            # After cleanup: retained shadow STILL returns STALE (no silent fallback to parent!)
            ev_after_cleanup = h2.client.post(
                "/v1/evaluations",
                headers=host2,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 5500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-exp",
                },
            )
            self.assertEqual(ev_after_cleanup.status_code, 200)
            self.assertEqual(ev_after_cleanup.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_after_cleanup.json()["reason"], "STALE")
            self.assertTrue(ev_after_cleanup.json()["drift_probe_triggered"])

            # Explicitly RETIRE quarantined child -> now falls back cleanly to live parent
            self.assertEqual(
                h2.client.put(
                    "/v1/rules/child-exp/versions/1/transitions/tx-c-ret",
                    headers=rev2,
                    json={
                        "expected_state": "QUARANTINED",
                        "target_state": "RETIRED",
                        "review_id": "rc-ret",
                    },
                ).status_code,
                200,
            )
            ev_after_retire = h2.client.post(
                "/v1/evaluations",
                headers=host2,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 5500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-exp",
                },
            )
            self.assertEqual(ev_after_retire.status_code, 200)
            self.assertEqual(ev_after_retire.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_after_retire.json()["reason"], "MATCH")
            self.assertEqual(ev_after_retire.json()["rule_id"], "parent-refund")
        finally:
            h2.close()

        # ---- Fixture 3: Unmet precondition on more-specific rule -> PRECONDITION_UNMET ----
        h3 = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            t3 = "scope-f3-precond"
            pub3 = h3.auth_headers(tenant_id=t3, subject="pub-3", roles=["publisher"])
            rev3 = h3.auth_headers(tenant_id=t3, subject="rev-3", roles=["reviewer"])
            host3 = h3.auth_headers(tenant_id=t3, subject="host-3", roles=["host"])
            self.assertEqual(
                h3.client.put(
                    "/v1/sources/src-p3",
                    headers=pub3,
                    json={"revision": 1, "threshold_minor": 5000, "valid_until": far_valid},
                ).status_code,
                201,
            )
            self.assertEqual(
                h3.client.put(
                    "/v1/sources/src-c3",
                    headers=pub3,
                    json={"revision": 1, "threshold_minor": 3000, "valid_until": far_valid},
                ).status_code,
                201,
            )
            # Parent without preconditions (ACTIVE)
            self.assertEqual(
                h3.client.put(
                    "/v1/rules/parent-p3/versions/1",
                    headers=pub3,
                    json={
                        "source_id": "src-p3",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve",
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h3.client.put(
                    "/v1/rules/parent-p3/versions/1/transitions/tx-p3",
                    headers=rev3,
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rp3"},
                ).status_code,
                200,
            )
            # More-specific workflow rule with precondition tier == "enterprise" (ACTIVE)
            self.assertEqual(
                h3.client.put(
                    "/v1/rules/child-pre/versions/1",
                    headers=pub3,
                    json={
                        "source_id": "src-c3",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve/workflow:wf-pre",
                        "preconditions": [
                            {"field": "tier", "operator": "EQ", "value": "enterprise"}
                        ],
                    },
                ).status_code,
                201,
            )
            self.assertEqual(
                h3.client.put(
                    "/v1/rules/child-pre/versions/1/transitions/tx-c3",
                    headers=rev3,
                    json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": "rc3"},
                ).status_code,
                200,
            )
            ev_unmet = h3.client.post(
                "/v1/evaluations",
                headers=host3,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 5500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-pre",
                    "observation": {"tier": "standard"},
                },
            )
            self.assertEqual(ev_unmet.status_code, 200)
            self.assertEqual(ev_unmet.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_unmet.json()["reason"], "PRECONDITION_UNMET")

            ev_met = h3.client.post(
                "/v1/evaluations",
                headers=host3,
                json={
                    "tool": "refund.reserve",
                    "currency": "USD",
                    "amount_minor": 3500,
                    "scope_path": "base/tool:refund.reserve/workflow:wf-pre",
                    "observation": {"tier": "enterprise"},
                },
            )
            self.assertEqual(ev_met.status_code, 200)
            self.assertEqual(ev_met.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_met.json()["reason"], "MATCH")
        finally:
            h3.close()

        # ---- Fixture 4: Parent drift cascades to explicit child while sibling survives + pay!=payroll + SCOPE_MISMATCH ----
        h4 = _make_harness(now="2026-12-26T12:00:00Z")
        try:
            t4 = "scope-f4-cascade"
            pub4 = h4.auth_headers(tenant_id=t4, subject="pub-4", roles=["publisher"])
            rev4 = h4.auth_headers(tenant_id=t4, subject="rev-4", roles=["reviewer"])
            host4 = h4.auth_headers(tenant_id=t4, subject="host-4", roles=["host"])

            for sid, thresh in (("src-par", 5000), ("src-ch", 3000), ("src-sib", 2000)):
                self.assertEqual(
                    h4.client.put(
                        f"/v1/sources/{sid}",
                        headers=pub4,
                        json={"revision": 1, "threshold_minor": thresh, "valid_until": far_valid},
                    ).status_code,
                    201,
                )

            # Parent at base/tool:refund.reserve
            self.assertEqual(
                h4.client.put(
                    "/v1/rules/parent-4/versions/1",
                    headers=pub4,
                    json={
                        "source_id": "src-par",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve",
                    },
                ).status_code,
                201,
            )
            # Explicit child at workflow:pay
            self.assertEqual(
                h4.client.put(
                    "/v1/rules/child-4/versions/1",
                    headers=pub4,
                    json={
                        "source_id": "src-ch",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve/workflow:pay",
                        "parent_rule_id": "parent-4",
                        "parent_version": 1,
                    },
                ).status_code,
                201,
            )
            # Independent sibling at workflow:pay on separate tool/source
            self.assertEqual(
                h4.client.put(
                    "/v1/rules/sib-4/versions/1",
                    headers=pub4,
                    json={
                        "source_id": "src-sib",
                        "source_revision": 1,
                        "tool": "shipping.approve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:shipping.approve/workflow:pay",
                    },
                ).status_code,
                201,
            )
            for rid in ("parent-4", "child-4", "sib-4"):
                self.assertEqual(
                    h4.client.put(
                        f"/v1/rules/{rid}/versions/1/transitions/tx-{rid}",
                        headers=rev4,
                        json={"expected_state": "SHADOW", "target_state": "ACTIVE", "review_id": rid},
                    ).status_code,
                    200,
                )

            # Whole-segment check: workflow:pay MUST NOT match workflow:payroll!
            ev_payroll_scoped = h4.client.post(
                "/v1/evaluations",
                headers=host4,
                json={
                    "tool": "shipping.approve",
                    "currency": "USD",
                    "amount_minor": 2500,
                    "scope_path": "base/tool:shipping.approve/workflow:payroll",
                },
            )
            self.assertEqual(ev_payroll_scoped.status_code, 200)
            self.assertEqual(ev_payroll_scoped.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_payroll_scoped.json()["reason"], "NO_ACTIVE")

            # Direct rule_id outside workflow (pay vs payroll) -> SCOPE_MISMATCH
            ev_payroll_direct = h4.client.post(
                "/v1/evaluations",
                headers=host4,
                json={
                    "rule_id": "sib-4",
                    "tool": "shipping.approve",
                    "currency": "USD",
                    "amount_minor": 2500,
                    "scope_path": "base/tool:shipping.approve/workflow:payroll",
                },
            )
            self.assertEqual(ev_payroll_direct.status_code, 200)
            self.assertEqual(ev_payroll_direct.json()["decision"], "NO_ADVICE")
            self.assertEqual(ev_payroll_direct.json()["reason"], "SCOPE_MISMATCH")

            # Exact workflow:pay matches
            ev_pay_direct = h4.client.post(
                "/v1/evaluations",
                headers=host4,
                json={
                    "rule_id": "sib-4",
                    "tool": "shipping.approve",
                    "currency": "USD",
                    "amount_minor": 2500,
                    "scope_path": "base/tool:shipping.approve/workflow:pay",
                },
            )
            self.assertEqual(ev_pay_direct.status_code, 200)
            self.assertEqual(ev_pay_direct.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_pay_direct.json()["reason"], "MATCH")

            # Parent source drift rev 2 cascades quarantine to parent-4 AND explicit child-4; sib-4 survives
            r_drift4 = h4.client.put(
                "/v1/sources/src-par",
                headers=pub4,
                json={"revision": 2, "threshold_minor": 8000, "valid_until": far_valid},
            )
            self.assertEqual(r_drift4.status_code, 201, r_drift4.text)
            q_by_rule = {item["rule_id"]: item for item in r_drift4.json()["quarantined_rules"]}
            self.assertEqual(set(q_by_rule.keys()), {"parent-4", "child-4"})
            self.assertEqual(q_by_rule["parent-4"]["reason"], "SOURCE_REVISION_SUPERSEDED")
            self.assertEqual(q_by_rule["child-4"]["reason"], "PARENT_RULE_QUARANTINED")

            # Sibling remains ACTIVE and serves MATCH
            self.assertEqual(
                h4.client.get("/v1/rules/sib-4/versions/1", headers=host4).json()["state"],
                "ACTIVE",
            )
            ev_sib_survives = h4.client.post(
                "/v1/evaluations",
                headers=host4,
                json={
                    "rule_id": "sib-4",
                    "tool": "shipping.approve",
                    "currency": "USD",
                    "amount_minor": 2500,
                    "scope_path": "base/tool:shipping.approve/workflow:pay",
                },
            )
            self.assertEqual(ev_sib_survives.status_code, 200)
            self.assertEqual(ev_sib_survives.json()["decision"], "SUGGEST_REVIEW")
            self.assertEqual(ev_sib_survives.json()["reason"], "MATCH")
        finally:
            h4.close()

    # ------------------------------------------------------------------
    # Gate CONTRACT-01: OpenAPI Equality, Canonical Fixtures, Guard Export, MCP & Metrics
    # ------------------------------------------------------------------

    def test_gate_contract01_full_openapi_example_schemas_and_guard_export(self) -> None:
        signing_key = "contract-01-guard-hmac-key"
        h = _make_harness(now="2026-12-26T12:00:00Z", guard_signing_key=signing_key)
        try:
            # 1. Full dict equality of contracts/memvm-openapi-v0.1.json == app.openapi() (3.1.1)
            committed_openapi = json.loads(OPENAPI_CONTRACT_PATH.read_text(encoding="utf-8"))
            live_openapi = h.app.openapi()
            self.assertEqual(live_openapi["openapi"], "3.1.1")
            self.assertEqual(committed_openapi, live_openapi)

            # 2. Validate examples/canonical_ord7_drift.json + embedded v1 event + live replay
            raw_scenario = json.loads(CANONICAL_DRIFT_FIXTURE_PATH.read_text(encoding="utf-8"))
            scenario = CanonicalDriftScenario.model_validate(raw_scenario)
            self.assertEqual(scenario.sources_initial[0].source_id, "large-amount")
            self.assertEqual(scenario.source_drift_update.source_id, "large-amount")
            self.assertEqual(scenario.rules_initial[0].input.source_id, "large-amount")
            self.assertEqual(scenario.rule_after_drift.input.source_id, "large-amount")
            self.assertEqual(raw_scenario["event_envelope"]["data"]["order_id"], "ord-7")
            self.assertEqual(
                raw_scenario["event_envelope"]["data"]["source_refs"],
                ["large-amount@rev2"],
            )
            event_schema = json.loads(EVENT_SCHEMA_PATH.read_text(encoding="utf-8"))
            _validate_event_against_json_schema(raw_scenario["event_envelope"], event_schema)
            EventEnvelope.model_validate(raw_scenario["event_envelope"])

            # Replay canonical scenario against live FastAPI app and assert every boundary vector
            h.clock.set(scenario.reference_now)
            tenant = scenario.tenant_id
            pub_hdr = h.auth_headers(tenant_id=tenant, subject="pub-canon", roles=["publisher"])
            rev_hdr = h.auth_headers(tenant_id=tenant, subject="rev-canon", roles=["reviewer"])
            host_hdr = h.auth_headers(tenant_id=tenant, subject="host-canon", roles=["host"])
            ev_hdr = h.auth_headers(
                tenant_id=tenant,
                subject="adapter-canon",
                roles=["event_producer"],
                producer=scenario.event_envelope.producer,
            )

            for src_entry in scenario.sources_initial:
                r = h.client.put(
                    f"/v1/sources/{src_entry.source_id}",
                    headers=pub_hdr,
                    json=src_entry.request.model_dump(mode="json"),
                )
                self.assertEqual(r.status_code, 201, r.text)
            for rule_entry in scenario.rules_initial:
                rc = h.client.put(
                    f"/v1/rules/{rule_entry.rule_id}/versions/{rule_entry.version}",
                    headers=pub_hdr,
                    json=rule_entry.input.model_dump(mode="json"),
                )
                self.assertEqual(rc.status_code, 201, rc.text)
                rp = h.client.put(
                    f"/v1/rules/{rule_entry.rule_id}/versions/{rule_entry.version}/transitions/tx-init-{rule_entry.rule_id}",
                    headers=rev_hdr,
                    json={
                        "expected_state": "SHADOW",
                        "target_state": "ACTIVE",
                        "review_id": f"rev-init-{rule_entry.rule_id}",
                    },
                )
                self.assertEqual(rp.status_code, 200, rp.text)

            def _assert_phase_vectors(phase: str) -> None:
                phase_vecs = [v for v in scenario.boundary_vectors if v.phase == phase]
                self.assertGreater(len(phase_vecs), 0, f"No boundary vectors for phase {phase}")
                for vec in phase_vecs:
                    payload: dict[str, Any] = {
                        "tool": vec.tool,
                        "currency": vec.currency,
                        "amount_minor": vec.amount_minor,
                        "scope_path": vec.scope_path,
                    }
                    if vec.rule_id is not None:
                        payload["rule_id"] = vec.rule_id
                    resp = h.client.post("/v1/evaluations", headers=host_hdr, json=payload)
                    self.assertEqual(resp.status_code, 200, f"{vec.name}: {resp.text}")
                    data = resp.json()
                    self.assertEqual(data["decision"], vec.expected_decision.value, vec.name)
                    self.assertEqual(data["reason"], vec.expected_reason.value, vec.name)
                    if vec.expected_rule_version is not None:
                        self.assertEqual(data["rule_version"], vec.expected_rule_version, vec.name)
                    if vec.expected_source_revision is not None:
                        self.assertEqual(data["source_revision"], vec.expected_source_revision, vec.name)
                    if vec.expected_threshold_minor is not None:
                        self.assertEqual(data["threshold_minor"], vec.expected_threshold_minor, vec.name)

            _assert_phase_vectors("rev1_active")

            # Publish drift rev 2
            r_drift = h.client.put(
                f"/v1/sources/{scenario.source_drift_update.source_id}",
                headers=pub_hdr,
                json=scenario.source_drift_update.request.model_dump(mode="json"),
            )
            self.assertEqual(r_drift.status_code, 201, r_drift.text)
            _assert_phase_vectors("after_rev2_drift")

            # Compile & promote rev 2 rule
            r_v2_comp = h.client.put(
                f"/v1/rules/{scenario.rule_after_drift.rule_id}/versions/{scenario.rule_after_drift.version}",
                headers=pub_hdr,
                json=scenario.rule_after_drift.input.model_dump(mode="json"),
            )
            self.assertEqual(r_v2_comp.status_code, 201, r_v2_comp.text)
            r_v2_prom = h.client.put(
                f"/v1/rules/{scenario.rule_after_drift.rule_id}/versions/{scenario.rule_after_drift.version}/transitions/tx-v2-prom",
                headers=rev_hdr,
                json={
                    "expected_state": "SHADOW",
                    "target_state": "ACTIVE",
                    "review_id": "rev-v2-prom",
                },
            )
            self.assertEqual(r_v2_prom.status_code, 200, r_v2_prom.text)
            _assert_phase_vectors("rev2_active")

            # Ingest embedded canonical v1 event through POST /v1/events
            r_ev_ingest = h.client.post(
                "/v1/events",
                headers=ev_hdr,
                json=raw_scenario["event_envelope"],
            )
            self.assertEqual(r_ev_ingest.status_code, 202, r_ev_ingest.text)
            self.assertEqual(r_ev_ingest.json()["status"], "ACCEPTED")

            # 3. Validate all 100 lines of examples/paired_cohort_sample.jsonl against PairRecordInput & score_cohort
            raw_lines = [
                line.strip()
                for line in PAIRED_COHORT_FIXTURE_PATH.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(raw_lines), 100)
            parsed_pairs = [PairRecordInput.model_validate(json.loads(line)) for line in raw_lines]
            self.assertTrue(all(p.split == PairSplit.EVAL for p in parsed_pairs))
            self.assertEqual(len({p.split_group for p in parsed_pairs}), 100)
            self.assertEqual(len({p.pair_id for p in parsed_pairs}), 100)

            summary = score_cohort(parsed_pairs, decision_threshold=0.05, min_pairs=20)
            self.assertEqual(summary["valid_pairs"], 100)
            self.assertEqual(summary["excluded_pairs"], 0)
            self.assertEqual(summary["both_correct"], 70)
            self.assertEqual(summary["helped"], 14)
            self.assertEqual(summary["harmed"], 6)
            self.assertEqual(summary["neither_correct"], 10)
            self.assertAlmostEqual(summary["paired_difference"], 0.08, places=12)
            self.assertEqual(summary["critical_regressions"], 0)
            self.assertEqual(summary["recommendation"], "RECOMMEND_PROMOTE")

            # 4. ConstraintPackage export + digest & HMAC signature verification
            r_pkg = h.client.get(
                f"/v1/rules/{scenario.rule_after_drift.rule_id}/versions/{scenario.rule_after_drift.version}/constraint-package",
                headers=host_hdr,
            )
            self.assertEqual(r_pkg.status_code, 200, r_pkg.text)
            pkg = ConstraintPackage.model_validate(r_pkg.json())
            self.assertEqual(pkg.mode, "TIGHTEN_ONLY")
            self.assertEqual(pkg.threshold_minor, 8000)
            self.assertTrue(verify_constraint_package(pkg, signing_key=signing_key))
            self.assertFalse(verify_constraint_package(pkg, signing_key="wrong-signing-key"))
            tampered = pkg.model_copy(update={"threshold_minor": 1})
            self.assertFalse(verify_constraint_package(tampered, signing_key=signing_key))

            # 5. GET /metrics contains ZERO forbidden labels (tenant_id, order_id, operation_id)
            r_metrics = h.client.get("/metrics")
            self.assertEqual(r_metrics.status_code, 200)
            metrics_text = r_metrics.text
            self.assertIn("memvm_evaluations_total", metrics_text)
            for forbidden in ("tenant_id", "order_id", "operation_id"):
                self.assertNotIn(forbidden, metrics_text)
                with self.assertRaises(ValueError):
                    MetricsRegistry().register_counter("bad_metric", [forbidden])
        finally:
            h.close()

        # 6. Real subprocess MCP 2025-11-25 stdio round-trip (initialize -> notifications/initialized -> tools/list -> tools/call)
        with tempfile.TemporaryDirectory() as tmpdir:
            mcp_db = Path(tmpdir) / "mcp_contract.db"
            repo = SQLiteRepository(mcp_db)
            try:
                repo.apply_migrations()
                clock = SystemClock()
                lifecycle = LifecycleService(repo, clock)
                compiler = RuleCompiler(repo, clock)
                lifecycle.publish_source(
                    tenant_id="acme",
                    source_id="ord-7",
                    req=SourcePublishRequest(
                        revision=1,
                        threshold_minor=5000,
                        valid_until=clock.now() + timedelta(days=30),
                    ),
                    actor="pub-1",
                )
                compiler.compile_rule(
                    tenant_id="acme",
                    rule_id="refund-high",
                    version=1,
                    rule_input=RuleInput(
                        source_id="ord-7",
                        source_revision=1,
                        tool="refund.reserve",
                        currency="USD",
                        operator=Operator.GTE,
                        action=RuleAction.SUGGEST_REVIEW,
                        scope_path="base/tool:refund.reserve",
                    ),
                    actor="pub-1",
                )
                lifecycle.transition_rule(
                    tenant_id="acme",
                    rule_id="refund-high",
                    version=1,
                    transition_id="tx-mcp-1",
                    req=TransitionRequest(
                        expected_state=RuleState.SHADOW,
                        target_state=RuleState.ACTIVE,
                        review_id="rev-mcp-1",
                    ),
                    reviewer_id="rev-1",
                )
            finally:
                repo.close()

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "memvm.cli.main",
                    "--db",
                    str(mcp_db),
                    "mcp",
                    "--tenant",
                    "acme",
                    "--subject",
                    "host-mcp",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=_subprocess_env(),
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            try:
                def _send(obj: dict[str, Any]) -> None:
                    assert proc.stdin is not None
                    proc.stdin.write(json.dumps(obj) + "\n")
                    proc.stdin.flush()

                def _recv() -> dict[str, Any]:
                    assert proc.stdout is not None
                    line = proc.stdout.readline()
                    self.assertNotEqual(line, "", "MCP subprocess closed stdout unexpectedly")
                    parsed = json.loads(line)
                    self.assertIsInstance(parsed, dict)
                    return parsed

                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": {"name": "contract-01", "version": "1.0.0"},
                        },
                    }
                )
                init_resp = _recv()
                self.assertEqual(init_resp["id"], 1)
                self.assertEqual(init_resp["result"]["protocolVersion"], "2025-11-25")

                # Notification MUST NOT produce any stdout line; next line must be id=2
                _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                list_resp = _recv()
                self.assertEqual(list_resp["id"], 2)
                self.assertEqual(
                    [t["name"] for t in list_resp["result"]["tools"]],
                    [
                        "memvm.evaluate",
                        "memvm.trace_search",
                        "memvm.watchdog_status",
                        "memvm.source_get",
                    ],
                )

                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.evaluate",
                            "arguments": {
                                "tool": "refund.reserve",
                                "currency": "USD",
                                "amount_minor": 7000,
                                "scope_path": "base/tool:refund.reserve",
                            },
                        },
                    }
                )
                call_resp = _recv()
                self.assertEqual(call_resp["id"], 3)
                self.assertIs(call_resp["result"]["isError"], False)
                self.assertEqual(
                    call_resp["result"]["structuredContent"]["decision"],
                    "SUGGEST_REVIEW",
                )
                self.assertEqual(
                    call_resp["result"]["structuredContent"]["reason"],
                    "MATCH",
                )
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)
                stderr_out = proc.stderr.read()
                proc.stdout.close()
                proc.stderr.close()
            self.assertEqual(proc.returncode, 0, f"MCP exited non-zero: {stderr_out}")


if __name__ == "__main__":
    unittest.main()
