"""Tests for shared v1 events engine, closed schema, raw-trace store, and telemetry."""

from __future__ import annotations

import json
import math
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from memvm.core.errors import ConflictError, ForbiddenError, ValidationError
from memvm.core.events import (
    DEFAULT_PRODUCER_ALLOWLIST,
    DISALLOWED_DATA_KEYS,
    PROJECTABLE_EVENT_TYPES,
    EventService,
    assert_no_disallowed_keys,
    build_memvm_event,
    project_event_to_trace,
)
from memvm.core.models import EventEnvelope, RawTraceRecord, RetrievalMode
from memvm.storage.protocol import FakeClock, bound_identifier
from memvm.storage.sqlite import SQLiteRepository
from memvm.traces import TraceService, compute_trace_telemetry

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "contracts" / "shared-event-v1.schema.json"


class TestEventsAndTraces(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)
        self.clock = FakeClock(self.now)
        self.repo = SQLiteRepository(":memory:")
        self.repo.apply_migrations()
        self.event_service = EventService(self.repo, self.clock)
        self.trace_service = TraceService(self.repo)

    def tearDown(self) -> None:
        self.repo.close()

    def _inbox_count(self) -> int:
        row = self.repo._conn.execute("SELECT COUNT(*) FROM event_inbox").fetchone()
        assert row is not None
        return int(row[0])

    def _raw_trace_count(self) -> int:
        row = self.repo._conn.execute("SELECT COUNT(*) FROM raw_traces").fetchone()
        assert row is not None
        return int(row[0])

    def _make_event(
        self,
        *,
        tenant_id: str = "acme",
        producer: str = "case_adapter",
        stream_id: str = "case-9",
        seq: int = 1,
        event_id: str = "evt-1",
        run_id: str = "run-1",
        occurred_at: datetime | None = None,
        event_type: str = "tool.observed",
        trace_id: str | None = "tr-1",
        data: dict[str, Any] | None = None,
    ) -> EventEnvelope:
        return EventEnvelope(
            v=1,
            tenant_id=tenant_id,
            producer=producer,
            stream_id=stream_id,
            seq=seq,
            event_id=event_id,
            run_id=run_id,
            occurred_at=self.now if occurred_at is None else occurred_at,
            type=event_type,
            trace_id=trace_id,
            data={"tool": "orders.read"} if data is None else data,
        )

    # ------------------------------------------------------------------
    # Required Test 1
    # ------------------------------------------------------------------

    def test_out_of_order_3_1_2_dedup_collisions_and_typed_trace_projection(self) -> None:
        ev3 = self._make_event(
            seq=3,
            event_id="evt-3",
            run_id="run-3",
            occurred_at=self.now + timedelta(seconds=3),
            data={
                "tool": "orders.read",
                "workflow": "refunds",
                "status": "OK",
                "used_compiled_rule": "false",  # string must NOT coerce to bool
                "independent_success": "false",  # string must NOT coerce to bool
                "cost_minor": "100",  # non-int must default to 0
                "latency_ms": -5,  # negative must default to 0
                "source_refs": ["s-1", 123],  # mixed list must default to []
            },
        )
        ev1 = self._make_event(
            seq=1,
            event_id="evt-1",
            run_id="run-1",
            occurred_at=self.now + timedelta(seconds=1),
            data={
                "tool": "orders.read",
                "workflow": "refunds",
                "result_status": "SUCCESS",
                "used_compiled_rule": True,
                "independent_success": True,
                "cost_minor": 120,
                "latency_ms": 14,
                "source_refs": ["src-a", "src-b"],
            },
        )
        ev2 = self._make_event(
            seq=2,
            event_id="evt-2",
            run_id="run-2",
            occurred_at=self.now + timedelta(seconds=2),
            data={
                "tool": "orders.read",
                "workflow": "refunds",
                "result_status": "FALLBACK",
                # Missing retrieval_mode and used_compiled_rule -> UNKNOWN
                "independent_success": False,
                "cost_minor": 450,
                "latency_ms": 88,
                "source_refs": ["src-c"],
            },
        )

        # Out-of-order 3, 1, 2 delivery must all succeed as ACCEPTED
        for ev in (ev3, ev1, ev2):
            res = self.event_service.ingest_event(
                ev,
                principal_tenant_id="acme",
                principal_subject="svc-adapter",
                principal_producer="case_adapter",
            )
            self.assertEqual(res.status, "ACCEPTED")
            self.assertEqual(res.event_id, ev.event_id)

        self.assertEqual(self._inbox_count(), 3)
        self.assertEqual(self._raw_trace_count(), 3)

        # Replay seq=2 identically -> DUPLICATE, trace count unchanged
        dup_res = self.event_service.ingest_event(
            ev2,
            principal_tenant_id="acme",
            principal_subject="svc-adapter",
            principal_producer="case_adapter",
        )
        self.assertEqual(dup_res.status, "DUPLICATE")
        self.assertEqual(dup_res.event_id, "evt-2")
        self.assertEqual(self._inbox_count(), 3)
        self.assertEqual(self._raw_trace_count(), 3)

        # Same event_id with mutated payload -> 409 EVENT_KEY_COLLISION
        ev2_mutated = ev2.model_copy(update={"data": {**ev2.data, "cost_minor": 999}})
        with self.assertRaises(ConflictError) as ctx_collision:
            self.event_service.ingest_event(
                ev2_mutated,
                principal_tenant_id="acme",
                principal_subject="svc-adapter",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_collision.exception.status_code, 409)
        self.assertEqual(ctx_collision.exception.code, "EVENT_KEY_COLLISION")

        # Reusing seq=2 with a new event_id -> 409 SEQUENCE_CONFLICT
        ev2_seq_conflict = ev2.model_copy(update={"event_id": "evt-2-different"})
        with self.assertRaises(ConflictError) as ctx_seq:
            self.event_service.ingest_event(
                ev2_seq_conflict,
                principal_tenant_id="acme",
                principal_subject="svc-adapter",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_seq.exception.status_code, 409)
        self.assertEqual(ctx_seq.exception.code, "SEQUENCE_CONFLICT")
        self.assertEqual(self._inbox_count(), 3)
        self.assertEqual(self._raw_trace_count(), 3)

        # Inspect strictly projected raw traces
        traces = self.trace_service.search("acme", tool="orders.read")
        by_id = {t.trace_record_id: t for t in traces}
        self.assertEqual(len(by_id), 3)

        t3 = by_id[bound_identifier("evt:case_adapter:evt-3", 128)]
        self.assertEqual(t3.retrieval_mode, RetrievalMode.UNKNOWN)
        self.assertIsNone(t3.independent_success)
        self.assertEqual(t3.cost_minor, 0)
        self.assertEqual(t3.latency_ms, 0)
        self.assertEqual(t3.source_refs, [])
        self.assertEqual(t3.result_status, "OK")
        self.assertEqual(t3.input_shape["used_compiled_rule"], "str")
        self.assertEqual(t3.input_shape["cost_minor"], "str")

        t1 = by_id[bound_identifier("evt:case_adapter:evt-1", 128)]
        self.assertEqual(t1.retrieval_mode, RetrievalMode.COMPILED_RULE)
        self.assertIs(t1.independent_success, True)
        self.assertEqual(t1.cost_minor, 120)
        self.assertEqual(t1.latency_ms, 14)
        self.assertEqual(t1.source_refs, ["src-a", "src-b"])
        self.assertEqual(t1.result_status, "SUCCESS")

        t2 = by_id[bound_identifier("evt:case_adapter:evt-2", 128)]
        self.assertEqual(t2.retrieval_mode, RetrievalMode.UNKNOWN)
        self.assertIs(t2.independent_success, False)
        self.assertEqual(t2.cost_minor, 450)
        self.assertEqual(t2.latency_ms, 88)
        self.assertEqual(t2.source_refs, ["src-c"])

        # Explicit strict bool False -> RAW_TRACE_SEARCH, and explicit retrieval_mode respected
        ev4 = self._make_event(
            seq=4,
            event_id="evt-4",
            run_id="run-4",
            data={
                "tool": "orders.read",
                "used_compiled_rule": False,
                "independent_success": 1,  # int must NOT coerce to True
                "cost_minor": True,  # bool must NOT coerce to 1
                "latency_ms": True,  # bool must NOT coerce to 1
            },
        )
        t4 = project_event_to_trace(ev4)
        assert t4 is not None
        self.assertEqual(t4.retrieval_mode, RetrievalMode.RAW_TRACE_SEARCH)
        self.assertIsNone(t4.independent_success)
        self.assertEqual(t4.cost_minor, 0)
        self.assertEqual(t4.latency_ms, 0)

        ev5 = self._make_event(
            seq=5,
            event_id="evt-5",
            run_id="run-5",
            data={
                "tool": "orders.read",
                "retrieval_mode": "RAW_TRACE_SEARCH",
                "used_compiled_rule": True,  # explicit valid retrieval_mode wins
            },
        )
        t5 = project_event_to_trace(ev5)
        assert t5 is not None
        self.assertEqual(t5.retrieval_mode, RetrievalMode.RAW_TRACE_SEARCH)

    # ------------------------------------------------------------------
    # Required Test 2
    # ------------------------------------------------------------------

    def test_rejects_nested_list_mixed_case_secret_in_events_and_cli_traces(self) -> None:
        poisoned_payload = {
            "tool": "orders.read",
            "debug": [{"headers": {"Authorization": "synthetic-marker"}}],
        }

        # 1) EventService.ingest_event rejects nested mixed-case secret with 422, zero rows, no echo
        poisoned_event = self._make_event(
            seq=1,
            event_id="evt-poison",
            data=poisoned_payload,
        )
        with self.assertRaises(ValidationError) as ctx_ev:
            self.event_service.ingest_event(
                poisoned_event,
                principal_tenant_id="acme",
                principal_subject="svc-adapter",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_ev.exception.status_code, 422)
        self.assertEqual(ctx_ev.exception.code, "DISALLOWED_DATA_FIELD")
        self.assertNotIn("synthetic-marker", ctx_ev.exception.message)
        self.assertNotIn("synthetic-marker", str(ctx_ev.exception))
        self.assertIn("authorization", ctx_ev.exception.message.lower())
        self.assertEqual(self._inbox_count(), 0)
        self.assertEqual(self._raw_trace_count(), 0)

        # 2) TraceService.ingest_records enforces exact same filter (and all-or-nothing batching)
        clean_trace = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-clean",
            run_id="run-1",
            tool="orders.read",
            observation={"order_id": "ord-7"},
            occurred_at=self.now,
        )
        poisoned_trace = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-poison",
            run_id="run-1",
            tool="orders.read",
            observation=poisoned_payload,
            occurred_at=self.now,
        )
        with self.assertRaises(ValidationError) as ctx_tr:
            self.trace_service.ingest_records([clean_trace, poisoned_trace])
        self.assertEqual(ctx_tr.exception.status_code, 422)
        self.assertEqual(ctx_tr.exception.code, "DISALLOWED_DATA_FIELD")
        self.assertNotIn("synthetic-marker", ctx_tr.exception.message)
        self.assertNotIn("synthetic-marker", str(ctx_tr.exception))
        self.assertEqual(self._inbox_count(), 0)
        self.assertEqual(self._raw_trace_count(), 0)

        # 3) Untrusted producer mismatch -> 403 PRODUCER_MISMATCH + ONE sanitized security_rejections row
        valid_ev = self._make_event(
            seq=1,
            event_id="evt-spoof",
            producer="epoch",
            event_type="operation.reserved",
            data={"tool": "refund.reserve", "secret_probe": "do-not-log-this-value"},
        )
        with self.assertRaises(ForbiddenError) as ctx_prod:
            self.event_service.ingest_event(
                valid_ev,
                principal_tenant_id="acme",
                principal_subject="svc-adapter",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_prod.exception.status_code, 403)
        self.assertEqual(ctx_prod.exception.code, "PRODUCER_MISMATCH")
        # Ruling 5: already audited once inside EventService -> security_event must be False
        self.assertFalse(ctx_prod.exception.security_event)
        self.assertEqual(self._inbox_count(), 0)
        self.assertEqual(self._raw_trace_count(), 0)

        rejections = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejections), 1)
        rej = rejections[0]
        self.assertEqual(rej.reason_code, "PRODUCER_MISMATCH")
        self.assertEqual(rej.auth_tenant_id, "acme")
        self.assertEqual(rej.auth_subject, "svc-adapter")
        self.assertEqual(rej.endpoint, "/v1/events")
        serialized_ctx = json.dumps(rej.sanitized_context)
        self.assertNotIn("do-not-log-this-value", serialized_ctx)

    # ------------------------------------------------------------------
    # Required Test 3
    # ------------------------------------------------------------------

    def test_schema_closed_rule_evaluated_example_and_telemetry_buckets(self) -> None:
        # 1) Verify closed JSON Schema Draft 2020-12 contract
        self.assertTrue(SCHEMA_PATH.is_file(), f"Missing schema file: {SCHEMA_PATH}")
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(schema["type"], "object")
        self.assertIs(schema["additionalProperties"], False)
        expected_required = {
            "v",
            "tenant_id",
            "producer",
            "stream_id",
            "seq",
            "event_id",
            "run_id",
            "occurred_at",
            "type",
            "data",
        }
        self.assertEqual(set(schema["required"]), expected_required)
        props = schema["properties"]
        self.assertEqual(props["v"]["const"], 1)
        self.assertEqual(props["v"]["type"], "integer")
        self.assertEqual(props["seq"]["type"], "integer")
        self.assertEqual(props["seq"]["minimum"], 1)
        self.assertEqual(props["occurred_at"]["format"], "date-time")
        self.assertEqual(props["data"]["type"], "object")
        self.assertIn("trace_id", props)
        self.assertNotIn("trace_id", schema["required"])
        self.assertEqual(set(props.keys()), expected_required | {"trace_id"})

        # 2) Verify build_memvm_event for rule.evaluated example
        ev = build_memvm_event(
            "acme",
            "rule-stream-1",
            1,
            "run-eval-1",
            "rule.evaluated",
            {"decision": "SUGGEST_REVIEW", "reason": "MATCH"},
            occurred_at=self.now,
            event_id="evt-rule-eval-1",
            trace_id="trace-eval-1",
        )
        self.assertIsInstance(ev, EventEnvelope)
        self.assertEqual(ev.v, 1)
        self.assertEqual(ev.producer, "memvm")
        self.assertEqual(ev.type, "rule.evaluated")
        self.assertEqual(ev.data, {"decision": "SUGGEST_REVIEW", "reason": "MATCH"})
        dumped = ev.model_dump(mode="json")
        # Every emitted key belongs to the closed schema and all required keys are present
        self.assertTrue(set(dumped.keys()).issubset(set(props.keys())))
        self.assertTrue(expected_required.issubset(set(dumped.keys())))
        # Validate with jsonschema Draft202012Validator when installed
        try:
            import jsonschema

            validator = jsonschema.Draft202012Validator(schema)
            validator.validate(dumped)
            with self.assertRaises(jsonschema.ValidationError):
                validator.validate({**dumped, "unexpected_extra": True})
        except ImportError:
            pass

        # Ingesting rule.evaluated under producer 'memvm' succeeds and does NOT project a raw trace
        res = self.event_service.ingest_event(
            ev,
            principal_tenant_id="acme",
            principal_subject="memvm-engine",
            principal_producer="memvm",
        )
        self.assertEqual(res.status, "ACCEPTED")
        self.assertEqual(self._inbox_count(), 1)
        self.assertEqual(self._raw_trace_count(), 0)

        # 3) Verify compute_trace_telemetry separates compiled_rule, raw_trace_search, unknown
        traces = [
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-c1",
                run_id="r1",
                tool="refund.reserve",
                independent_success=True,
                cost_minor=10,
                latency_ms=5,
                retrieval_mode=RetrievalMode.COMPILED_RULE,
                occurred_at=self.now,
            ),
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-c2",
                run_id="r2",
                tool="refund.reserve",
                independent_success=True,
                cost_minor=20,
                latency_ms=15,
                retrieval_mode=RetrievalMode.COMPILED_RULE,
                occurred_at=self.now,
            ),
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-c3",
                run_id="r3",
                tool="refund.reserve",
                independent_success=None,  # unscored
                cost_minor=30,
                latency_ms=10,
                retrieval_mode=RetrievalMode.COMPILED_RULE,
                occurred_at=self.now,
            ),
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-r1",
                run_id="r4",
                tool="refund.reserve",
                independent_success=True,
                cost_minor=100,
                latency_ms=120,
                retrieval_mode=RetrievalMode.RAW_TRACE_SEARCH,
                occurred_at=self.now,
            ),
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-r2",
                run_id="r5",
                tool="refund.reserve",
                independent_success=False,
                cost_minor=200,
                latency_ms=180,
                retrieval_mode=RetrievalMode.RAW_TRACE_SEARCH,
                occurred_at=self.now,
            ),
            RawTraceRecord(
                tenant_id="acme",
                trace_record_id="tr-u1",
                run_id="r6",
                tool="refund.reserve",
                independent_success=False,
                cost_minor=500,
                latency_ms=900,
                retrieval_mode=RetrievalMode.UNKNOWN,
                occurred_at=self.now,
            ),
        ]
        telemetry = compute_trace_telemetry(traces)
        self.assertEqual(telemetry["total_traces"], 6)

        comp = telemetry["compiled_rule"]
        self.assertEqual(comp["count"], 3)
        self.assertEqual(comp["scored_count"], 2)
        self.assertEqual(comp["success_count"], 2)
        self.assertEqual(comp["failure_count"], 0)
        self.assertAlmostEqual(comp["accuracy"], 1.0)
        self.assertEqual(comp["total_cost_minor"], 60)
        self.assertAlmostEqual(comp["mean_cost_minor"], 20.0)
        self.assertEqual(comp["total_latency_ms"], 30)
        self.assertAlmostEqual(comp["mean_latency_ms"], 10.0)

        raw = telemetry["raw_trace_search"]
        self.assertEqual(raw["count"], 2)
        self.assertEqual(raw["scored_count"], 2)
        self.assertEqual(raw["success_count"], 1)
        self.assertEqual(raw["failure_count"], 1)
        self.assertAlmostEqual(raw["accuracy"], 0.5)
        self.assertEqual(raw["total_cost_minor"], 300)
        self.assertAlmostEqual(raw["mean_cost_minor"], 150.0)
        self.assertEqual(raw["total_latency_ms"], 300)
        self.assertAlmostEqual(raw["mean_latency_ms"], 150.0)

        unk = telemetry["unknown"]
        self.assertEqual(unk["count"], 1)
        self.assertEqual(unk["scored_count"], 1)
        self.assertEqual(unk["success_count"], 0)
        self.assertEqual(unk["failure_count"], 1)
        self.assertAlmostEqual(unk["accuracy"], 0.0)
        self.assertEqual(unk["total_cost_minor"], 500)
        self.assertAlmostEqual(unk["mean_cost_minor"], 500.0)
        self.assertEqual(unk["total_latency_ms"], 900)
        self.assertAlmostEqual(unk["mean_latency_ms"], 900.0)

        cmp = telemetry["comparison"]
        self.assertAlmostEqual(cmp["accuracy_delta"], 0.5)
        self.assertAlmostEqual(cmp["mean_cost_delta_minor"], -130.0)
        self.assertAlmostEqual(cmp["mean_latency_delta_ms"], -140.0)
        self.assertAlmostEqual(cmp["cost_savings_minor_per_trace"], 130.0)
        self.assertAlmostEqual(cmp["latency_savings_ms_per_trace"], 140.0)

    # ------------------------------------------------------------------
    # Additional thorough security, projection, and telemetry edge cases
    # ------------------------------------------------------------------

    def test_ruling5_single_audit_tenant_producer_and_untrusted_type(self) -> None:
        # 1) Foreign tenant_id -> 403 TENANT_MISMATCH, security_event=False, foreign tenant NOT logged
        foreign_ev = self._make_event(
            tenant_id="other-secret-tenant",
            data={"tool": "orders.read", "note": "foreign-payload-value"},
        )
        with self.assertRaises(ForbiddenError) as ctx_t:
            self.event_service.ingest_event(
                foreign_ev,
                principal_tenant_id="acme",
                principal_subject="svc-1",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_t.exception.status_code, 403)
        self.assertEqual(ctx_t.exception.code, "TENANT_MISMATCH")
        self.assertFalse(ctx_t.exception.security_event)
        self.assertNotIn("other-secret-tenant", ctx_t.exception.message)

        # 2) principal_producer=None -> 403 PRODUCER_MISMATCH, security_event=False
        ev_no_prod = self._make_event(seq=2, event_id="evt-np")
        with self.assertRaises(ForbiddenError) as ctx_np:
            self.event_service.ingest_event(
                ev_no_prod,
                principal_tenant_id="acme",
                principal_subject="svc-2",
                principal_producer=None,
            )
        self.assertEqual(ctx_np.exception.status_code, 403)
        self.assertEqual(ctx_np.exception.code, "PRODUCER_MISMATCH")
        self.assertFalse(ctx_np.exception.security_event)

        # 3) Disallowed event type for producer -> 403 UNTRUSTED_EVENT_TYPE, security_event=False
        ev_bad_type = self._make_event(
            seq=3,
            event_id="evt-bt",
            producer="case_adapter",
            event_type="operation.reserved",  # belongs to epoch, not case_adapter
            data={"tool": "refund.reserve", "sensitive_note": "must-not-appear"},
        )
        with self.assertRaises(ForbiddenError) as ctx_ut:
            self.event_service.ingest_event(
                ev_bad_type,
                principal_tenant_id="acme",
                principal_subject="svc-3",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_ut.exception.status_code, 403)
        self.assertEqual(ctx_ut.exception.code, "UNTRUSTED_EVENT_TYPE")
        self.assertFalse(ctx_ut.exception.security_event)

        # 4) Unknown producer matching principal_producer -> 403 UNTRUSTED_EVENT_TYPE
        ev_unknown_prod = self._make_event(
            seq=4,
            event_id="evt-up",
            producer="rogue_service",
            event_type="tool.observed",
        )
        with self.assertRaises(ForbiddenError) as ctx_up:
            self.event_service.ingest_event(
                ev_unknown_prod,
                principal_tenant_id="acme",
                principal_subject="svc-4",
                principal_producer="rogue_service",
            )
        self.assertEqual(ctx_up.exception.status_code, 403)
        self.assertEqual(ctx_up.exception.code, "UNTRUSTED_EVENT_TYPE")
        self.assertFalse(ctx_up.exception.security_event)

        # Exactly 4 sanitized rejection rows for 'acme', 0 for 'other-secret-tenant'
        self.assertEqual(self._inbox_count(), 0)
        self.assertEqual(self._raw_trace_count(), 0)
        self.assertEqual(self.repo.list_security_rejections("other-secret-tenant"), [])
        rejs = self.repo.list_security_rejections("acme")
        self.assertEqual(len(rejs), 4)
        codes = {r.reason_code for r in rejs}
        self.assertEqual(codes, {"TENANT_MISMATCH", "PRODUCER_MISMATCH", "UNTRUSTED_EVENT_TYPE"})
        for r in rejs:
            ctx_json = json.dumps(r.sanitized_context)
            self.assertNotIn("other-secret-tenant", ctx_json)
            self.assertNotIn("foreign-payload-value", ctx_json)
            self.assertNotIn("must-not-appear", ctx_json)

    def test_disallowed_keys_exhaustive_nested_containers_and_whitespace(self) -> None:
        self.assertEqual(
            DISALLOWED_DATA_KEYS,
            frozenset(
                {
                    "prompt",
                    "raw_reasoning",
                    "api_key",
                    "password",
                    "token",
                    "secret",
                    "authorization",
                }
            ),
        )
        for key in DISALLOWED_DATA_KEYS:
            variant = f"  {key.upper()}  "
            payload = {"outer": [({"inner": ({variant: "top-secret-val-999"},)},)]}
            with self.subTest(key=key):
                with self.assertRaises(ValidationError) as ctx:
                    assert_no_disallowed_keys(payload)
                self.assertEqual(ctx.exception.code, "DISALLOWED_DATA_FIELD")
                self.assertEqual(ctx.exception.message, f"Disallowed data field key: {key}")
                self.assertNotIn("top-secret-val-999", ctx.exception.message)

        # Benign similar keys are allowed
        assert_no_disallowed_keys(
            {
                "tool": "orders.read",
                "tokens_used": 120,
                "prompt_template_id": "tpl-1",
                "nested": [{"items": (1, "ok", None, True)}],
            }
        )

        # Disallowed key inside source_refs dict or input_shape also rejected by TraceService
        bad_refs_trace = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-bad-refs",
            run_id="r-1",
            tool="orders.read",
            source_refs=[{"Api_Key": "marker-ref"}],
            occurred_at=self.now,
        )
        with self.assertRaises(ValidationError) as ctx_ref:
            self.trace_service.ingest_records([bad_refs_trace])
        self.assertEqual(ctx_ref.exception.code, "DISALLOWED_DATA_FIELD")
        self.assertNotIn("marker-ref", ctx_ref.exception.message)
        self.assertEqual(self._raw_trace_count(), 0)

    def test_projectable_vs_non_projectable_events_and_bounding(self) -> None:
        self.assertEqual(
            PROJECTABLE_EVENT_TYPES,
            frozenset(
                {
                    "tool.observed",
                    "case.decided",
                    "epoch.resolved",
                    "operation.reserved",
                    "operation.conflict",
                    "operation.rejected",
                }
            ),
        )
        self.assertIn("case_adapter", DEFAULT_PRODUCER_ALLOWLIST)
        self.assertIn("epoch", DEFAULT_PRODUCER_ALLOWLIST)
        self.assertIn("memvm", DEFAULT_PRODUCER_ALLOWLIST)

        # All 6 projectable types produce deterministic RawTraceRecord
        long_event_id = "e" * 128
        for idx, ev_type in enumerate(sorted(PROJECTABLE_EVENT_TYPES), start=1):
            producer = "epoch" if ev_type.startswith(("operation.", "epoch.")) else "case_adapter"
            ev = self._make_event(
                producer=producer,
                seq=idx,
                event_id=long_event_id if idx == 1 else f"evt-{idx}",
                event_type=ev_type,
                data={"amount_minor": 5000, "cost_minor": 2**80, "latency_ms": 2**40},
            )
            tr = project_event_to_trace(ev)
            self.assertIsNotNone(tr)
            assert tr is not None
            self.assertLessEqual(len(tr.trace_record_id), 128)
            self.assertEqual(
                tr.trace_record_id,
                bound_identifier(f"evt:{producer}:{ev.event_id}", 128),
            )
            self.assertEqual(tr.tool, ev_type)  # fallback when data omits tool
            self.assertEqual(tr.cost_minor, 2**63 - 1)
            self.assertEqual(tr.latency_ms, 2**31 - 1)

        # Non-projectable types return None
        non_proj = self._make_event(
            producer="epoch",
            event_type="operation.committed",
            data={"operation_id": "op-1"},
        )
        self.assertIsNone(project_event_to_trace(non_proj))

        # Non-finite float in event data fails cleanly with ValidationError
        nan_ev = self._make_event(
            seq=10,
            event_id="evt-nan",
            data={"tool": "orders.read", "score": math.nan},
        )
        with self.assertRaises(ValidationError) as ctx_nan:
            self.event_service.ingest_event(
                nan_ev,
                principal_tenant_id="acme",
                principal_subject="svc-1",
                principal_producer="case_adapter",
            )
        self.assertEqual(ctx_nan.exception.status_code, 422)
        self.assertEqual(ctx_nan.exception.code, "INVALID_EVENT_DATA")

    def test_trace_service_ingest_search_tenant_isolation_and_empty_telemetry(self) -> None:
        r1 = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-1",
            run_id="run-1",
            workflow="wf-pay",
            tool="refund.reserve",
            observation={"note": "case_100%_ok"},
            result_status="OK",
            independent_success=True,
            cost_minor=50,
            latency_ms=20,
            retrieval_mode=RetrievalMode.COMPILED_RULE,
            occurred_at=self.now,
        )
        r2 = RawTraceRecord(
            tenant_id="acme",
            trace_record_id="tr-2",
            run_id="run-2",
            workflow="wf-other",
            tool="orders.read",
            observation={"note": "fallback"},
            result_status="ERR",
            independent_success=False,
            cost_minor=150,
            latency_ms=120,
            retrieval_mode=RetrievalMode.RAW_TRACE_SEARCH,
            occurred_at=self.now + timedelta(seconds=1),
        )
        self.assertEqual(self.trace_service.ingest_records([r1, r2], tenant_id="acme"), 2)
        self.assertEqual(self.trace_service.ingest_records([]), 0)

        # Cross-tenant guard on ingest_records when tenant_id supplied
        foreign = r1.model_copy(update={"tenant_id": "other", "trace_record_id": "tr-f"})
        with self.assertRaises(ForbiddenError) as ctx_f:
            self.trace_service.ingest_records([foreign], tenant_id="acme")
        self.assertEqual(ctx_f.exception.code, "TENANT_MISMATCH")

        # Filtered deterministic searches & tenant isolation
        self.assertEqual(len(self.trace_service.search("acme", workflow="wf-pay")), 1)
        self.assertEqual(len(self.trace_service.search("acme", independent_success=False)), 1)
        self.assertEqual(len(self.trace_service.search("acme", query="100%_OK")), 1)
        self.assertEqual(self.trace_service.search("other"), [])

        # Empty telemetry returns None for undefined ratios/deltas
        empty = compute_trace_telemetry([])
        self.assertEqual(empty["total_traces"], 0)
        for bucket_name in ("compiled_rule", "raw_trace_search", "unknown"):
            b = empty[bucket_name]
            self.assertEqual(b["count"], 0)
            self.assertEqual(b["scored_count"], 0)
            self.assertIsNone(b["accuracy"])
            self.assertIsNone(b["mean_cost_minor"])
            self.assertIsNone(b["mean_latency_ms"])
        for delta in empty["comparison"].values():
            self.assertIsNone(delta)

        # build_memvm_event rejects disallowed keys and non-memvm event types
        with self.assertRaises(ValidationError) as ctx_bm_sec:
            build_memvm_event(
                "acme",
                "s-1",
                1,
                "run-1",
                "rule.evaluated",
                {"nested": [{"Password": "secret-val"}]},
            )
        self.assertEqual(ctx_bm_sec.exception.code, "DISALLOWED_DATA_FIELD")
        self.assertNotIn("secret-val", ctx_bm_sec.exception.message)

        with self.assertRaises(ValidationError) as ctx_bm_type:
            build_memvm_event("acme", "s-1", 1, "run-1", "operation.reserved", {"ok": True})
        self.assertEqual(ctx_bm_type.exception.code, "UNTRUSTED_EVENT_TYPE")

    def test_event_schema_and_runtime_allowlist_1_to_1_parity_and_epoch_resolved(self) -> None:
        """P2 regression: published JSON Schema and runtime producer allowlist must match 1:1."""
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        producer_prop = schema["properties"]["producer"]
        self.assertEqual(producer_prop.get("enum"), sorted(DEFAULT_PRODUCER_ALLOWLIST.keys()))

        schema_allowlist: dict[str, list[str]] = {}
        for rule in schema.get("allOf", []):
            cond = rule.get("if", {}).get("properties", {}).get("producer", {})
            then_types = rule.get("then", {}).get("properties", {}).get("type", {}).get("enum")
            if "const" in cond and isinstance(then_types, list):
                schema_allowlist[cond["const"]] = list(then_types)

        expected_allowlist = {
            producer: sorted(types) for producer, types in DEFAULT_PRODUCER_ALLOWLIST.items()
        }
        self.assertEqual(schema_allowlist, expected_allowlist)

        # epoch.resolved is allowlisted + projectable alongside operation.reserved
        self.assertIn("epoch.resolved", DEFAULT_PRODUCER_ALLOWLIST["epoch"])
        self.assertIn("epoch.resolved", PROJECTABLE_EVENT_TYPES)
        ev_resolved = self._make_event(
            producer="epoch",
            stream_id="op-resolved-1",
            seq=1,
            event_id="evt-epoch-res-1",
            run_id="run-res-1",
            event_type="epoch.resolved",
            data={"tool": "refund.reserve", "order_id": "ord-7"},
        )
        res = self.event_service.ingest_event(
            ev_resolved,
            principal_tenant_id="acme",
            principal_subject="svc-epoch",
            principal_producer="epoch",
        )
        self.assertEqual(res.status, "ACCEPTED")
        traces = self.trace_service.search("acme", tool="refund.reserve")
        self.assertEqual(len(traces), 1)
        self.assertEqual(traces[0].result_status, "RESOLVED")


if __name__ == "__main__":
    unittest.main()
