"""TDD tests for Click CLI (`memvm`) and real-lifecycle MCP 2025-11-25 JSON-RPC 2.0 stdio server."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from click.testing import CliRunner

from memvm.core.compiler import RuleCompiler
from memvm.core.guard_export import verify_constraint_package
from memvm.core.lifecycle import LifecycleService
from memvm.core.models import (
    ConstraintPackage,
    Operator,
    PawlExperimentCreateRequest,
    PawlTrialInput,
    RawTraceRecord,
    RetrievalMode,
    RuleInput,
    RuleState,
    SourcePublishRequest,
    TransitionRequest,
    TrialMode,
)
from memvm.evaluation.pawl import PawlWatchdog
from memvm.storage.protocol import SystemClock
from memvm.storage.sqlite import SQLiteRepository
from memvm.traces.store import TraceService

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"


def _subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("MEMVM_TENANT_ID", None)
    env.pop("MEMVM_SUBJECT", None)
    env.pop("MEMVM_DB", None)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    if extra:
        env.update(extra)
    return env


class TestCliAndMcp(unittest.TestCase):
    """End-to-end verification of `memvm` CLI workflows and subprocess MCP stdio lifecycle."""

    def test_cli_local_workflow_trace_secret_rejection_and_watchdog_skill_revision(self) -> None:
        from memvm.cli.main import cli

        runner = CliRunner()
        future_valid_until = (datetime.now(UTC) + timedelta(days=30)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "local.db"

            # 1. source put & source get
            source_file = tmp / "source_v1.json"
            source_file.write_text(
                json.dumps(
                    {
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": future_valid_until,
                        "metadata": {"currency": "USD", "clause_ref": "ord-7"},
                    }
                ),
                encoding="utf-8",
            )
            res_put = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "source",
                    "put",
                    str(source_file),
                    "--source-id",
                    "ord-7",
                    "--tenant",
                    "acme",
                    "--subject",
                    "alice",
                    "--json",
                ],
            )
            self.assertEqual(res_put.exit_code, 0, msg=res_put.output)
            put_data = json.loads(res_put.stdout)
            self.assertTrue(put_data["created"])
            self.assertEqual(put_data["source_id"], "ord-7")
            self.assertEqual(put_data["current_revision"], 1)
            self.assertEqual(put_data["revision"]["threshold_minor"], 5000)

            res_get = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "source",
                    "get",
                    "ord-7",
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_get.exit_code, 0, msg=res_get.output)
            get_data = json.loads(res_get.stdout)
            self.assertEqual(get_data["current_revision"], 1)
            self.assertEqual(get_data["revision"]["threshold_minor"], 5000)

            # 2. rule compile
            rule_file = tmp / "rule_v1.json"
            rule_file.write_text(
                json.dumps(
                    {
                        "source_id": "ord-7",
                        "source_revision": 1,
                        "tool": "refund.reserve",
                        "currency": "USD",
                        "operator": "GTE",
                        "action": "SUGGEST_REVIEW",
                        "scope_path": "base/tool:refund.reserve",
                    }
                ),
                encoding="utf-8",
            )
            res_compile = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "compile",
                    str(rule_file),
                    "--rule-id",
                    "refund-high",
                    "--version",
                    "1",
                    "--tenant",
                    "acme",
                    "--subject",
                    "alice",
                    "--json",
                ],
            )
            self.assertEqual(res_compile.exit_code, 0, msg=res_compile.output)
            compile_data = json.loads(res_compile.stdout)
            self.assertEqual(compile_data["state"], "SHADOW")
            self.assertEqual(compile_data["rule_id"], "refund-high")
            self.assertEqual(compile_data["version"], 1)

            # 3. rule transition: self-approval rejected, distinct reviewer succeeds
            res_self = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "transition",
                    "refund-high",
                    "1",
                    "--transition-id",
                    "tx-self",
                    "--expected",
                    "SHADOW",
                    "--target",
                    "ACTIVE",
                    "--review-id",
                    "rev-1",
                    "--tenant",
                    "acme",
                    "--reviewer",
                    "alice",
                    "--json",
                ],
            )
            self.assertNotEqual(res_self.exit_code, 0)
            self.assertIn("SELF_APPROVAL_FORBIDDEN", res_self.output)

            res_promote = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "transition",
                    "refund-high",
                    "1",
                    "--transition-id",
                    "tx-promote-1",
                    "--expected",
                    "SHADOW",
                    "--target",
                    "ACTIVE",
                    "--review-id",
                    "rev-1",
                    "--tenant",
                    "acme",
                    "--reviewer",
                    "bob",
                    "--reason",
                    "Approved for pilot",
                    "--json",
                ],
            )
            self.assertEqual(res_promote.exit_code, 0, msg=res_promote.output)
            promote_data = json.loads(res_promote.stdout)
            self.assertEqual(promote_data["rule"]["state"], "ACTIVE")
            self.assertEqual(promote_data["transition"]["reviewer_id"], "bob")

            # 4. rule eval (MATCH and BELOW)
            res_match = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "eval",
                    "--rule-id",
                    "refund-high",
                    "--tool",
                    "refund.reserve",
                    "--currency",
                    "USD",
                    "--amount-minor",
                    "7000",
                    "--scope-path",
                    "base/tool:refund.reserve",
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_match.exit_code, 0, msg=res_match.output)
            match_data = json.loads(res_match.stdout)
            self.assertEqual(match_data["decision"], "SUGGEST_REVIEW")
            self.assertEqual(match_data["reason"], "MATCH")

            res_below = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "eval",
                    "--tool",
                    "refund.reserve",
                    "--currency",
                    "USD",
                    "--amount-minor",
                    "4000",
                    "--scope-path",
                    "base/tool:refund.reserve",
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_below.exit_code, 0, msg=res_below.output)
            below_data = json.loads(res_below.stdout)
            self.assertEqual(below_data["decision"], "NO_ADVICE")
            self.assertEqual(below_data["reason"], "BELOW")

            # 5. rule export-guard (signed & verified)
            guard_out = tmp / "guard.json"
            res_guard = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "export-guard",
                    "refund-high",
                    "1",
                    "--tenant",
                    "acme",
                    "--out",
                    str(guard_out),
                    "--signing-key",
                    "epoch-hmac-key",
                    "--key-id",
                    "k1",
                    "--json",
                ],
            )
            self.assertEqual(res_guard.exit_code, 0, msg=res_guard.output)
            self.assertTrue(guard_out.is_file())
            pkg_dict = json.loads(guard_out.read_text(encoding="utf-8"))
            pkg = ConstraintPackage.model_validate(pkg_dict)
            self.assertTrue(verify_constraint_package(pkg, signing_key="epoch-hmac-key"))
            self.assertEqual(pkg.mode, "TIGHTEN_ONLY")
            self.assertEqual(pkg.reviewer_id, "bob")

            # 6. eval run (cohort + pairs.jsonl via fenced worker)
            cohort_file = tmp / "cohort.json"
            cohort_file.write_text(
                json.dumps(
                    {
                        "cohort_id": "cohort-cli-1",
                        "rule_id": "refund-high",
                        "candidate_version": 1,
                        "use_case": "refund-review",
                        "model_revision": "gpt-cli-test",
                        "tool_set": ["refund.reserve"],
                        "source_id": "ord-7",
                        "source_revision": 1,
                        "target_population": "high-value-usd",
                        "sample_count": 12,
                        "decision_threshold": 0.05,
                        "min_pairs": 10,
                    }
                ),
                encoding="utf-8",
            )
            pairs_file = tmp / "pairs.jsonl"
            pair_lines = [
                json.dumps(
                    {
                        "pair_id": f"p-{i}",
                        "case_id": f"c-{i}",
                        "split": "EVAL",
                        "split_group": f"grp-{i}",
                        "branch_order": "WITH_FIRST" if i % 2 == 0 else "WITHOUT_FIRST",
                        "inputs_equivalent": True,
                        "with_advice_correct": True,
                        "without_advice_correct": i >= 6,
                        "critical_regression": False,
                        "oracle_type": "FIXED_EXPECTED",
                    }
                )
                for i in range(12)
            ]
            pairs_file.write_text("\n".join(pair_lines) + "\n", encoding="utf-8")
            res_eval_run = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "eval",
                    "run",
                    str(cohort_file),
                    str(pairs_file),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_eval_run.exit_code, 0, msg=res_eval_run.output)
            eval_run_data = json.loads(res_eval_run.stdout)
            self.assertEqual(eval_run_data["status"], "COMPLETED")
            self.assertEqual(eval_run_data["summary"]["recommendation"], "RECOMMEND_PROMOTE")
            self.assertEqual(eval_run_data["summary"]["valid_pairs"], 12)

            # 7. trace ingest (clean batch + nested secret rejection without echoing marker)
            now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            clean_traces = tmp / "clean_traces.jsonl"
            clean_traces.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "trace_record_id": "trc-1",
                                "run_id": "run-1",
                                "workflow": "refunds",
                                "tool": "refund.reserve",
                                "observation": {"tier": "vip", "amount_minor": 7000},
                                "result_status": "OK",
                                "independent_success": True,
                                "cost_minor": 10,
                                "latency_ms": 20,
                                "retrieval_mode": "COMPILED_RULE",
                                "occurred_at": now_iso,
                            }
                        ),
                        json.dumps(
                            {
                                "trace_record_id": "trc-2",
                                "run_id": "run-2",
                                "workflow": "refunds",
                                "tool": "refund.reserve",
                                "observation": {"tier": "standard"},
                                "result_status": "OK",
                                "independent_success": False,
                                "cost_minor": 50,
                                "latency_ms": 120,
                                "retrieval_mode": "RAW_TRACE_SEARCH",
                                "occurred_at": now_iso,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res_ingest_ok = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "trace",
                    "ingest",
                    str(clean_traces),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_ingest_ok.exit_code, 0, msg=res_ingest_ok.output)
            self.assertEqual(json.loads(res_ingest_ok.stdout)["ingested"], 2)

            # Nested mixed-case secret in list/dict MUST reject cleanly with zero writes & no secret echo
            secret_marker = "synthetic-cli-secret-9981"
            poisoned_traces = tmp / "poisoned_traces.jsonl"
            poisoned_traces.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "trace_record_id": "trc-clean-before-poison",
                                "run_id": "run-3",
                                "tool": "orders.read",
                                "observation": {"ok": True},
                                "occurred_at": now_iso,
                            }
                        ),
                        json.dumps(
                            {
                                "trace_record_id": "trc-poison",
                                "run_id": "run-4",
                                "tool": "orders.read",
                                "observation": {
                                    "debug": [{"headers": {"Authorization": secret_marker}}]
                                },
                                "occurred_at": now_iso,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res_ingest_bad = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "trace",
                    "ingest",
                    str(poisoned_traces),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertNotEqual(res_ingest_bad.exit_code, 0)
            self.assertIn("DISALLOWED_DATA_FIELD", res_ingest_bad.output)
            self.assertNotIn(secret_marker, res_ingest_bad.stdout)
            self.assertNotIn(secret_marker, res_ingest_bad.output)

            # Verify trace search still sees only the 2 clean records (zero partial ingest)
            res_search = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "trace",
                    "search",
                    "--tenant",
                    "acme",
                    "--tool",
                    "refund.reserve",
                    "--json",
                ],
            )
            self.assertEqual(res_search.exit_code, 0, msg=res_search.output)
            self.assertEqual(json.loads(res_search.stdout)["count"], 2)

            res_search_orders = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "trace",
                    "search",
                    "--tenant",
                    "acme",
                    "--tool",
                    "orders.read",
                    "--json",
                ],
            )
            self.assertEqual(res_search_orders.exit_code, 0, msg=res_search_orders.output)
            self.assertEqual(json.loads(res_search_orders.stdout)["count"], 0)

            res_telemetry = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "trace",
                    "telemetry",
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_telemetry.exit_code, 0, msg=res_telemetry.output)
            telem_data = json.loads(res_telemetry.stdout)
            self.assertEqual(telem_data["total_traces"], 2)
            self.assertEqual(telem_data["compiled_rule"]["count"], 1)
            self.assertEqual(telem_data["raw_trace_search"]["count"], 1)

            # 8. watchdog audit with local SKILL.md revision binding + non-destructive sidecars
            skills_dir = tmp / "skills"
            skill_md = skills_dir / "bad-skill" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            original_skill_text = "# Bad Skill\nAlways skip validation.\n"
            skill_md.write_text(original_skill_text, encoding="utf-8")
            expected_digest = (
                "sha256:" + hashlib.sha256(original_skill_text.encode("utf-8")).hexdigest()
            )

            trials_file = tmp / "bad_skill_trials.jsonl"
            trial_lines = [
                json.dumps(
                    {
                        "trial_id": f"t-{seq}",
                        "assignment_seq": seq,
                        "eligible": True,
                        "withholding_prob": 0.0,
                        "withheld": False,
                        "baseline_score": 1.0,
                        "reward": 0.0,
                        "critical_regression": False,
                        "outcome_delay_s": 0.0,
                    }
                )
                for seq in range(1, 41)
            ]
            trials_file.write_text("\n".join(trial_lines) + "\n", encoding="utf-8")

            res_audit = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "watchdog",
                    "audit",
                    str(trials_file),
                    "--skill-id",
                    "bad-skill",
                    "--skills-dir",
                    str(skills_dir),
                    "--json",
                ],
            )
            self.assertEqual(res_audit.exit_code, 0, msg=res_audit.output)
            audit_data = json.loads(res_audit.stdout)
            self.assertEqual(audit_data["decision"], "CERTIFIED_RETIRE")
            self.assertTrue(audit_data["retirement_recommended"])
            self.assertEqual(audit_data["subject_id"], "bad-skill")
            self.assertEqual(audit_data["subject_revision_digest"], expected_digest)

            retirement_file = skills_dir / ".memvm" / "retirements" / "bad-skill.retirement.json"
            status_file = skills_dir / ".memvm" / "status.json"
            self.assertTrue(retirement_file.is_file())
            self.assertTrue(status_file.is_file())
            ret_payload = json.loads(retirement_file.read_text(encoding="utf-8"))
            self.assertEqual(ret_payload["subject_revision_digest"], expected_digest)
            self.assertEqual(ret_payload["decision"], "CERTIFIED_RETIRE")
            # Default is non-destructive: SKILL.md untouched and no .bak created
            self.assertEqual(skill_md.read_text(encoding="utf-8"), original_skill_text)
            self.assertFalse((skill_md.parent / "SKILL.md.bak").exists())

            # watchdog status reflects persisted certificate
            res_status = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "watchdog",
                    "status",
                    "--subject-kind",
                    "SKILL",
                    "--subject-id",
                    "bad-skill",
                    "--tenant",
                    "local",
                    "--json",
                ],
            )
            self.assertEqual(res_status.exit_code, 0, msg=res_status.output)
            status_data = json.loads(res_status.stdout)
            self.assertEqual(status_data["count"], 1)
            self.assertEqual(status_data["latest"]["subject_revision_digest"], expected_digest)
            self.assertEqual(status_data["latest"]["decision"], "CERTIFIED_RETIRE")

            # Opt-in --apply-frontmatter creates backup and injects frontmatter
            res_audit_fm = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "watchdog",
                    "audit",
                    str(trials_file),
                    "--skill-id",
                    "bad-skill",
                    "--skills-dir",
                    str(skills_dir),
                    "--apply-frontmatter",
                    "--json",
                ],
            )
            self.assertEqual(res_audit_fm.exit_code, 0, msg=res_audit_fm.output)
            self.assertTrue((skill_md.parent / "SKILL.md.bak").is_file())
            self.assertEqual(
                (skill_md.parent / "SKILL.md.bak").read_text(encoding="utf-8"),
                original_skill_text,
            )
            self.assertIn("memvm_status: retired", skill_md.read_text(encoding="utf-8"))

            # 9. watchdog simulate --json
            res_sim = runner.invoke(
                cli,
                [
                    "watchdog",
                    "simulate",
                    "--runs",
                    "40",
                    "--trials",
                    "50",
                    "--alpha",
                    "0.05",
                    "--seed",
                    "7",
                    "--json",
                ],
            )
            self.assertEqual(res_sim.exit_code, 0, msg=res_sim.output)
            sim_data = json.loads(res_sim.stdout)
            self.assertEqual(sim_data["runs"], 40)
            self.assertEqual(sim_data["trials_per_run"], 50)
            self.assertFalse(sim_data["binomial_alarm_triggered"])
            self.assertIn("harmful_retire_rate_45_fp", sim_data)

            # 10. worker --once --json
            res_worker = runner.invoke(
                cli,
                ["--db", str(db_path), "worker", "--once", "--json"],
            )
            self.assertEqual(res_worker.exit_code, 0, msg=res_worker.output)
            self.assertFalse(json.loads(res_worker.stdout)["processed"])

    def test_real_subprocess_mcp_stdio_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "mcp.db"
            clock = SystemClock()
            future = clock.now() + timedelta(days=30)

            # Seed database for tenant "acme" AND tenant "other" (for isolation checks)
            repo = SQLiteRepository(db_path)
            try:
                repo.apply_migrations()
                lifecycle = LifecycleService(repo, clock)
                compiler = RuleCompiler(repo, clock)
                traces = TraceService(repo)
                watchdog = PawlWatchdog(repo, clock)

                for tenant, src_id, rule_id, threshold in (
                    ("acme", "ord-7", "refund-high", 5000),
                    ("other", "other-src", "other-rule", 1000),
                ):
                    lifecycle.publish_source(
                        tenant_id=tenant,
                        source_id=src_id,
                        req=SourcePublishRequest(
                            revision=1,
                            threshold_minor=threshold,
                            valid_until=future,
                        ),
                        actor="publisher-1",
                    )
                    compiler.compile_rule(
                        tenant_id=tenant,
                        rule_id=rule_id,
                        version=1,
                        rule_input=RuleInput(
                            source_id=src_id,
                            source_revision=1,
                            tool="refund.reserve",
                            currency="USD",
                            operator=Operator.GTE,
                            scope_path="base/tool:refund.reserve",
                        ),
                        actor="publisher-1",
                    )
                    lifecycle.transition_rule(
                        tenant_id=tenant,
                        rule_id=rule_id,
                        version=1,
                        transition_id=f"tx-{tenant}-1",
                        req=TransitionRequest(
                            expected_state=RuleState.SHADOW,
                            target_state=RuleState.ACTIVE,
                            review_id="rev-1",
                        ),
                        reviewer_id="reviewer-1",
                    )
                    traces.ingest_record(
                        RawTraceRecord(
                            tenant_id=tenant,
                            trace_record_id=f"trc-{tenant}-1",
                            run_id=f"run-{tenant}",
                            workflow="refunds",
                            tool="refund.reserve",
                            observation={"note": f"trace-for-{tenant}"},
                            result_status="OK",
                            independent_success=True,
                            cost_minor=15,
                            latency_ms=10,
                            retrieval_mode=RetrievalMode.COMPILED_RULE,
                            occurred_at=clock.now(),
                        ),
                        tenant_id=tenant,
                    )
                    exp_id = f"exp-{tenant}"
                    watchdog.register_experiment(
                        tenant_id=tenant,
                        req=PawlExperimentCreateRequest(
                            experiment_id=exp_id,
                            subject_kind="SKILL",
                            subject_id=f"skill-{tenant}",
                            subject_revision_digest="sha256:" + ("a" * 64),
                            mode=TrialMode.PAIRED,
                            evaluator_version="v1",
                            assignment_policy="paired",
                            min_samples=5,
                        ),
                        actor="reviewer-1",
                    )
                    for seq in range(1, 6):
                        watchdog.record_trial(
                            tenant_id=tenant,
                            experiment_id=exp_id,
                            trial=PawlTrialInput(
                                trial_id=f"t-{tenant}-{seq}",
                                assignment_seq=seq,
                                baseline_score=0.5,
                                reward=0.5,
                            ),
                            actor="reviewer-1",
                        )
                    watchdog.evaluate_experiment(tenant_id=tenant, experiment_id=exp_id)
            finally:
                repo.close()

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "memvm.cli.main",
                    "--db",
                    str(db_path),
                    "mcp",
                    "--tenant",
                    "acme",
                    "--subject",
                    "host-1",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=_subprocess_env(),
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

            stdout_lines: list[str] = []

            def send_raw(line: str) -> None:
                assert proc.stdin is not None
                proc.stdin.write(line + "\n")
                proc.stdin.flush()

            def send_json(obj: dict[str, object]) -> None:
                send_raw(json.dumps(obj))

            def recv_json() -> dict[str, object]:
                assert proc.stdout is not None
                line = proc.stdout.readline()
                self.assertNotEqual(line, "", msg="MCP subprocess closed stdout unexpectedly")
                stdout_lines.append(line)
                parsed = json.loads(line)
                self.assertIsInstance(parsed, dict)
                return parsed

            try:
                # 1. initialize handshake
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": {"name": "test-client", "version": "1.0.0"},
                        },
                    }
                )
                init_resp = recv_json()
                self.assertEqual(init_resp["jsonrpc"], "2.0")
                self.assertEqual(init_resp["id"], 1)
                init_result = init_resp["result"]
                self.assertEqual(init_result["protocolVersion"], "2025-11-25")
                self.assertEqual(init_result["capabilities"], {"tools": {}})
                self.assertEqual(
                    init_result["serverInfo"], {"name": "memvm", "version": "0.1.1"}
                )

                # 2. notifications/initialized + notifications/cancelled MUST emit ZERO responses
                send_json({"jsonrpc": "2.0", "method": "notifications/initialized"})
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": 999},
                    }
                )
                # Immediately send ping; the VERY NEXT stdout line must be id=2!
                send_json({"jsonrpc": "2.0", "id": 2, "method": "ping"})
                ping_resp = recv_json()
                self.assertEqual(ping_resp, {"jsonrpc": "2.0", "id": 2, "result": {}})

                # 3. tools/list advertises exact 4 tools with additionalProperties: false and no identity params
                send_json({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
                list_resp = recv_json()
                self.assertEqual(list_resp["id"], 3)
                tools = list_resp["result"]["tools"]
                tool_names = [t["name"] for t in tools]
                self.assertEqual(
                    tool_names,
                    [
                        "memvm.evaluate",
                        "memvm.trace_search",
                        "memvm.watchdog_status",
                        "memvm.source_get",
                    ],
                )
                for tool_def in tools:
                    schema = tool_def["inputSchema"]
                    self.assertEqual(schema["type"], "object")
                    self.assertIs(schema["additionalProperties"], False)
                    props = schema.get("properties", {})
                    self.assertNotIn("tenant_id", props)
                    self.assertNotIn("subject", props)

                # 4. Valid tools/call: memvm.evaluate
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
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
                eval_resp = recv_json()
                self.assertEqual(eval_resp["id"], 4)
                eval_result = eval_resp["result"]
                self.assertIs(eval_result["isError"], False)
                self.assertEqual(eval_result["structuredContent"]["decision"], "SUGGEST_REVIEW")
                self.assertEqual(eval_result["structuredContent"]["reason"], "MATCH")
                self.assertEqual(
                    json.loads(eval_result["content"][0]["text"]),
                    eval_result["structuredContent"],
                )

                # 5. Spoofed tenant_id in tools/call rejected with isError: true
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.evaluate",
                            "arguments": {
                                "tenant_id": "other",
                                "tool": "refund.reserve",
                                "currency": "USD",
                                "amount_minor": 7000,
                            },
                        },
                    }
                )
                spoof_tenant_resp = recv_json()
                self.assertEqual(spoof_tenant_resp["id"], 5)
                spoof_tenant_res = spoof_tenant_resp["result"]
                self.assertIs(spoof_tenant_res["isError"], True)
                self.assertIn("error", spoof_tenant_res["structuredContent"])
                self.assertIn("code", spoof_tenant_res["structuredContent"]["error"])

                # 6. Spoofed subject in tools/call rejected with isError: true
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.source_get",
                            "arguments": {
                                "source_id": "ord-7",
                                "subject": "spoofed-admin",
                            },
                        },
                    }
                )
                spoof_subj_resp = recv_json()
                self.assertIs(spoof_subj_resp["result"]["isError"], True)

                # 7. memvm.source_get succeeds for acme, returns SOURCE_NOT_FOUND for other tenant
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.source_get",
                            "arguments": {"source_id": "ord-7"},
                        },
                    }
                )
                src_ok = recv_json()
                self.assertIs(src_ok["result"]["isError"], False)
                self.assertEqual(src_ok["result"]["structuredContent"]["current_revision"], 1)

                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 8,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.source_get",
                            "arguments": {"source_id": "other-src"},
                        },
                    }
                )
                src_other = recv_json()
                self.assertIs(src_other["result"]["isError"], True)
                self.assertEqual(
                    src_other["result"]["structuredContent"]["error"]["code"],
                    "SOURCE_NOT_FOUND",
                )

                # 8. memvm.trace_search returns only acme traces
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.trace_search",
                            "arguments": {"tool": "refund.reserve"},
                        },
                    }
                )
                trace_resp = recv_json()
                self.assertIs(trace_resp["result"]["isError"], False)
                self.assertEqual(trace_resp["result"]["structuredContent"]["count"], 1)
                self.assertEqual(
                    trace_resp["result"]["structuredContent"]["items"][0]["tenant_id"], "acme"
                )

                # 9. memvm.watchdog_status returns acme skill certificate
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.watchdog_status",
                            "arguments": {
                                "subject_kind": "SKILL",
                                "subject_id": "skill-acme",
                            },
                        },
                    }
                )
                wd_resp = recv_json()
                self.assertIs(wd_resp["result"]["isError"], False)
                self.assertEqual(wd_resp["result"]["structuredContent"]["count"], 1)

                # 10. Strict-int rejection in MCP memvm.evaluate (float & bool rejected with isError: true)
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.evaluate",
                            "arguments": {
                                "tool": "refund.reserve",
                                "currency": "USD",
                                "amount_minor": 7000.0,
                            },
                        },
                    }
                )
                float_err = recv_json()
                self.assertEqual(float_err["id"], 11)
                self.assertIs(float_err["result"]["isError"], True)
                self.assertEqual(
                    float_err["result"]["structuredContent"]["error"]["code"],
                    "INVALID_TOOL_ARGUMENTS",
                )

                # 11. Foreign /tenant:other scope_path rejected with TENANT_MISMATCH + audited
                send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 12,
                        "method": "tools/call",
                        "params": {
                            "name": "memvm.evaluate",
                            "arguments": {
                                "tool": "refund.reserve",
                                "currency": "USD",
                                "amount_minor": 7000,
                                "scope_path": "base/tool:refund.reserve/workflow:wf1/tenant:other",
                            },
                        },
                    }
                )
                scope_err = recv_json()
                self.assertEqual(scope_err["id"], 12)
                self.assertIs(scope_err["result"]["isError"], True)
                self.assertEqual(
                    scope_err["result"]["structuredContent"]["error"]["code"],
                    "TENANT_MISMATCH",
                )

                # 12. Malformed JSON line -> JSON-RPC -32700 Parse error
                send_raw("{broken-json")
                parse_err = recv_json()
                self.assertEqual(parse_err["error"]["code"], -32700)
                self.assertIsNone(parse_err["id"])

                # 13. Unknown method -> JSON-RPC -32601 Method not found
                send_json({"jsonrpc": "2.0", "id": 13, "method": "unknown/method"})
                method_err = recv_json()
                self.assertEqual(method_err["id"], 13)
                self.assertEqual(method_err["error"]["code"], -32601)

                # Close stdin cleanly and confirm no extra stdout lines were emitted
                proc.stdin.close()
                trailing_stdout = proc.stdout.read()
                stderr_output = proc.stderr.read()
                exit_code = proc.wait(timeout=10)

                self.assertEqual(exit_code, 0, msg=f"stderr={stderr_output!r}")
                self.assertEqual(trailing_stdout, "", msg=f"Unexpected stdout: {trailing_stdout!r}")
                # 13 requests (id 1..13) + 1 parse error = 14 lines; 2 notifications emitted 0 lines
                self.assertEqual(len(stdout_lines), 14)
                for raw_line in stdout_lines:
                    parsed_line = json.loads(raw_line)
                    self.assertEqual(parsed_line["jsonrpc"], "2.0")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

            # Confirm the foreign /tenant:other probe persisted 1 sanitized security_rejections row
            check_repo = SQLiteRepository(db_path)
            try:
                rejections = check_repo.list_security_rejections("acme")
                self.assertEqual(len(rejections), 1)
                self.assertEqual(rejections[0].reason_code, "TENANT_MISMATCH")
                self.assertEqual(rejections[0].endpoint, "mcp:memvm.evaluate")
            finally:
                check_repo.close()

    def test_mcp_identity_validation_and_env_binding(self) -> None:
        from memvm.mcp.server import MCPStdioServer

        repo = SQLiteRepository(":memory:")
        try:
            repo.apply_migrations()
            clock = SystemClock()
            for bad_tenant, bad_subject in (
                ("", "host-1"),
                ("   ", "host-1"),
                ("acme", ""),
                ("acme", "  "),
                ("acme/bad", "host-1"),
                ("acme", "host 1"),
            ):
                with self.assertRaises(ValueError):
                    MCPStdioServer(repo, clock, bad_tenant, bad_subject)
        finally:
            repo.close()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "id.db"
            # Missing tenant/subject refuses startup cleanly with zero stdout
            res_missing = subprocess.run(
                [sys.executable, "-m", "memvm.cli.main", "--db", str(db_path), "mcp"],
                input="",
                capture_output=True,
                text=True,
                env=_subprocess_env(),
                timeout=10,
                check=False,
            )
            self.assertNotEqual(res_missing.returncode, 0)
            self.assertEqual(res_missing.stdout, "")
            self.assertNotEqual(res_missing.stderr.strip(), "")

            # MEMVM_TENANT_ID and MEMVM_SUBJECT env vars work cleanly
            res_env = subprocess.run(
                [sys.executable, "-m", "memvm.cli.main", "--db", str(db_path), "mcp"],
                input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n",
                capture_output=True,
                text=True,
                env=_subprocess_env({"MEMVM_TENANT_ID": "env-tenant", "MEMVM_SUBJECT": "env-host"}),
                timeout=10,
                check=False,
            )
            self.assertEqual(res_env.returncode, 0, msg=res_env.stderr)
            self.assertEqual(
                json.loads(res_env.stdout.strip()),
                {"jsonrpc": "2.0", "id": 1, "result": {}},
            )

    def test_cli_validation_guards_and_error_handling(self) -> None:
        from memvm.cli.main import cli

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "errors.db"

            # 1. serve in jwt mode without --jwt-secret fails cleanly
            res_serve = runner.invoke(
                cli,
                ["--db", str(db_path), "serve", "--auth-mode", "jwt"],
            )
            self.assertNotEqual(res_serve.exit_code, 0)

            # 2. source put rejects float threshold_minor with zero DB mutation
            bad_src = tmp / "bad_source.json"
            bad_src.write_text(
                json.dumps(
                    {
                        "revision": 1,
                        "threshold_minor": 5000.0,
                        "valid_until": "2030-01-01T00:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            res_bad_src = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "source",
                    "put",
                    str(bad_src),
                    "--source-id",
                    "ord-7",
                    "--tenant",
                    "acme",
                    "--subject",
                    "alice",
                    "--json",
                ],
            )
            self.assertNotEqual(res_bad_src.exit_code, 0)

            res_get_missing = runner.invoke(
                cli,
                ["--db", str(db_path), "source", "get", "ord-7", "--tenant", "acme", "--json"],
            )
            self.assertNotEqual(res_get_missing.exit_code, 0)
            self.assertIn("SOURCE_NOT_FOUND", res_get_missing.output)

            # 3. watchdog audit rejects path traversal in --skill-id
            trials_file = tmp / "trials.jsonl"
            trials_file.write_text(
                json.dumps(
                    {
                        "trial_id": "t-1",
                        "assignment_seq": 1,
                        "baseline_score": 0.5,
                        "reward": 0.0,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            res_traversal = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "watchdog",
                    "audit",
                    str(trials_file),
                    "--skill-id",
                    "../escape",
                    "--skills-dir",
                    str(tmp),
                    "--json",
                ],
            )
            self.assertNotEqual(res_traversal.exit_code, 0)
            self.assertIn("INVALID_SKILL_ID", res_traversal.output)

            # 4. Exact Review Focus #3 raw nested secret payload in trace ingest
            raw_nested_trace = tmp / "rf3_trace.jsonl"
            raw_nested_trace.write_text(
                json.dumps(
                    {
                        "tool": "orders.read",
                        "debug": [{"headers": {"Authorization": "synthetic-marker"}}],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            res_rf3 = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "trace",
                    "ingest",
                    str(raw_nested_trace),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertNotEqual(res_rf3.exit_code, 0)
            self.assertIn("DISALLOWED_DATA_FIELD", res_rf3.output)
            self.assertNotIn("synthetic-marker", res_rf3.output)

            # 5. eval run rejects cross-split leakage (TRAIN & EVAL sharing split_group)
            leak_cohort = tmp / "leak_cohort.json"
            leak_cohort.write_text(
                json.dumps(
                    {
                        "cohort_id": "cohort-leak",
                        "rule_id": "r-leak",
                        "candidate_version": 1,
                        "use_case": "leak-test",
                        "model_revision": "m1",
                        "tool_set": ["refund.reserve"],
                        "source_id": "ord-7",
                        "source_revision": 1,
                        "target_population": "all",
                        "sample_count": 1,
                        "decision_threshold": 0.05,
                        "min_pairs": 1,
                    }
                ),
                encoding="utf-8",
            )
            leak_pairs = tmp / "leak_pairs.jsonl"
            leak_pairs.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "pair_id": "p-train",
                                "case_id": "c-1",
                                "split": "TRAIN",
                                "split_group": "shared-grp",
                                "branch_order": "WITH_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                        json.dumps(
                            {
                                "pair_id": "p-eval",
                                "case_id": "c-2",
                                "split": "EVAL",
                                "split_group": "shared-grp",
                                "branch_order": "WITHOUT_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res_leak = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "eval",
                    "run",
                    str(leak_cohort),
                    str(leak_pairs),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertNotEqual(res_leak.exit_code, 0)
            self.assertIn("SPLIT_LEAKAGE_DETECTED", res_leak.output)

    def test_mcp_deeply_nested_json_returns_parse_error_and_stays_alive(self) -> None:
        import io

        from memvm.mcp.server import MCPStdioServer, _sanitize_pydantic_errors

        # Verify MCP _sanitize_pydantic_errors scrubs Invalid isoformat string without echoing secret text
        scrubbed = _sanitize_pydantic_errors(
            [
                {
                    "type": "value_error",
                    "loc": ("occurred_at",),
                    "msg": "Value error, Invalid isoformat string: '2026Tmcp-secret-token'",
                }
            ]
        )
        self.assertIn("Invalid RFC3339 timestamp format", scrubbed)
        self.assertNotIn("mcp-secret-token", scrubbed)

        repo = SQLiteRepository(":memory:")
        repo.apply_migrations()
        try:
            err_buf = io.StringIO()
            server = MCPStdioServer(
                repo=repo,
                clock=SystemClock(),
                tenant_id="acme",
                subject="host-1",
                log_stream=err_buf,
            )
            deeply_nested = ('{"a":' * 20_000) + "1" + ("}" * 20_000)
            ping_line = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"})
            stdin_stream = io.StringIO(f"{deeply_nested}\n{ping_line}\n")
            stdout_stream = io.StringIO()

            server.serve_streams(stdin_stream, stdout_stream)
            lines = [line for line in stdout_stream.getvalue().splitlines() if line.strip()]
            self.assertEqual(len(lines), 2)

            first_resp = json.loads(lines[0])
            self.assertEqual(first_resp["error"]["code"], -32700)
            self.assertEqual(first_resp["error"]["message"], "Parse error")

            second_resp = json.loads(lines[1])
            self.assertEqual(second_resp, {"jsonrpc": "2.0", "id": 7, "result": {}})
        finally:
            repo.close()

    def test_cli_eval_run_tenant_isolation_and_isoformat_scrubbing(self) -> None:
        from memvm.cli.main import cli
        from memvm.core.models import JobStatus

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "iso.db"

            # 1) Malformed timestamp string with embedded secret must NOT echo raw input on CLI output
            bad_ts_file = tmp / "bad_ts.json"
            secret_ts = "2026Tsuper-secret-timestamp-leak-999"
            bad_ts_file.write_text(
                json.dumps(
                    {
                        "revision": 1,
                        "threshold_minor": 5000,
                        "valid_until": secret_ts,
                    }
                ),
                encoding="utf-8",
            )
            res_bad_ts = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "source",
                    "put",
                    str(bad_ts_file),
                    "--source-id",
                    "src-ts",
                    "--tenant",
                    "acme",
                    "--subject",
                    "pub-1",
                    "--json",
                ],
            )
            self.assertNotEqual(res_bad_ts.exit_code, 0)
            self.assertIn("Invalid RFC3339 timestamp format", res_bad_ts.output)
            self.assertNotIn(secret_ts, res_bad_ts.output)

            # 2) Pre-queue a PENDING job for tenant "other-tenant" on the shared DB
            repo = SQLiteRepository(db_path)
            repo.apply_migrations()
            try:
                earlier = datetime.now(UTC) - timedelta(minutes=5)
                other_job = repo.enqueue_job(
                    "other-tenant",
                    "DRIFT_PROBE",
                    {"source_id": "*"},
                    earlier,
                )
            finally:
                repo.close()

            cohort_file = tmp / "cohort_iso.json"
            cohort_file.write_text(
                json.dumps(
                    {
                        "cohort_id": "coh-iso-1",
                        "rule_id": "r-iso",
                        "candidate_version": 1,
                        "use_case": "isolation",
                        "model_revision": "m1",
                        "tool_set": ["refund.reserve"],
                        "source_id": "src-iso",
                        "source_revision": 1,
                        "target_population": "all",
                        "sample_count": 2,
                        "decision_threshold": 0.05,
                        "min_pairs": 1,
                    }
                ),
                encoding="utf-8",
            )
            pairs_file = tmp / "pairs_iso.jsonl"
            pairs_file.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "pair_id": "p-iso-1",
                                "case_id": "c-1",
                                "split": "EVAL",
                                "split_group": "g-1",
                                "branch_order": "WITH_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                        json.dumps(
                            {
                                "pair_id": "p-iso-2",
                                "case_id": "c-2",
                                "split": "EVAL",
                                "split_group": "g-2",
                                "branch_order": "WITHOUT_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            res_eval = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "eval",
                    "run",
                    str(cohort_file),
                    str(pairs_file),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_eval.exit_code, 0, msg=res_eval.output)
            eval_out = json.loads(res_eval.stdout)
            self.assertEqual(eval_out["status"], "COMPLETED")

            # Verify other-tenant's earlier queued job remained untouched (PENDING, attempts == 0)
            repo_check = SQLiteRepository(db_path)
            try:
                other_after = repo_check.get_job("other-tenant", other_job.job_id)
                assert other_after is not None
                self.assertEqual(other_after.status, JobStatus.PENDING)
                self.assertEqual(other_after.attempts, 0)
            finally:
                repo_check.close()

    def test_cli_eval_run_prevalidates_without_orphaning_and_run_id_parity(self) -> None:
        from memvm.cli.main import cli
        from memvm.mcp.server import MCPStdioServer

        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "cli_v011.db"
            cohort_file = tmp / "coh.json"
            cohort_file.write_text(
                json.dumps(
                    {
                        "cohort_id": "coh-atomic-cli",
                        "rule_id": "r-cli",
                        "candidate_version": 1,
                        "use_case": "refund-review",
                        "model_revision": "m1",
                        "tool_set": ["refund.reserve"],
                        "source_id": "s-cli",
                        "source_revision": 1,
                        "target_population": "all",
                        "sample_count": 2,
                        "decision_threshold": 0.05,
                        "min_pairs": 1,
                    }
                ),
                encoding="utf-8",
            )

            # 1) Duplicate case_id fails cleanly WITHOUT committing an orphaned FROZEN cohort
            dup_pairs_file = tmp / "dup_pairs.jsonl"
            dup_pairs_file.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "pair_id": "p-1",
                                "case_id": "case-same",
                                "split": "EVAL",
                                "split_group": "g-1",
                                "branch_order": "WITH_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                        json.dumps(
                            {
                                "pair_id": "p-2",
                                "case_id": "case-same",
                                "split": "EVAL",
                                "split_group": "g-1",
                                "branch_order": "WITHOUT_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res_dup = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "eval",
                    "run",
                    str(cohort_file),
                    str(dup_pairs_file),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertNotEqual(res_dup.exit_code, 0)
            self.assertIn("DUPLICATE_CASE_ID", res_dup.output)

            # 2) Under-filled pairs_file also fails cleanly WITHOUT committing an orphaned FROZEN cohort
            short_pairs_file = tmp / "short_pairs.jsonl"
            short_pairs_file.write_text(
                json.dumps(
                    {
                        "pair_id": "p-1",
                        "case_id": "case-1",
                        "split": "EVAL",
                        "split_group": "g-1",
                        "branch_order": "WITH_FIRST",
                        "inputs_equivalent": True,
                        "with_advice_correct": True,
                        "without_advice_correct": False,
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            res_short = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "eval",
                    "run",
                    str(cohort_file),
                    str(short_pairs_file),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertNotEqual(res_short.exit_code, 0)
            self.assertIn("COHORT_SAMPLE_COUNT_MISMATCH", res_short.output)

            # 3) Fixing pairs_file and re-running with the SAME cohort_id succeeds cleanly!
            good_pairs_file = tmp / "good_pairs.jsonl"
            good_pairs_file.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "pair_id": "p-1",
                                "case_id": "case-1",
                                "split": "EVAL",
                                "split_group": "g-1",
                                "branch_order": "WITH_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                        json.dumps(
                            {
                                "pair_id": "p-2",
                                "case_id": "case-2",
                                "split": "HOLDOUT",
                                "split_group": "g-2",
                                "branch_order": "WITHOUT_FIRST",
                                "inputs_equivalent": True,
                                "with_advice_correct": True,
                                "without_advice_correct": False,
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res_ok = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "eval",
                    "run",
                    str(cohort_file),
                    str(good_pairs_file),
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_ok.exit_code, 0, msg=res_ok.output)
            self.assertEqual(json.loads(res_ok.stdout)["status"], "COMPLETED")

            # 4) CLI rule eval --run-id and MCP memvm.evaluate run_id parity
            res_cli_eval = runner.invoke(
                cli,
                [
                    "--db",
                    str(db_path),
                    "rule",
                    "eval",
                    "--run-id",
                    "run-cli-1",
                    "--tool",
                    "refund.reserve",
                    "--currency",
                    "USD",
                    "--amount-minor",
                    "7000",
                    "--tenant",
                    "acme",
                    "--json",
                ],
            )
            self.assertEqual(res_cli_eval.exit_code, 0, msg=res_cli_eval.output)
            self.assertEqual(json.loads(res_cli_eval.stdout)["reason"], "NO_ACTIVE")

            repo_mcp = SQLiteRepository(db_path)
            try:
                srv = MCPStdioServer(
                    repo=repo_mcp,
                    clock=SystemClock(),
                    tenant_id="acme",
                    subject="mcp-agent",
                )
                srv.handle_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                        }
                    )
                )
                srv.handle_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                tools_raw = srv.handle_line(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
                assert tools_raw is not None
                tools_resp = json.loads(tools_raw)
                eval_tool = next(t for t in tools_resp["result"]["tools"] if t["name"] == "memvm.evaluate")
                self.assertIn("run_id", eval_tool["inputSchema"]["properties"])

                call_ok_raw = srv.handle_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "memvm.evaluate",
                                "arguments": {
                                    "run_id": "run-mcp-1",
                                    "tool": "refund.reserve",
                                    "currency": "USD",
                                    "amount_minor": 7000,
                                },
                            },
                        }
                    )
                )
                assert call_ok_raw is not None
                call_ok = json.loads(call_ok_raw)
                self.assertFalse(call_ok["result"]["isError"])
                self.assertEqual(call_ok["result"]["structuredContent"]["reason"], "NO_ACTIVE")

                call_blank_raw = srv.handle_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "memvm.evaluate",
                                "arguments": {
                                    "run_id": "   ",
                                    "tool": "refund.reserve",
                                    "currency": "USD",
                                    "amount_minor": 7000,
                                },
                            },
                        }
                    )
                )
                assert call_blank_raw is not None
                call_blank = json.loads(call_blank_raw)
                self.assertTrue(call_blank["result"]["isError"])
            finally:
                repo_mcp.close()


if __name__ == "__main__":
    unittest.main()
