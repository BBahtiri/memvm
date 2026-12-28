"""Replay a refund policy change locally, using the fixture's clock and no services."""

import argparse
import json
from pathlib import Path

from memvm.core import (
    EvaluationRequest,
    RuleInput,
    SourcePublishRequest,
    TransitionRequest,
)
from memvm.core.compiler import RuleCompiler
from memvm.core.evaluator import RuleEvaluator
from memvm.core.lifecycle import LifecycleService
from memvm.storage import FakeClock, SQLiteRepository


def dollars(cents: int) -> str:
    return f"${cents // 100}.{cents % 100:02d}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cents", type=int, default=7000, help="Refund in USD cents")
    args = parser.parse_args()
    if not 0 <= args.cents < 2**63:
        parser.error("--cents must be a nonnegative signed 64-bit integer")

    fixture = Path(__file__).with_name("canonical_ord7_drift.json")
    case = json.loads(fixture.read_text(encoding="utf-8"))
    clock = FakeClock(case["reference_now"])
    tenant = case["tenant_id"]
    initial = case["rules_initial"][0]
    rule_id = initial["rule_id"]
    request = EvaluationRequest(
        rule_id=rule_id,
        tool=initial["input"]["tool"],
        currency=initial["input"]["currency"],
        scope_path=initial["input"]["scope_path"],
        amount_minor=args.cents,
    )

    with SQLiteRepository(":memory:") as repo:
        repo.apply_migrations()
        lifecycle = LifecycleService(repo, clock)
        compiler = RuleCompiler(repo, clock)
        evaluator = RuleEvaluator(repo, clock)

        def evaluate(version: int) -> None:
            rule = repo.get_rule_version(tenant, rule_id, version)
            _, source = repo.get_source(tenant, rule.source_id)
            result = evaluator.evaluate(tenant, request)
            state = f"v{version} {rule.state}"
            print(
                f"{dollars(source.threshold_minor):<10}{state:<19}{result.decision:<18}{result.reason}"
            )

        print(f"{request.tool}   {dollars(args.cents)} {request.currency}   {rule_id}")
        print(f"{'Policy':<10}{'Rule':<19}{'Decision':<18}Reason")
        for source, rule in [
            (case["sources_initial"][0], initial),
            (case["source_drift_update"], case["rule_after_drift"]),
        ]:
            published = lifecycle.publish_source(
                tenant,
                source["source_id"],
                SourcePublishRequest(**source["request"]),
                actor="alice",
            )
            # Observe the gap after quarantine, before approving the replacement.
            for old in published.quarantined_rules:
                if old["rule_id"] == rule_id:
                    evaluate(old["version"])

            version = rule["version"]
            compiler.compile_rule(
                tenant, rule_id, version, RuleInput(**rule["input"]), actor="alice"
            )
            lifecycle.transition_rule(
                tenant,
                rule_id,
                version,
                f"activate-{version}",
                TransitionRequest(
                    expected_state="SHADOW", target_state="ACTIVE", review_id=f"review-{version}"
                ),
                reviewer_id="bob",
            )
            evaluate(version)


if __name__ == "__main__":
    main()
