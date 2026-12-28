<h3 align="center">
  <img src="https://github.com/BBahtiri/memvm/raw/main/docs/assets/memvm.svg" width="270" alt="MemVM"><br>
  Versioned rules for AI agents
</h3>

<p align="center">
  <a href="https://github.com/BBahtiri/memvm/actions/workflows/ci.yml"><img src="https://github.com/BBahtiri/memvm/actions/workflows/ci.yml/badge.svg?branch=main" alt="MemVM CI"></a>
  <a href="#install"><img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.12+"></a>
  <a href="https://github.com/BBahtiri/memvm/blob/main/docs/reference.md"><img src="https://img.shields.io/badge/Docs-Reference-5945BD" alt="Reference"></a>
  <a href="https://github.com/BBahtiri/memvm/blob/main/contracts/memvm-openapi-v0.1.json"><img src="https://img.shields.io/badge/API-OpenAPI%203.1-007668" alt="OpenAPI 3.1"></a>
  <a href="https://github.com/BBahtiri/memvm/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-435169" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="#run-the-refund-demo">
    <img src="https://github.com/BBahtiri/memvm/raw/main/docs/assets/refund-demo.gif" width="704" alt="Local demo of a $70 refund. MemVM suggests review at $50, returns NO_ACTIVE during the policy change, then BELOW at $80. A second run tests exactly $80.">
  </a>
</p>

**MemVM** checks a proposed tool call against an approved rule and tells the
host whether to request human review. Each rule points to the exact policy
revision it came from. The evaluator runs without a model call.

Suppose an agent is about to reserve a **\$70 refund**. The review threshold
rises from **\$50** to **\$80**. Which rule applies while the replacement
is waiting for approval?

* **When the policy changes**, MemVM publishes the new revision and quarantines
  the rules that depend on the old one in a single transaction. Unrelated rules
  stay active.
* **When the agent asks for advice**, MemVM returns a decision and a reason.
  A lookup by rule ID reports `NO_ACTIVE` until a reviewer approves the
  replacement. The same request then returns `BELOW`.

<p align="center">
  <a href="https://github.com/BBahtiri/memvm/blob/main/docs/assets/rule-flow.svg">
    <img src="https://github.com/BBahtiri/memvm/raw/main/docs/assets/rule-flow.svg" width="100%" alt="A publisher compiles a policy clause into a shadow rule. A separate reviewer activates it. The evaluator combines the active rule and an agent's proposed refund, then returns advice to the host.">
  </a>
</p>

The host decides whether to execute the tool. **`NO_ADVICE` never grants
permission to call a tool.**

## Contents

- [Install](#install)
- [Run the refund demo](#run-the-refund-demo)
- [How rules work](#how-rules-work)
- [Connect an agent](#connect-an-agent)
- [Measure the effect of advice](#measure-the-effect-of-advice)
- [Development](#development)
- [License](#license)

## Install

Use **Python 3.12+** with **SQLite 3.45+**. The local demo runs without
API keys or external services.

```bash
python -m pip install memvm
```

For PostgreSQL 17 support, run `python -m pip install "memvm[postgres]"`.

## Run the refund demo

The demo and the example data are in the repository. Install MemVM, then run:

```bash
git clone https://github.com/BBahtiri/memvm.git
cd memvm
python examples/refund_demo.py
```

The [demo](https://github.com/BBahtiri/memvm/blob/main/examples/refund_demo.py) uses the [refund fixture](https://github.com/BBahtiri/memvm/blob/main/examples/canonical_ord7_drift.json),
its fixed clock, and an in-memory SQLite database. It evaluates the same
request by rule ID three times.

| Current policy | Rule state | Decision | Reason |
| --- | --- | --- | --- |
| Review at $50 or more | v1 active | `SUGGEST_REVIEW` | `MATCH` |
| Review at $80 or more | v1 quarantined | `NO_ADVICE` | `NO_ACTIVE` |
| Review at $80 or more | v2 active | `NO_ADVICE` | `BELOW` |

Try `python examples/refund_demo.py --cents 8000`. The last row changes to
`SUGGEST_REVIEW / MATCH` because the rule includes the boundary.

To create a persistent database and try your own requests, follow the
[CLI walkthrough](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#local-cli).

## How rules work

1. **Publish a source.** Supply a structured policy clause with a
   revision, a threshold in integer minor units, and an expiration time.
2. **Compile and review.** The [compiler](https://github.com/BBahtiri/memvm/blob/main/src/memvm/core/compiler.py) binds a
   rule to that revision, tool, currency, scope, and comparison operator. New
   versions start in `SHADOW`. A reviewer other than the author can activate
   the rule. Only one version can be active per tenant and rule.
3. **Evaluate.** The [evaluator](https://github.com/BBahtiri/memvm/blob/main/src/memvm/core/evaluator.py) reads one database
   snapshot. It checks applicability and freshness, including explicit parent
   rules, before comparing the amount with the threshold.
4. **Record the outcome.** Evaluation is read-only. The host can separately
   submit a [tool event](https://github.com/BBahtiri/memvm/blob/main/contracts/shared-event-v1.schema.json) to `POST /v1/events`
   for deduplication and trace search.

## Connect an agent

Call `POST /v1/evaluations` as a host before invoking the tool. For a USD
refund, `7000` means 7,000 cents.

```json
{
  "rule_id": "refund-high",
  "tool": "refund.reserve",
  "currency": "USD",
  "amount_minor": 7000,
  "scope_path": "base/tool:refund.reserve"
}
```

Supply `rule_id` for a direct lookup. Omit it to select the most specific
matching scope. During the gap in the demo, scoped lookup returns
`NO_ADVICE / STALE`. A previously active, quarantined override blocks fallback
to a broader rule.

| Interface | Use it for | Guide |
| --- | --- | --- |
| CLI | Publish, review, evaluate, and export rules locally | [Local CLI](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#local-cli) |
| MCP over stdio | Give a client read-only tools for advice, sources, traces, and watchdog status | [MCP tools](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#mcp-tools) |
| HTTP | Share rules across hosts with tenant and role checks | [Service and worker](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#http-service-and-worker) · [Routes](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#http-routes) |

MemVM runs independently of Epoch and ContraScope. A host that uses Epoch
can [export an active rule](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#export-a-constraint-package)
as a `TIGHTEN_ONLY` constraint package.

## Measure the effect of advice

A **paired evaluation** compares outcomes for the same case with and without
advice. Reproduce the calculation on the [100 pre-scored example pairs](https://github.com/BBahtiri/memvm/blob/main/examples/paired_cohort_sample.jsonl).

```bash
python - <<'PY'
from pathlib import Path
from memvm.core import PairRecordInput
from memvm.evaluation.pairs import score_cohort

rows = Path("examples/paired_cohort_sample.jsonl").read_text().splitlines()
pairs = [PairRecordInput.model_validate_json(row) for row in rows]
score = score_cohort(pairs, expected_sample_count=100)
print(score["helped"], score["harmed"], score["paired_difference"])
PY
```

<p align="center">
  <a href="https://github.com/BBahtiri/memvm/blob/main/docs/assets/paired-outcomes.svg">
    <img src="https://github.com/BBahtiri/memvm/raw/main/docs/assets/paired-outcomes.svg" width="100%" alt="Of 100 example cases, 70 were correct in both branches, 10 incorrect in both, 14 improved and 6 regressed. Correct totals were 76 without advice and 84 with advice.">
  </a>
</p>

The script prints `14 6 0.08`. Advice helps on 14 cases and hurts on 6,
a net difference of 8 percentage points in this sample. The fixture illustrates
the scoring method. It does not measure a deployed agent's performance.

For ongoing evaluation, the [PAWL watchdog](https://github.com/BBahtiri/memvm/blob/main/src/memvm/evaluation/pawl.py)
updates confidence bounds as outcomes arrive. It processes trials in assignment
order and pauses at unresolved gaps. By default, its recommendations leave
rule state unchanged. See [evaluation and monitoring](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#evaluation-and-monitoring).

## Development

In a clone of the repository, run:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
ruff check src tests
```

See the [implementation map](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#implementation-map) and
[acceptance tests](https://github.com/BBahtiri/memvm/blob/main/docs/reference.md#acceptance-tests) for storage, concurrency,
API contracts, and the latency benchmark.

## License

MemVM is licensed under the [Apache License 2.0](https://github.com/BBahtiri/memvm/blob/main/LICENSE).
