# MemVM reference

[README](../README.md) · [Local CLI](#local-cli) · [MCP tools](#mcp-tools) ·
[HTTP service](#http-service-and-worker) · [Routes](#http-routes) ·
[Evaluation](#evaluation-and-monitoring) · [Tests](#acceptance-tests)

## Local CLI

After [installing MemVM](../README.md#install), run the following Bash commands
from the repository root in one shell. Each walkthrough starts with a fresh
SQLite database. The CLI applies the packaged migrations when it opens the
database. You can also use `MEMVM_DB` to set the default database path or DSN.

### Publish a source

The CLI uses the system clock. Set an expiration 30 days from today so the
example remains valid independently of the [fixed-clock replay](../examples/refund_demo.py).

```bash
demo=$(mktemp -d)
db="$demo/memvm.db"
python - <<'PY' > "$demo/source.json"
import json
from datetime import UTC, datetime, timedelta

print(json.dumps({
    "revision": 1,
    "threshold_minor": 5000,
    "valid_until": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
    "metadata": {"currency": "USD", "clause_ref": "large-amount"},
}))
PY
memvm --db "$db" source put "$demo/source.json" \
  --source-id large-amount --tenant acme --subject alice --json
```

Thresholds use nonnegative signed 64-bit integers in minor currency units.
The API rejects floats, numeric strings and booleans in integer fields.

### Compile and activate a rule

A rule names its source revision and supplies a comparison. The compiler
accepts `GTE`, `GT`, `LTE`, `LT` and `EQ`. The only supported action is
`SUGGEST_REVIEW`. Rule inputs cannot supply code to execute.

```bash
cat > "$demo/rule.json" <<'JSON'
{
  "source_id": "large-amount",
  "source_revision": 1,
  "tool": "refund.reserve",
  "currency": "USD",
  "operator": "GTE",
  "action": "SUGGEST_REVIEW",
  "scope_path": "base/tool:refund.reserve"
}
JSON
memvm --db "$db" rule compile "$demo/rule.json" \
  --rule-id refund-high --version 1 --tenant acme --subject alice --json
memvm --db "$db" rule transition refund-high 1 \
  --transition-id activate-1 --expected SHADOW --target ACTIVE \
  --review-id review-1 --tenant acme --reviewer bob --json
```

The reviewer must differ from the author. The CLI takes their identifiers
as arguments. The HTTP service obtains the caller's identity and roles from
the authenticated principal.

### Evaluate the request

```bash
memvm --db "$db" rule eval --tenant acme --rule-id refund-high \
  --tool refund.reserve --currency USD --amount-minor 7000 \
  --scope-path base/tool:refund.reserve --json
```

Look for `"decision": "SUGGEST_REVIEW"` and `"reason": "MATCH"`. Omit
`--rule-id refund-high` to test routing by scope.

| Reason | Interpretation |
| --- | --- |
| `MATCH` | The comparison matched and MemVM suggests review. |
| `BELOW` | The comparison did not match. For this `GTE` rule, the amount was below the threshold. |
| `NO_ACTIVE` | No active rule matched the requested ID, tool and currency, or no scope candidate was available. |
| `STALE` | A source or ancestor is stale, or scoped lookup found a previously active override in quarantine. |
| `SCOPE_MISMATCH` | The named rule does not cover the requested scope. |
| `PRECONDITION_UNMET` | The observation failed the rule's typed preconditions. |
| `AMBIGUOUS_SCOPE` | Multiple rules at the most specific scope apply. |
| `SCHEMA_MISMATCH` | The supplied tool schema digest differs from the one the rule requires. |

The evaluator reads the rule and its explicit parent chain in a single
snapshot. The earliest source expiration in that chain sets the effective
deadline. At the deadline the rule is stale, even if a background sweep has
yet to run. Scoped routing compares whole path segments and stops at the
most specific match. A quarantined, previously active override can block
fallback until replacement or retirement.

### Export a constraint package

```bash
memvm --db "$db" rule export-guard refund-high 1 \
  --tenant acme --out "$demo/guard.json" --json
```

An export requires a fresh, reviewed, active rule. The package carries a
digest, its effective expiration and a `TIGHTEN_ONLY` constraint for Epoch.
Set `MEMVM_GUARD_SIGNING_KEY` to sign the package with HMAC-SHA256. See the
[export implementation](../src/memvm/core/guard_export.py).

## MCP tools

Use the database from the CLI walkthrough, or replace `"$db"` with the path
to an existing MemVM database. Configure your client to launch this command
over stdio.

```bash
memvm --db "$db" mcp --tenant acme --subject agent-host
```

The [MCP server](../src/memvm/mcp/server.py) implements protocol
`2025-11-25` over newline-delimited JSON-RPC 2.0. It binds the tenant and
subject at startup, writes protocol messages to stdout and logs to stderr.

| Tool | Purpose |
| --- | --- |
| `memvm.evaluate` | Check a proposed tool call by ID or scope. |
| `memvm.source_get` | Read the current source revision. |
| `memvm.trace_search` | Search stored traces for the bound tenant. |
| `memvm.watchdog_status` | Inspect watchdog results. |

## HTTP service and worker

Set `MEMVM_JWT_SECRET` to the shared secret used by your local token issuer.
The default verifier expects HS256 bearer tokens with issuer `memvm`,
audience `memvm-api`, expiration, `sub`, `tenant_id` and `roles`. You can
override the issuer and audience with `--jwt-issuer` and `--jwt-audience`.

```bash
memvm --db "$db" serve --host 127.0.0.1 --port 8000
```

In another terminal, set `MEMVM_HOST_TOKEN` to a token with the `host` role
for `acme`. With the CLI walkthrough's active rule, this returns `MATCH`.

```bash
curl -fsS http://127.0.0.1:8000/v1/evaluations \
  -H "Authorization: Bearer $MEMVM_HOST_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"rule_id":"refund-high","tool":"refund.reserve","currency":"USD","amount_minor":7000,"scope_path":"base/tool:refund.reserve"}'
```

To run the worker, set `db` in the second shell to the same database path
used by the service. It leases `EVAL_COHORT`, `PAWL_CHECK` and `DRIFT_PROBE`
jobs. Use `--once` to process at most one due job.

```bash
memvm --db "$db" worker --lease-seconds 30
```

For PostgreSQL 17, install the `postgres` extra and supply the same
`postgresql://` DSN to both processes. For local tests only, the
`serve --auth-mode local-headers` option accepts caller-supplied identity
headers. Keep that mode on a trusted loopback interface.

### Events and traces

Submit observed outcomes separately through `POST /v1/events` with a producer
identity matching the [event envelope](../contracts/shared-event-v1.schema.json).
Replaying the same event returns `DUPLICATE` and does not create another trace.
The CLI also supports direct import of raw trace records with `trace ingest`.

```bash
memvm --db "$db" trace search --tenant acme --tool refund.reserve --json
memvm --db "$db" trace telemetry --tenant acme --tool refund.reserve --json
```

An evaluation alone leaves the trace store empty.

## HTTP routes

The [OpenAPI contract](../contracts/memvm-openapi-v0.1.json) describes the
request and response schemas. The [route definitions](../src/memvm/api/routes_v1.py)
bind each operation to its allowed roles.

| Method and path | Allowed roles | Operation |
| --- | --- | --- |
| `PUT /v1/sources/{source_id}` | `publisher` | Publish a clause revision and quarantine affected rules |
| `GET /v1/sources/{source_id}` | `publisher`, `reviewer`, `host`, `auditor` | Read the current source revision |
| `PUT /v1/rules/{rule_id}/versions/{version}` | `publisher` | Compile a rule in `SHADOW` |
| `GET /v1/rules/{rule_id}/versions/{version}` | `publisher`, `reviewer`, `host`, `auditor` | Inspect a rule version and its transitions |
| `PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}` | `reviewer` | Apply a reviewed state transition |
| `POST /v1/evaluations` | `host` | Evaluate a proposed tool call |
| `POST /v1/events` | `event_producer` | Ingest a tool event and project its trace |
| `GET /v1/rules/{rule_id}/versions/{version}/constraint-package` | `host`, `reviewer`, `auditor` | Export a `TIGHTEN_ONLY` constraint package |
| `POST /v1/cohorts` | `reviewer` | Create a frozen cohort |
| `POST /v1/cohorts/{cohort_id}/pairs` | `reviewer` | Append paired records before sealing |
| `POST /v1/cohorts/{cohort_id}/finalize` | `reviewer` | Seal the cohort and enqueue evaluation |
| `GET /v1/cohorts/{cohort_id}` | `reviewer`, `auditor` | Read cohort status and results |
| `POST /v1/pawl/experiments` | `reviewer` | Register a trial design |
| `POST /v1/pawl/experiments/{experiment_id}/trials` | `reviewer` | Record an assignment or outcome |
| `GET /v1/pawl/certificates/{subject_kind}/{subject_id}` | `host`, `reviewer`, `auditor` | Read certificate history |
| `POST /v1/jobs/drift-probe` | `reviewer` | Enqueue an expiry sweep |
| `GET /v1/security/rejections` | `auditor` | List sanitized rejection records |
| `GET /healthz` | *(unauthenticated)* | Check liveness |
| `GET /metrics` | *(unauthenticated)* | Read Prometheus metrics |

The service records sanitized security rejections separately from rejected
writes. The [metrics registry](../src/memvm/observability/metrics.py) excludes
`tenant_id`, `order_id` and `operation_id` as Prometheus labels.

## Evaluation and monitoring

### Fixed cohorts

Use the example rule from [Local CLI](#local-cli). The following command
creates a cohort, appends the pre-scored pairs, seals the cohort, and runs its
evaluation job. Use a fresh cohort ID for a new run.

```bash
cat > "$demo/cohort.json" <<'JSON'
{
  "cohort_id": "refund-sample",
  "rule_id": "refund-high",
  "candidate_version": 1,
  "use_case": "refund review",
  "model_revision": "pilot-v1",
  "tool_set": ["refund.reserve"],
  "source_id": "large-amount",
  "source_revision": 1,
  "target_population": "usd-refunds",
  "sample_count": 100,
  "decision_threshold": 0.05,
  "min_pairs": 20
}
JSON
memvm --db "$db" eval run "$demo/cohort.json" examples/paired_cohort_sample.jsonl \
  --tenant acme --json
```

Each case ID must be unique within the cohort. The number of `EVAL` and
`HOLDOUT` rows must equal `sample_count` before finalization. Exclusions
can bring the valid count below `min_pairs`, yielding `UNDERPOWERED_SHADOW`.
A critical regression blocks promotion even on an excluded evaluation row.

The sample has 70 cases correct in both branches, 14 helped, 6 harmed and
10 incorrect in both. The [scorer](../src/memvm/evaluation/pairs.py) reports
`paired_difference = 0.08` and `RECOMMEND_PROMOTE`. This recommendation does
not activate a rule.

### Sequential monitoring

The [PAWL watchdog](../src/memvm/evaluation/pawl.py) binds a subject revision
and trial settings to a registered experiment. Use `PAIRED` for matched
outcomes or `IPW_WITHHOLDING` for authorized withholding trials. If trial 2
is unresolved, trial 3 cannot move the confidence bounds forward. An empty
intersection returns `PROBATION` with `EMPTY_INTERSECTION`.

Run the seeded simulation without supplying trial data.

```bash
memvm watchdog simulate --runs 120 --trials 150 --alpha 0.05 --seed 7 --json
```

To audit a local skill, supply your own trial records and a directory
containing `refund-helper/SKILL.md`. The audit writes status and retirement
records under `.memvm/`. Editing the skill's frontmatter requires explicit
opt-in.

```bash
memvm --db "$db" watchdog audit trials.jsonl \
  --skill-id refund-helper --skills-dir ./skills --tenant acme --json
```

The default service reports certificates without enforcing retirement.
`serve --enforce-pawl-gate` can block promotion after a certified retirement.

## Implementation map

| Area | Source |
| --- | --- |
| Rules, scopes, events and lifecycle | [Core](../src/memvm/core/) |
| Fixed cohorts, simulations and confidence sequences | [Evaluation](../src/memvm/evaluation/) |
| Raw traces and telemetry | [Traces](../src/memvm/traces/) |
| Repository protocol, adapters and migrations | [Storage](../src/memvm/storage/) |
| CLI, HTTP and MCP adapters | [CLI](../src/memvm/cli/) · [API](../src/memvm/api/) · [MCP](../src/memvm/mcp/) |
| Authentication, logging, metrics and spans | [Auth](../src/memvm/auth/) · [Observability](../src/memvm/observability/) |
| Job leases and completion checks | [Worker](../src/memvm/worker/) |

## Acceptance tests

With the `dev` extra installed, run the [acceptance suite](../tests/test_acceptance_gates.py)
and [latency benchmark](../tests/test_benchmark_latency.py) from the repository root.

```bash
python -m unittest discover -s tests -p "test_*.py" -v
python -m tests.test_benchmark_latency
```

| Gate | Checks |
| --- | --- |
| `M-01` | Exact expiration boundaries, source updates and unaffected sibling rules |
| `M-02` | Single active version, separate reviewer, strict integer validation and rejection of executable fields |
| `P-01` | Authentication, roles, tenant isolation, producer binding and nested secret filtering |
| `P-02` | Lease fencing, event ordering, deduplication, backup and restore, PostgreSQL concurrency |
| `PAWL-01` | Reference confidence bounds, delayed outcomes, null alarms and opt-in enforcement |
| `SCOPE-01` | Scope ambiguity, inherited drift, preconditions and quarantined overrides |
| `CONTRACT-01` | OpenAPI parity, fixtures, event schema and constraint packages |

[CI](../.github/workflows/ci.yml) also runs the [CLI and MCP tests](../tests/test_cli_and_mcp.py),
checks migrations in an installed wheel, and runs a two-connection PostgreSQL
suite. To run that suite locally, set `MEMVM_TEST_POSTGRES_DSN` to a dedicated
PostgreSQL 17 test database.

```bash
python -m pip install -e ".[postgres,dev]"
python -m unittest tests.test_postgres_integration -v
```
