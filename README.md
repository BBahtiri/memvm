# MemVM

**Executable, drift-aware, and anytime-valid experience compiler and advisory rule engine for AI agents.**

MemVM replaces lossy, passive text memory with **clause-bound, strictly typed advisory rules** (`SUGGEST_REVIEW` / `NO_ADVICE`), **atomic drift invalidation**, **dual-control governance**, **lossless structured raw-trace archival**, and a separately verified **PAWL anytime-valid confidence-sequence watchdog**.

It ships as a **100% standalone** Apache-2.0 Python 3.12+ package with zero required external service dependencies (no Epoch, ContraScope, or message broker required), supporting both:
- **Standalone HTTP Service (`/v1`):** OpenAPI 3.1.1 FastAPI service over SQLite 3.45+ or PostgreSQL 17 (`FOR UPDATE`, `SKIP LOCKED`, `REPEATABLE READ READ ONLY`), HS256 JWT + RBAC authentication, closed v1 event intake with 1:1 schema-to-runtime allowlist parity, digest-verified/HMAC-signed `ConstraintPackage` exports, and an atomically fenced leased background worker.
- **Local-First Developer Tooling:** Zero-daemon SQLite 3.45+ CLI (`memvm`) and real-lifecycle MCP 2025-11-25 JSON-RPC 2.0 stdio server for compiling local clauses, searching lossless episodic traces, and auditing local agent skills (e.g. `.claude/skills/`, OpenClaw skills) with PAWL.

---

## Architecture

MemVM uses a hexagonal layered design separating a pure domain core from pluggable storage and transport adapters:

```text
memvm/
├── contracts/
│   ├── memvm-openapi-v0.1.json          # OpenAPI 3.1.1 contract (full dict-equal to app.openapi())
│   └── shared-event-v1.schema.json      # Closed JSON Schema Draft 2020-12 v1 event contract
├── examples/
│   ├── canonical_ord7_drift.json        # Canonical ord-7 5000 -> 8000 threshold drift scenario
│   └── paired_cohort_sample.jsonl       # 100-pair fixed cohort fixture (paired_difference = +0.08)
├── src/memvm/
│   ├── core/                            # Strict 64-bit int models, canonical JSON, compiler, scope,
│   │                                    # lifecycle, read-only evaluator, guard export, v1 events
│   ├── evaluation/                      # Fixed-cohort mem_pairs, WSR Thm 2 & Howard CS,
│   │                                    # contiguous-prefix PAWL watchdog, binomial null alarm
│   ├── traces/                          # Lossless raw episodic trace store & cost/accuracy telemetry
│   ├── storage/                         # StorageRepository protocol, SQLite 3.45+ & PostgreSQL 17
│   │   └── migrations/{sqlite,postgres}/001_initial.sql  # 13 physical tables (wheel package data)
│   ├── auth/                            # Constant-time HS256 JWT verifier, RBAC & opt-in local auth
│   ├── observability/                   # Safe-label Prometheus metrics, OTel spans & JSON logs
│   ├── api/                             # FastAPI application factory & complete 19-route surface
│   ├── worker/                          # Fenced leased background worker (30s lease, 10-try park)
│   ├── mcp/                             # MCP 2025-11-25 JSON-RPC 2.0 stdio server
│   └── cli/                             # Click CLI (`memvm`)
└── tests/                               # unittest + pytest suite, acceptance gates & benchmark
```

### Core Safety & Statistical Invariants

- **No generated code execution:** `RuleInput` uses `extra="forbid"`, finite operator allowlist (`GTE`, `GT`, `LTE`, `LT`, `EQ`), action strictly `"SUGGEST_REVIEW"`, and bounded typed preconditions (`True != 1`). Scripts, expressions, URLs, shell metacharacters, and filesystem paths are rejected with `422` and audited without echoing raw values.
- **Field-level strict signed 64-bit integers:** Monetary amounts, thresholds, revisions, versions, and sequence numbers reject JSON booleans, floats (`5000.0`, `50.5`), numeric strings (`"5000"`), and out-of-range integers (`±2^63`) with HTTP `422` and zero database mutation.
- **Zero stale advice across full inheritance chains & strict shadowing:** `POST /v1/evaluations` executes strictly read-only in a single database snapshot with no runtime cache, validating both the rule and its full explicit `(parent_rule_id, parent_version)` ancestor chain. Effective expiry is `min(valid_until)` across the rule and all ancestors (emitted on both `EvaluationResponse.source_valid_until` and `ConstraintPackage.valid_until`), returning `NO_ADVICE / STALE` (or `409 STALE_SOURCE` on export) immediately when any ancestor is non-`ACTIVE`, superseded, or expired (`now >= effective_valid_until`, exact to the microsecond). Scoped matching uses whole-segment tuples (`pay != payroll`), never falls back to a coarser parent on `STALE` or `PRECONDITION_UNMET`, and retains shadow suppression for previously-activated (`was_activated = TRUE`) quarantined workflow overrides until replaced or explicitly `RETIRED`.
- **Fixed-cohort case independence & size discipline:** `mem_pairs` enforces unique `(tenant_id, cohort_id, case_id)` (`409 DUPLICATE_CASE_ID`), `CohortCreateRequest` enforces `min_pairs <= sample_count`, and cohort finalization/scoring requires submitted `EVAL`/`HOLDOUT` cases to equal the declared `sample_count` (`409 COHORT_SAMPLE_COUNT_MISMATCH`), preventing duplicate-case inflation or early stopping while still marking cohorts with excluded pairs below `min_pairs` as `UNDERPOWERED_SHADOW`.
- **Dual-control governance & tenant isolation:** Enforces single `ACTIVE` version per `(tenant_id, rule_id)`, strict author != reviewer separation, cross-tenant `404`/`NO_ACTIVE` non-disclosure, recursive nested secret filtering (`422 DISALLOWED_DATA_FIELD`), and rollback-surviving sanitized `security_rejections` records.
- **PAWL diagnostic-first rollout:** Server-registered `pawl_experiments` pin mode (`PAIRED` vs `IPW_WITHHOLDING`), `q_min`, `scale_bound`, `alpha`, and authorization on both arms. Contiguous `assignment_seq` resolved-prefix filtration prevents outcome-dependent delay bias, empty intersections return `PROBATION / EMPTY_INTERSECTION`, and enforcement defaults to diagnostic-only (`enforce_pawl_retirement_gate=False`, `auto_retire_active=False`).
- **Safe metric cardinality:** Prometheus metric registration forbids `tenant_id`, `order_id`, and `operation_id` labels.

---

## Installation

Requires **Python 3.12+** and **SQLite 3.45+** (bundled with modern Python 3.12 builds).

```bash
# Core package (local SQLite CLI, MCP stdio server, FastAPI /v1 HTTP service, worker)
pip install -e .

# With PostgreSQL 17 adapter and development/test tools
pip install -e ".[postgres,dev]"

# Optional DuckDB extra
pip install -e ".[duckdb]"
```

Core runtime dependencies are strictly limited to `fastapi`, `pydantic>=2.10`, `uvicorn`, `click`, `opentelemetry-api`, and the Python standard library.

---

## Quickstart

### 1. Local CLI Workflow (SQLite)

Migrations (`001_initial.sql`, 13 physical tables) are packaged inside the wheel and applied automatically when opening a SQLite or PostgreSQL database.

```bash
# Publish an authoritative policy source clause
cat <<'EOF' > /tmp/large_amount_v1.json
{
  "revision": 1,
  "threshold_minor": 5000,
  "valid_until": "2027-01-10T00:00:00Z",
  "metadata": {"currency": "USD", "clause_ref": "large-amount"}
}
EOF
memvm --db /tmp/memvm.db source put /tmp/large_amount_v1.json \
  --source-id large-amount --tenant acme --subject pub-alice --json

# Compile a clause-bound SHADOW rule version
cat <<'EOF' > /tmp/refund_rule_v1.json
{
  "source_id": "large-amount",
  "source_revision": 1,
  "tool": "refund.reserve",
  "currency": "USD",
  "operator": "GTE",
  "action": "SUGGEST_REVIEW",
  "scope_path": "base/tool:refund.reserve"
}
EOF
memvm --db /tmp/memvm.db rule compile /tmp/refund_rule_v1.json \
  --rule-id refund-high --version 1 --tenant acme --subject pub-alice --json

# Dual-control promotion (reviewer must differ from author pub-alice)
memvm --db /tmp/memvm.db rule transition refund-high 1 \
  --transition-id tx-promote-1 --expected SHADOW --target ACTIVE \
  --review-id rev-001 --tenant acme --reviewer rev-bob --json

# Evaluate directly or by scope (strict integer minor units: 7000 = $70.00)
memvm --db /tmp/memvm.db rule eval \
  --tenant acme --tool refund.reserve --currency USD \
  --amount-minor 7000 --scope-path base/tool:refund.reserve --json

# Export a digest-verified (and optionally HMAC-signed) ConstraintPackage for Epoch
memvm --db /tmp/memvm.db rule export-guard refund-high 1 \
  --tenant acme --signing-key "$MEMVM_GUARD_SIGNING_KEY" --json
```

### 2. MCP 2025-11-25 Stdio Server

Bind `tenant_id` and `subject` strictly at subprocess startup (never accepted from model tool arguments):

```bash
memvm --db /tmp/memvm.db mcp --tenant acme --subject claude-host
```

Exposes 4 strict (`additionalProperties: false`) tools over newline-delimited JSON-RPC 2.0 (`stdout` clean JSON-RPC only; all logs to `stderr`):
- `memvm.evaluate`
- `memvm.trace_search`
- `memvm.watchdog_status`
- `memvm.source_get`

### 3. Enterprise FastAPI `/v1` Service & Fenced Worker

```bash
# Run HTTP API with HS256 JWT verification (SQLite or PostgreSQL 17 DSN)
export MEMVM_JWT_SECRET="replace-with-strong-secret"
memvm --db "postgresql://memvm:memvm@localhost:5432/memvm" serve \
  --host 0.0.0.0 --port 8000 \
  --jwt-issuer memvm-auth --jwt-audience memvm-api

# Run the atomically fenced leased background worker (EVAL_COHORT, PAWL_CHECK, DRIFT_PROBE)
memvm --db "postgresql://memvm:memvm@localhost:5432/memvm" worker --lease-seconds 30
```

### 4. PAWL Anytime-Valid Watchdog & Simulation

```bash
# Audit a local skill non-destructively (writes .memvm/status.json and .memvm/retirements/)
memvm --db /tmp/memvm.db watchdog audit trials.jsonl \
  --skill-id refund-helper --skills-dir ~/.claude/skills --tenant acme --json

# Run deterministic WSR Empirical-Bernstein null falsification alarm & generous-grader study
memvm watchdog simulate --runs 120 --trials 150 --alpha 0.05 --seed 7 --json

# Score fixed-cohort paired evaluation records via the fenced worker (paired_difference = +0.08)
cat <<'EOF' > /tmp/cohort_large_amount.json
{
  "cohort_id": "coh-large-amount-sample",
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
EOF
memvm --db /tmp/memvm.db eval run /tmp/cohort_large_amount.json examples/paired_cohort_sample.jsonl \
  --tenant acme --json
```

---

## HTTP API Reference (19 Routes)

The committed OpenAPI 3.1.1 schema in [`contracts/memvm-openapi-v0.1.json`](contracts/memvm-openapi-v0.1.json) is verified for full dictionary equality against the live FastAPI application.

| Method & Path | Allowed Roles | Description |
|---|---|---|
| `PUT /v1/sources/{source_id}` | `publisher` | Publish authoritative clause revision & atomically quarantine superseded rules/children |
| `GET /v1/sources/{source_id}` | `publisher`, `reviewer`, `host`, `auditor` | Read current source pointer & latest revision |
| `PUT /v1/rules/{rule_id}/versions/{version}` | `publisher` | Atomically compile immutable `SHADOW` rule version |
| `GET /v1/rules/{rule_id}/versions/{version}` | `publisher`, `reviewer`, `host`, `auditor` | Read compiled rule, applicability header, state & transitions |
| `PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}` | `reviewer` | Apply dual-control state transition atomically |
| `POST /v1/evaluations` | `host` | Strictly read-only single-snapshot rule evaluation (no cache) |
| `POST /v1/events` | `event_producer` | Deduplicated closed v1 event intake & deterministic trace projection |
| `GET /v1/rules/{rule_id}/versions/{version}/constraint-package` | `host`, `reviewer`, `auditor` | Export reviewed `ACTIVE` rule as a `TIGHTEN_ONLY` `ConstraintPackage` |
| `POST /v1/cohorts` | `reviewer` | Create frozen evaluation cohort |
| `POST /v1/cohorts/{cohort_id}/pairs` | `reviewer` | Append `mem_pairs` records to an unsealed (`FROZEN`) cohort |
| `POST /v1/cohorts/{cohort_id}/finalize` | `reviewer` | Atomically seal cohort (`SEALED`) and enqueue `EVAL_COHORT` job |
| `GET /v1/cohorts/{cohort_id}` | `reviewer`, `auditor` | Read cohort status and scored summary |
| `POST /v1/pawl/experiments` | `reviewer` | Register trusted PAWL experiment contract (`PAIRED` or `IPW_WITHHOLDING`) |
| `POST /v1/pawl/experiments/{experiment_id}/trials` | `reviewer` | Record PAWL pre-action assignment and/or outcome bound to registered experiment |
| `GET /v1/pawl/certificates/{subject_kind}/{subject_id}` | `host`, `reviewer`, `auditor` | Read PAWL diagnostic/certification history |
| `POST /v1/jobs/drift-probe` | `reviewer` | Enqueue `DRIFT_PROBE` expiry quarantine sweep |
| `GET /v1/security/rejections` | `auditor` | List sanitized rollback-surviving rejection audit records for caller's tenant |
| `GET /healthz` | *(unauthenticated)* | Liveness probe |
| `GET /metrics` | *(unauthenticated)* | Prometheus 0.0.4 safe-label metrics |

---

## Acceptance Gate Matrix

All seven release gates from the design specification are enforced in [`tests/test_acceptance_gates.py`](tests/test_acceptance_gates.py), [`tests/test_benchmark_latency.py`](tests/test_benchmark_latency.py), and [`tests/test_postgres_integration.py`](tests/test_postgres_integration.py):

| Gate | Scope & Verification |
|---|---|
| **M-01** | Separate expiry fixture (`valid_until - 1µs -> MATCH`, `valid_until -> STALE`, `valid_until + 1µs -> STALE`, separate `401` exact `exp` check) and live drift fixture (`5000 -> 8000` atomic quarantine while activated sibling stays `ACTIVE`). |
| **M-02** | Rejects second `ACTIVE` version (`409`), self-approval (`403`), unknown operator / executable fields / `action="EXECUTE"` (`422`), strict-int violations (`bool`, `5000.0`, `50.5`, `"5000"`, `±2^63` -> `422` with zero mutation), invalid transitions (`409`), and verifies rollback-surviving sanitized `security_rejections`. |
| **P-01** | Full auth, RBAC, tenant, producer, foreign `/tenant:` scope, cross-tenant `404`/`NO_ACTIVE` non-disclosure, and nested mixed-case secret rejection (`422 DISALLOWED_DATA_FIELD`, zero persisted rows, zero secret echo in HTTP/logs). |
| **P-02** | 4-step fenced worker lease timeline (`0s`, `30s` pre-reclaim denied with zero side effects, `31s` reclaim + stale A denied, `32s` duplicate completion -> single effect); out-of-order `seq=3,1,2` + `DUPLICATE` + `EVENT_KEY_COLLISION` + `SEQUENCE_CONFLICT`; deep SQLite `backup_to` / restore parity; live PostgreSQL 17 two-connection barrier concurrency suite in CI. |
| **PAWL-01** | Exact WSR Theorem 2 & Howard CS reference vectors (`[0.6233, 1.0]`, empty intersection -> `PROBATION / EMPTY_INTERSECTION`, alternating `[-0.3811, 0.3930]`), 80-trial outcome-delay contiguous-prefix guard, authorized both-arm `IPW_WITHHOLDING` + `q_min` bounds, exact binomial 1% null falsification alarm (`<= 12/120` misses + 95% Wilson CIs), diagnostic default vs opt-in `409 CERTIFIED_RETIREMENT_OVERRIDE`. |
| **SCOPE-01** | Four independent fixtures (`AMBIGUOUS_SCOPE`, expired workflow child `STALE` before & after `DRIFT_PROBE` cleanup until `RETIRED` while never-activated `SHADOW` never suppresses, `PRECONDITION_UNMET`, parent drift cascading to explicit child while sibling survives), whole-segment `pay != payroll`, and direct `rule_id` `SCOPE_MISMATCH`. |
| **CONTRACT-01** | Full OpenAPI 3.1.1 dict equality, strict schema + Draft 2020-12 validation and live replay of `examples/canonical_ord7_drift.json`, 100-line validation of `examples/paired_cohort_sample.jsonl` (`paired_difference == 0.08`), HMAC-verified `ConstraintPackage`, real subprocess MCP stdio lifecycle, forbidden-label `/metrics` check, wheel-install migration smoke check, and warm evaluation `p95 < 25 ms` benchmark. |

---

## Testing, Linting & Benchmarks

```bash
# Full stdlib unittest suite (zero external runner required)
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v

# Equivalent pytest execution
pytest -v

# Static lint check
ruff check src tests

# Dedicated warm-evaluation latency benchmark (prints p50 / p95 / p99)
PYTHONPATH=src:. python3 -m tests.test_benchmark_latency

# Live PostgreSQL 17 two-connection barrier concurrency suite (mandatory in CI)
MEMVM_TEST_POSTGRES_DSN="postgresql://memvm:memvm@localhost:5432/memvm_test" \
  PYTHONPATH=src python3 -m unittest tests/test_postgres_integration.py -v
```

---

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) for details.
