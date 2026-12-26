# MemVM Architecture & System Design Specification

**Date:** 2026-12-26  
**Repository:** `https://github.com/BBahtiri/memvm` (Public, Apache-2.0)  
**Revision:** 0.3 (Post-Plan-Review Revision)  
**Source Material:**  
- *Epoch, MemVM and ContraScope — Implementation Architecture* (Rev 0.1, 25 Dec 2026), pp. 2–4, 9–12, 17–22  
- *Three Unbuilt Open-Source Architectures at the 2026 Agentic AI Frontier*, pp. 1–2, 9–12, 16–17

---

## 1. Intent & Why

Mainstream agent memory systems (Mem0, Zep/Graphiti, Letta, Cognee) extract lossy text summaries from traces and inject them passively into LLM prompts. Four late-2026 empirical findings showed why this architecture fails in production:

1. **Writer ceilings & upfront tax (`MemoryTax`, arXiv:2610.29823):** Lossy pre-extracted summaries inherit the writer model's omissions and can cost more upfront than searching raw history directly.
2. **Passive-context drop (`MemAP`, arXiv:2612.38570):** Text memory acts merely as advice an LLM can ignore; compiling experience into typed, executable decision programs recovers substantial accuracy (+35.2 pp on WebArena-Lite).
3. **Silent single-clause local drift (`arXiv:2612.38409`) & cross-task forgetting (`arXiv:2610.25858`):** When one policy clause drifts beneath a cached memory card, agents skip manual checks and fail silently (`0/48` accuracy), generic freshness reminders fail under memory compliance, and unscoped rewrites break unaffected sibling tasks.
4. **Skill lock-in under generous graders (`PAWL`, arXiv:2612.38463 + `SEA`, arXiv:2607.00871):** Retiring skills by counting successes entrenches harmful skills when automated graders have high false-pass rates; paired withholding with anytime-valid confidence sequences detects and retires net-negative or redundant rules reliably.

**MemVM** replaces passive text memory with a **typed, clause-bound, drift-aware, and anytime-valid experience compiler and advisory rule engine**. It serves two complementary needs from one unified codebase:
- As an **independently deployable enterprise service** implementing the exact `/v1` HTTP/OpenAPI 3.1.1 contracts, shared v1 event schema, PostgreSQL transactional guarantees, and release gates (`M-01`, `M-02`, `P-01`, `P-02`) required to interoperate cleanly with **Epoch** (transactional write gate) and **ContraScope** (counterfactual auditor).
- As a **local-first open-source developer tool** (CLI + MCP server over SQLite) enabling teams to compile local clause files, preserve and deterministically search raw episodic traces, and run PAWL anytime-valid paired withholding audits against local agent skills (e.g., `.claude/skills/`, OpenClaw skills) before Epoch or ContraScope exist.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Deterministic typed rule compilation:** Compile authoritative, versioned source clauses into immutable `SHADOW` rules atomically under lock with strict schema validation and clause-bound applicability headers.
- **Zero-stale-advice drift invalidation:** Atomically quarantine all linked `SHADOW` and `ACTIVE` rules (and explicit child descendants) when a source clause advances to a new revision while leaving unrelated sibling rules untouched, and return `NO_ADVICE / STALE` immediately at or after clause expiry (`now >= valid_until`).
- **Dual-control lifecycle governance:** Enforce the exact state machine (`SHADOW -> ACTIVE | QUARANTINED | RETIRED`, `ACTIVE -> QUARANTINED | RETIRED`, `QUARANTINED -> RETIRED`, `RETIRED -> none`), single `ACTIVE` version per `(tenant_id, rule_id)`, and strict separation between author and reviewer.
- **Statistically rigorous evaluation:** Support fixed-cohort paired evaluation (`mem_pairs` with independent oracle scoring, cross-cohort leakage checks, and critical-regression blocking) plus a separately verified PAWL anytime-valid confidence-sequence milestone (Waudby-Smith–Ramdas Theorem 2 Empirical-Bernstein authoritative, Howard et al. stitched sub-Bernstein cross-check) operating over contiguous assignment-ordered resolved prefixes with server-registered experiment contracts.
- **Scoped inheritance & raw-trace preservation:** Provide deterministic contiguous hierarchical scope resolution (`base -> tool -> workflow -> tenant`) with whole-segment matching, strict monotonic tightening, rejection of ambiguous equal-specificity matches, post-quarantine workflow shadow retention (until replaced or explicitly retired), lossless structured raw episodic trace archiving, and deterministic search.
- **Complete standalone + enterprise interoperability:** Ship OpenAPI 3.1.1 contract (`contracts/memvm-openapi-v0.1.json`), closed shared v1 event JSON Schema (`contracts/shared-event-v1.schema.json`), installable package-data PostgreSQL 17 and SQLite 3.45+ migrations, FastAPI `/v1` service, fenced leased background worker, CLI, and MCP stdio server.
- **Versioned constraint package export:** Export reviewed, digest-verified (and optionally HMAC-signed) `ConstraintPackage` artifacts for Epoch to pin locally (strictly tightening; never granting authority or relaxing mandatory constraints; Epoch enforces `valid_until` and refreshes on source revision updates).

### Non-Goals (Out of Scope for v1)
- **No order writes or transaction execution:** MemVM never writes to enterprise business tables or acts as a commit gate (Epoch's boundary).
- **No counterfactual trace replay or fleet collusion radar:** Out of scope (ContraScope's boundary).
- **No LLM-in-the-loop candidate synthesis or automated delta-patch rewriting in v1:** The compiler compiles explicit structured `RuleInput` definitions; LLM-assisted proposal generation and MemScope code repair are Phase 2 extensions.
- **No distributed message broker (Kafka/NATS):** Direct HTTP event delivery to `/v1/events` with transactional inbox deduplication (Arch PDF p. 2).
- **No runtime evaluation cache in v1:** Evaluations read directly from a single database snapshot ("Start without a cache", Arch PDF p. 10) and remain strictly read-only.
- **No bundled small-LLM reuse classifier weights (12B EMA decider) in v1:** Expose a deterministic baseline; open-weight model classifiers plug in during Phase 2.

### Anti-Goals (Failure Modes Explicitly Prevented)
- **Executing generated code:** Any rule input containing scripts, `eval`/`exec` expressions, arbitrary lambdas, shell commands, URLs, filesystem paths, or unrecognized fields MUST be rejected at compile time.
- **Silent stale advice:** Serving `SUGGEST_REVIEW` after a source revision has been superseded or at/after `valid_until` is a stop-ship defect.
- **Self-approval or multi-active ambiguity:** Allowing an author to promote their own rule version, or allowing two `ACTIVE` versions for the same `(tenant_id, rule_id)`, is forbidden.
- **Cross-tenant disclosure or untrusted event spoofing:** Any mismatch between authenticated claims (`tenant_id`, `producer`) and payload/header/scope fields MUST reject without mutating state or leaking existence of another tenant's records.
- **High-cardinality PII/IDs in metric labels:** `tenant_id`, `order_id`, and `operation_id` MUST never appear in Prometheus/OTel metric label sets.

---

## 3. Approaches Considered

| Approach | Summary | Tradeoffs | Decision |
|---|---|---|---|
| **A. Enterprise Service First** | FastAPI + PostgreSQL `/v1` service implementing only M1 pilot rules, transitions, evaluations, events, and fixed-cohort `mem_pairs`. | Clean Day-1 Epoch/ContraScope interop, but lacks local CLI/MCP workflow, raw-trace search, and PAWL anytime-valid skill watchdog. | Rejected |
| **B. Local-First MCP & PAWL Daemon** | Standalone local SQLite/DuckDB CLI + MCP server for Claude Code/OpenClaw skills with MemAP gates and PAWL retirement. | Fastest developer adoption wedge, but diverges from multi-tenant `/v1` OpenAPI contracts, PostgreSQL row locking, and advisory-only enterprise boundary. | Rejected |
| **C. Layered Core (Selected)** | Hexagonal Python architecture: pure domain core (typed compiler, drift invalidator, scoped evaluator, `mem_pairs` + PAWL confidence sequences, trace archive) behind pluggable storage (`PostgreSQL`, `SQLite`) and transport adapters (`FastAPI /v1`, fenced `EvaluationWorker`, `CLI`, `MCP stdio`). | Slightly more upfront boundary design between core, storage, and transport layers; delivers 100% of Enterprise Architecture gates (`M-01`, `M-02`, `P-01`, `P-02`) AND Day-1 local CLI/MCP/PAWL utility with zero rewrite. | **Selected** |

---

## 4. System Architecture

### 4.1 Hexagonal Package Layout

```text
memvm/
├── contracts/
│   ├── memvm-openapi-v0.1.json          # OpenAPI 3.1.1 spec (JSON, validated in full against FastAPI)
│   └── shared-event-v1.schema.json      # Closed JSON Schema Draft 2020-12 for v1 events
├── examples/
│   ├── canonical_ord7_drift.json        # ord-7 5,000 -> 8,000 threshold drift scenario fixture
│   └── paired_cohort_sample.jsonl       # 100-pair illustrative cohort fixture (Arch p. 11)
├── src/memvm/
│   ├── __init__.py
│   ├── core/
│   │   ├── models.py                    # Strict Pydantic v2 domain models, strict ints & enums
│   │   ├── errors.py                    # Typed domain exceptions & stable error codes
│   │   ├── canonical.py                 # Canonical wire JSON, SHA-256 & fixed-width SQLite UTC
│   │   ├── compiler.py                  # Restricted RuleInput compiler + ApplicabilityHeader
│   │   ├── scope.py                     # Whole-segment contiguous scope resolver & monotonicity
│   │   ├── lifecycle.py                 # State machine, separation-of-duties & atomic drift rules
│   │   ├── evaluator.py                 # Integer minor-unit interpreter & selective drift probes
│   │   ├── guard_export.py              # Reviewed versioned ConstraintPackage exporter for Epoch
│   │   └── events.py                    # Closed v1 event validator, allowlists & builder
│   ├── evaluation/
│   │   ├── pairs.py                     # Fixed-cohort mem_pairs scoring, cross-cohort leakage & gate
│   │   ├── confidence.py                # Anytime-valid CS (WSR Thm 2 + Howard stitched)
│   │   ├── pawl.py                      # PAWL experiment registry, contiguous-prefix watchdog & certs
│   │   └── simulation.py                # Deterministic CS verification + exact binomial null alarm
│   ├── traces/
│   │   ├── store.py                     # Lossless raw episodic trace archive & query engine
│   │   └── telemetry.py                 # Compiled-rule vs. raw-trace cost/accuracy comparator
│   ├── storage/
│   │   ├── __init__.py
│   │   ├── migrations/                  # Packaged via importlib.resources (wheel-safe!)
│   │   │   ├── postgres/001_initial.sql # Production PostgreSQL 17 DDL (13 tables + locks/indexes)
│   │   │   └── sqlite/001_initial.sql   # Local SQLite 3.45+ equivalent DDL (13 tables + indexes)
│   │   ├── protocol.py                  # StorageRepository Protocol + Clock + fenced completion types
│   │   ├── sqlite.py                    # SQLite 3.45+ adapter (BEGIN IMMEDIATE, 6-digit UTC text)
│   │   └── postgres.py                  # PostgreSQL 17 adapter (psycopg3, FOR UPDATE, SKIP LOCKED)
│   ├── auth/
│   │   └── principal.py                 # Principal, RBAC, HMAC-SHA256 JWT + opt-in local verifier
│   ├── observability/
│   │   └── metrics.py                   # Structured JSON logging, OTel context, safe-label metrics
│   ├── api/
│   │   ├── app.py                       # FastAPI application factory, exception handlers, middleware
│   │   └── routes_v1.py                 # Complete /v1 HTTP surface (17 versioned + 2 operational)
│   ├── worker/
│   │   └── evaluator_worker.py          # Fenced leased worker (30s lease, backoff, 10-try park)
│   ├── mcp/
│   │   └── server.py                    # MCP JSON-RPC 2.0 stdio server (2025-11-25 lifecycle)
│   └── cli/
│       └── main.py                      # Click CLI (serve, worker, source, rule, eval, watchdog, trace, mcp)
├── tests/                               # unittest + pytest compatible test suite
└── pyproject.toml
```

### 4.2 Canonical Wire JSON vs. SQLite Storage Time Encoding (`memvm.core.canonical`)
- **Canonical wire JSON & digests** (used identically across `source_revisions.payload_digest`, `rule_versions.compiled_digest`, `rule_transitions.request_digest`, `event_inbox.canonical_digest`, and `ConstraintPackage.package_digest`):
  - `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`.
  - Explicit `null` fields preserved; `NaN`/`Infinity`/`-Infinity` rejected recursively.
  - Wire UTC timestamps normalized via `format_utc(dt)`: `YYYY-MM-DDTHH:MM:SSZ` when `microsecond == 0`, else `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
  - Digest format: `"sha256:" + hashlib.sha256(canonical_bytes).hexdigest()`.
- **SQLite SQL-comparable timestamp encoding (`format_sqlite_utc(dt)`):**
  - Because ASCII `'Z'` (`0x5A`) > `'.'` (`0x2E`), `'2026-12-26T12:00:00Z' > '2026-12-26T12:00:00.500000Z'` evaluates to `TRUE` in SQLite!
  - Therefore, EVERY SQLite timestamp column (`valid_until`, `lease_expires_at`, `available_at`, `outcome_matured_at`, `assigned_at`, `recorded_at`, `occurred_at`, `created_at`, `updated_at`, `received_at`, `issued_at`) MUST be stored as fixed-width 27-character UTC text with **always 6 fractional digits**: `YYYY-MM-DDTHH:MM:SS.ffffffZ` (e.g., `2026-12-26T12:00:00.000000Z`).
  - PostgreSQL stores all timestamps natively as `TIMESTAMPTZ`. Both backends parse back to timezone-aware UTC `datetime` objects and emit canonical `format_utc(dt)` on wire JSON.

---

## 5. Exact Data Model & Database Schema (13 Physical Tables)

All tables are strictly tenant-scoped; every lookup and unique constraint includes `tenant_id`. All monetary amounts and thresholds use strict signed 64-bit integers (`-(2**63) .. 2**63 - 1`, `threshold_minor >= 0`); revisions, versions, and sequence numbers use strict positive signed 64-bit integers (`1 .. 2**63 - 1`). Migrations are packaged as installable package data under `src/memvm/storage/migrations/{postgres,sqlite}/001_initial.sql`.

### 5.1 Physical Tables

1. **`source_pointers`** — Current authoritative pointer per `(tenant_id, source_id)` (locked FIRST in ascending `source_id` order whenever multiple sources are locked):
   - PK: `(tenant_id, source_id)`
   - Columns: `current_revision BIGINT NOT NULL CHECK (current_revision >= 1)`, `updated_at`, `updated_by`

2. **`source_revisions`** — Immutable clause revisions:
   - PK: `(tenant_id, source_id, revision)`
   - Columns: `threshold_minor BIGINT NOT NULL CHECK (threshold_minor >= 0)`, `valid_until`, `metadata_json TEXT NOT NULL DEFAULT '{}'`, `payload_digest TEXT NOT NULL`, `created_by TEXT NOT NULL`, `created_at`
   - Constraint: `revision >= 1`

3. **`rule_versions`** — Immutable compiled rule definitions + mutable lifecycle `state` + activation marker:
   - PK: `(tenant_id, rule_id, version)`
   - Columns:
     - `source_id TEXT NOT NULL`, `source_revision BIGINT NOT NULL` (FK -> `source_revisions(tenant_id, source_id, revision)`)
     - `tool TEXT NOT NULL`, `currency TEXT NOT NULL`, `operator TEXT NOT NULL CHECK (operator IN ('GTE','GT','LTE','LT','EQ'))`, `action TEXT NOT NULL CHECK (action = 'SUGGEST_REVIEW')`
     - `scope_path TEXT NOT NULL DEFAULT 'base'`
     - `parent_rule_id TEXT NULL`, `parent_version BIGINT NULL` (CHECK: both NULL or both NOT NULL)
     - `applicability_json TEXT NOT NULL`
     - `compiled_json TEXT NOT NULL`, `compiled_digest TEXT NOT NULL`
     - `state TEXT NOT NULL CHECK (state IN ('SHADOW','ACTIVE','QUARANTINED','RETIRED'))`
     - `was_activated BOOLEAN NOT NULL DEFAULT FALSE` (set to `TRUE` upon entering `ACTIVE`; never `TRUE` for never-activated `SHADOW` rules; enables post-quarantine workflow shadow retention until replaced or `RETIRED`)
     - `created_by TEXT NOT NULL`, `created_at`, `updated_at`
   - Indexes:
     - `CREATE UNIQUE INDEX uq_rule_versions_single_active ON rule_versions (tenant_id, rule_id) WHERE state = 'ACTIVE';`
     - `CREATE INDEX idx_rule_versions_source_live ON rule_versions (tenant_id, source_id, state) WHERE state IN ('SHADOW', 'ACTIVE');`
     - `CREATE INDEX idx_rule_versions_parent ON rule_versions (tenant_id, parent_rule_id, parent_version) WHERE parent_rule_id IS NOT NULL;`
     - `CREATE INDEX idx_rule_versions_routing ON rule_versions (tenant_id, tool, currency, scope_path, state) WHERE state = 'ACTIVE' OR (state = 'QUARANTINED' AND was_activated = TRUE);`

4. **`rule_transitions`** — Durable, append-only transition ledger:
   - PK: `(tenant_id, rule_id, version, transition_id)`
   - Columns: `from_state TEXT NOT NULL`, `to_state TEXT NOT NULL`, `review_id TEXT NOT NULL`, `reviewer_id TEXT NOT NULL`, `reason TEXT NOT NULL DEFAULT ''`, `request_digest TEXT NOT NULL`, `created_at`

5. **`event_inbox`** — Deduplicated normalized v1 event inbox:
   - PK: `(tenant_id, producer, event_id)`
   - Unique sequence constraint: `UNIQUE (tenant_id, producer, stream_id, seq)`
   - Columns: `v INT NOT NULL CHECK (v = 1)`, `stream_id TEXT NOT NULL`, `seq BIGINT NOT NULL CHECK (seq >= 1)`, `run_id TEXT NOT NULL`, `occurred_at`, `event_type TEXT NOT NULL`, `trace_id TEXT NULL`, `data_json TEXT NOT NULL`, `canonical_digest TEXT NOT NULL`, `received_at`

6. **`security_rejections`** — Sanitized rejection audit log (persisted in an independent transaction so rows survive business-transaction rollbacks):
   - PK: `rejection_id TEXT`
   - Columns: `auth_tenant_id TEXT NOT NULL`, `auth_subject TEXT NOT NULL`, `reason_code TEXT NOT NULL`, `endpoint TEXT NOT NULL`, `occurred_at`, `sanitized_context_json TEXT NOT NULL` (strictly allowlisted non-secret keys only; never stores submitted payload content, credentials, or foreign-tenant details)

7. **`eval_cohorts`** — Frozen evaluation cohort definitions:
   - PK: `(tenant_id, cohort_id)`
   - Columns: `rule_id`, `candidate_version`, `use_case`, `model_revision`, `tool_set_json`, `source_id`, `source_revision`, `target_population`, `sample_count INT`, `decision_threshold DOUBLE PRECISION`, `min_pairs INT`, `status TEXT CHECK (status IN ('FROZEN','SEALED','COMPLETED','FAILED'))`, `summary_json TEXT NULL`, `created_by`, `created_at`, `updated_at`

8. **`mem_pairs`** — Paired evaluation trials:
   - PK: `(tenant_id, cohort_id, pair_id)`
   - Columns: `case_id TEXT NOT NULL`, `split TEXT NOT NULL CHECK (split IN ('TRAIN','EVAL','HOLDOUT'))`, `split_group TEXT NOT NULL`, `branch_order TEXT NOT NULL CHECK (branch_order IN ('WITH_FIRST','WITHOUT_FIRST'))`, `inputs_equivalent BOOLEAN NOT NULL`, `with_advice_correct BOOLEAN NULL`, `without_advice_correct BOOLEAN NULL`, `critical_regression BOOLEAN NOT NULL DEFAULT FALSE`, `exclusion_reason TEXT NULL`, `extra_reviews INT NOT NULL DEFAULT 0`, `cost_delta_minor BIGINT NOT NULL DEFAULT 0`, `latency_delta_ms INT NOT NULL DEFAULT 0`, `oracle_type TEXT NOT NULL CHECK (oracle_type IN ('FIXED_EXPECTED','VERIFIED_STATE','REVIEWED_LABEL'))`, `recorded_at`

9. **`pawl_experiments`** — Trusted server-side experiment registry pinning PAWL evidence contracts (separating `PAIRED` from `IPW_WITHHOLDING` and preventing pooling across different scale bounds or revisions):
   - PK: `(tenant_id, experiment_id)`
   - Columns: `subject_kind TEXT NOT NULL CHECK (subject_kind IN ('RULE','SKILL'))`, `subject_id TEXT NOT NULL`, `subject_revision_digest TEXT NOT NULL`, `mode TEXT NOT NULL CHECK (mode IN ('PAIRED','IPW_WITHHOLDING'))`, `evaluator_version TEXT NOT NULL`, `assignment_policy TEXT NOT NULL`, `q_min DOUBLE PRECISION NOT NULL CHECK (q_min > 0.0 AND q_min <= 0.5)`, `scale_bound DOUBLE PRECISION NOT NULL CHECK (scale_bound >= 1.0)`, `alpha DOUBLE PRECISION NOT NULL CHECK (alpha > 0.0 AND alpha < 1.0)`, `error_scope TEXT NOT NULL DEFAULT 'PER_EXPERIMENT' CHECK (error_scope = 'PER_EXPERIMENT')`, `min_samples INT NOT NULL CHECK (min_samples >= 1)`, `authorized BOOLEAN NOT NULL DEFAULT FALSE`, `created_by TEXT NOT NULL`, `created_at`

10. **`pawl_trials`** — Assignment-ordered PAWL trials bound to one registered `experiment_id`:
    - PK: `(tenant_id, experiment_id, assignment_seq)` (FK -> `pawl_experiments(tenant_id, experiment_id)`)
    - Unique: `UNIQUE (tenant_id, experiment_id, trial_id)`
    - Columns:
      - `trial_id TEXT NOT NULL`, `assignment_seq BIGINT NOT NULL CHECK (assignment_seq >= 1)`
      - `eligible BOOLEAN NOT NULL DEFAULT TRUE`
      - `withholding_prob DOUBLE PRECISION NOT NULL DEFAULT 0.0`
      - `withheld BOOLEAN NOT NULL DEFAULT FALSE`
      - `baseline_score DOUBLE PRECISION NOT NULL CHECK (baseline_score >= 0.0 AND baseline_score <= 1.0)` (recorded at assignment time for `IPW_WITHHOLDING`, or `without_advice` reward for `PAIRED`)
      - `assigned_at`
      - `outcome_recorded BOOLEAN NOT NULL DEFAULT FALSE`
      - `reward DOUBLE PRECISION NULL CHECK (reward IS NULL OR (reward >= 0.0 AND reward <= 1.0))`
      - `critical_regression BOOLEAN NOT NULL DEFAULT FALSE`
      - `outcome_delay_s DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (outcome_delay_s >= 0.0)`
      - `recorded_at` (nullable until outcome recorded)
      - `outcome_matured_at` (nullable until outcome recorded; `recorded_at + outcome_delay_s`)

11. **`pawl_certificates`** — Immutable PAWL decision & diagnostic certificates:
    - PK: `(tenant_id, certificate_id)`
    - Columns: `experiment_id TEXT NOT NULL`, `subject_kind TEXT NOT NULL`, `subject_id TEXT NOT NULL`, `subject_revision_digest TEXT NOT NULL`, `decision TEXT NOT NULL CHECK (decision IN ('PROBATION','CERTIFIED_PROMOTE','CERTIFIED_RETIRE'))`, `diagnostic_code TEXT NULL` (`NULL`, `'UNDERPOWERED'`, `'UNRESOLVED_PREFIX_GAP'`, `'EMPTY_INTERSECTION'`, `'EVIDENCE_CONTRACT_ERROR'`), `sample_count INT NOT NULL`, `resolved_prefix_seq BIGINT NOT NULL`, `pending_count INT NOT NULL`, `unresolved_gaps INT NOT NULL`, `ineligible_count INT NOT NULL`, `critical_regressions INT NOT NULL`, `mean_lift DOUBLE PRECISION NULL`, `lcb DOUBLE PRECISION NULL`, `ucb DOUBLE PRECISION NULL`, `alpha DOUBLE PRECISION NOT NULL`, `error_scope TEXT NOT NULL`, `method TEXT NOT NULL CHECK (method IN ('WSR_EB','HOWARD_EB'))`, `retirement_recommended BOOLEAN NOT NULL DEFAULT FALSE`, `issued_at`

12. **`raw_traces`** — Lossless episodic trace archive (allowlisted structured fields only; no raw prompts/credentials):
    - PK: `(tenant_id, trace_record_id)`
    - Columns: `run_id`, `workflow`, `tool`, `input_shape_json`, `source_refs_json`, `observation_json`, `result_status`, `independent_success BOOLEAN NULL`, `cost_minor BIGINT NOT NULL DEFAULT 0`, `latency_ms INT NOT NULL DEFAULT 0`, `retrieval_mode TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (retrieval_mode IN ('COMPILED_RULE','RAW_TRACE_SEARCH','UNKNOWN'))`, `occurred_at`

13. **`worker_jobs`** — Tenant-scoped leased background job queue (`FOR UPDATE SKIP LOCKED`):
    - PK: `job_id TEXT`
    - Columns: `tenant_id TEXT NOT NULL`, `job_type TEXT NOT NULL CHECK (job_type IN ('EVAL_COHORT','PAWL_CHECK','DRIFT_PROBE'))`, `payload_json TEXT NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('PENDING','LEASED','COMPLETED','PARKED','REJECTED'))`, `attempts INT NOT NULL DEFAULT 0`, `max_attempts INT NOT NULL DEFAULT 10`, `lease_token TEXT NULL`, `lease_expires_at` (nullable), `available_at`, `last_error TEXT NULL`, `result_json TEXT NULL`, `created_at`, `updated_at`

---

## 6. Exact API, Auth & Protocol Contracts

### 6.1 Authentication, Unified Role-by-Operation Matrix & Cross-Tenant Rules (`memvm.auth.principal`)
- Every `/v1` endpoint requires an authenticated `Principal(tenant_id, subject, roles, producer)`.
- **Pluggable `AuthVerifier`:**
  1. **Signed HMAC-SHA256 JWT Bearer verifier (default):** Validates `alg == "HS256"`, `iss`, `aud`, strict `now < exp` (RFC 7519 §4.1.4; `now == exp` returns `401`), non-empty `sub` and `tenant_id`, `roles` list, and optional `producer`.
  2. **Explicit opt-in local/test header verifier:** Disabled by default; enabled only via explicit configuration for local harnesses (`X-Auth-Tenant`, `X-Auth-Subject`, `X-Auth-Roles`, `X-Auth-Producer`).
- **Unified Role-by-Operation Matrix (Single Source of Truth — 17 Versioned `/v1` Operations + 2 Operational Endpoints = 19 Routes):**

| Method & Path | Allowed Roles | Description |
|---|---|---|
| `PUT /v1/sources/{source_id}` | `publisher` | Publish authoritative clause revision & atomically quarantine superseded rules/children |
| `GET /v1/sources/{source_id}` | `publisher`, `reviewer`, `host`, `auditor` | Read current source pointer & latest revision |
| `PUT /v1/rules/{rule_id}/versions/{version}` | `publisher` | Atomically compile immutable `SHADOW` rule version |
| `GET /v1/rules/{rule_id}/versions/{version}` | `publisher`, `reviewer`, `host`, `auditor` | Read compiled rule, applicability header, state & transitions |
| `PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}` | `reviewer` | Apply dual-control state transition atomically |
| `POST /v1/evaluations` | `host` | Strictly read-only single-snapshot rule evaluation (no cache) |
| `POST /v1/events` | `event_producer` | Deduplicated closed v1 event intake + deterministic trace projection |
| `GET /v1/rules/{rule_id}/versions/{version}/constraint-package` | `host`, `reviewer`, `auditor` | Export reviewed `ACTIVE` rule as `ConstraintPackage` for Epoch |
| `POST /v1/cohorts` | `reviewer` | Create frozen evaluation cohort |
| `POST /v1/cohorts/{cohort_id}/pairs` | `reviewer` | Append `mem_pairs` records to an unsealed (`FROZEN`) cohort |
| `POST /v1/cohorts/{cohort_id}/finalize` | `reviewer` | Atomically seal cohort (`SEALED`) and enqueue `EVAL_COHORT` job |
| `GET /v1/cohorts/{cohort_id}` | `reviewer`, `auditor` | Read cohort status and scored summary |
| `POST /v1/pawl/experiments` | `reviewer` | Register trusted PAWL experiment contract (`PAIRED` or `IPW_WITHHOLDING`) |
| `POST /v1/pawl/experiments/{experiment_id}/trials` | `reviewer` | Record PAWL assignment and/or outcome bound to registered experiment |
| `GET /v1/pawl/certificates/{subject_kind}/{subject_id}` | `host`, `reviewer`, `auditor` | Read PAWL diagnostic/certification history |
| `POST /v1/jobs/drift-probe` | `reviewer` | Enqueue `DRIFT_PROBE` expiry quarantine sweep |
| `GET /v1/security/rejections` | `auditor` | List sanitized rejection audit records for caller's tenant |
| `GET /healthz` | *(unauthenticated)* | Liveness probe |
| `GET /metrics` | *(unauthenticated)* | Prometheus text safe-label metrics |

- **Cross-Tenant Isolation & Rejection Auditing (`P-01`):**
  - All read/evaluation queries filter strictly by `WHERE tenant_id = :principal_tenant_id`. MemVM NEVER runs cross-tenant existence queries on `GET` or `POST /v1/evaluations`; foreign reads return `404` (or `NO_ACTIVE`) with zero disclosure.
  - Explicit mismatches trigger `403` and persist **exactly one** sanitized row in `security_rejections` using an **independent transaction** (so it survives business rollbacks and excludes submitted payload values):
    1. Optional `X-Tenant-Id` header != `principal.tenant_id` -> `403 TENANT_MISMATCH`.
    2. `POST /v1/events` body `tenant_id` != `principal.tenant_id` -> `403 TENANT_MISMATCH`.
    3. `scope_path` contains `/tenant:<t>` where `<t> != principal.tenant_id` -> `403 TENANT_MISMATCH`.
    4. `POST /v1/events` body `producer` != `principal.producer` -> `403 PRODUCER_MISMATCH`; disallowed event `type` -> `403 UNTRUSTED_EVENT_TYPE`.
    5. Reviewer `principal.subject == rule_version.created_by` -> `403 SELF_APPROVAL_FORBIDDEN`.
    6. Unauthorized `IPW_WITHHOLDING` trial -> `403 UNAUTHORIZED_WITHHOLDING`.
    7. Executable/extra field submission on `PUT /v1/rules/...` -> `422 INVALID_RULE_INPUT` (+ one sanitized `security_rejections` row excluding raw submitted values).

### 6.2 Core Behavioral Contracts under `/v1`

All error responses use one uniform JSON envelope:
```json
{
  "error": {
    "code": "STALE_SOURCE",
    "message": "Source revision 1 is superseded by revision 2"
  }
}
```

#### 1. `PUT /v1/sources/{source_id}` (Atomic Publish & Drift Cascade)
- Request (`extra="forbid"`): `revision` (`StrictPositiveInt`), `threshold_minor` (`ThresholdMinor`: strict `int`, `0 <= v <= 2**63 - 1`), `valid_until` (UTC RFC3339), optional `metadata` (`SourceMetadata`, `extra="forbid"`, allowlisted keys ONLY: `currency`, `clause_ref`, `policy_id`, `jurisdiction`, `owner`, `description`, `effective_from`; bounded strings max 256 chars rejecting scripts/URLs/paths/shell metacharacters).
- Atomic transaction:
  1. Ensure pointer exists cleanly under concurrency (`INSERT INTO source_pointers ... ON CONFLICT DO NOTHING` / SQLite `BEGIN IMMEDIATE`), then lock `source_pointers` (`FOR UPDATE` in PostgreSQL).
  2. Check existing `(tenant_id, source_id, revision)`: same canonical digest -> `200` idempotently (`quarantined_rules: []`); different digest -> `409 REVISION_PAYLOAD_MISMATCH`.
  3. If new revision `<= current_revision` -> `409 NON_MONOTONIC_REVISION`.
  4. Insert immutable `source_revisions` row, advance `source_pointers.current_revision = revision`.
  5. Lock (in ascending `(rule_id, version)` order) and quarantine all `rule_versions` for `(tenant_id, source_id)` where `state IN ('SHADOW', 'ACTIVE')` and `source_revision < revision`, PLUS recursively quarantine explicit child rules (`parent_rule_id`, `parent_version`) pointing to any newly quarantined rule, recording durable `rule_transitions` rows (`reason = "SOURCE_REVISION_SUPERSEDED"` / `"PARENT_RULE_QUARANTINED"`) in the SAME commit.
  6. Unrelated sibling rules bound to other `source_id`s with no parent link remain untouched.

#### 2. `PUT /v1/rules/{rule_id}/versions/{version}` (Atomic Compilation)
- Path `version`: `StrictPositiveInt`.
- Request (`RuleInput`, `extra="forbid"`): `source_id`, `source_revision` (`StrictPositiveInt`), `tool`, `currency`, `operator` (`GTE|GT|LTE|LT|EQ`), `action` (`SUGGEST_REVIEW`), `scope_path` (strict contiguous hierarchy `^base(/tool:[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+(/workflow:[a-zA-Z0-9._-]+(/tenant:[a-zA-Z0-9._-]+)?)?)?$`), optional `parent_rule_id` + `parent_version` (both set or both `None`), optional `tool_schema_digest` (`^sha256:[0-9a-f]{64}$`), optional `preconditions` (max 8 `PreconditionClause` items; primitive `str|int|bool` or bounded list <=16 primitives for `IN`; typed equality distinguishing `bool` from `int`).
- **Atomic transaction (`compile_rule_atomic`):**
  1. Lock relevant `source_pointers` in ascending `source_id` order (candidate's `source_id` + parent's `source_id` if parent specified and distinct).
  2. If parent specified, lock parent `rule_versions` row; verify parent exists (`404 PARENT_RULE_NOT_FOUND`), is `SHADOW` or `ACTIVE` (`409 PARENT_RULE_UNAVAILABLE`), `parent.scope_path` is a strict whole-segment prefix of `child.scope_path`, and monotonic inheritance holds (Section 8.1) using canonical typed precondition comparison (`True != 1`, hashable canonical `IN` keys).
  3. Verify candidate `(tenant_id, source_id, source_revision)` exists (`404 SOURCE_NOT_FOUND`), matches `current_revision` (`409 STALE_SOURCE`), and satisfies `valid_until > now` (`422 EXPIRED_SOURCE`).
  4. Check existing `(tenant_id, rule_id, version)`: identical canonical digest -> `200` idempotently; differing digest -> `409 VERSION_PAYLOAD_MISMATCH`.
  5. Insert immutable `rule_versions` row (`state = 'SHADOW'`, `was_activated = FALSE`). Commit.

#### 3. `PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}` (Atomic Promotion/Transition)
- Request (`extra="forbid"`): `expected_state`, `target_state`, `review_id`, `reason: str = ""`.
- Allowed state machine: `SHADOW -> ACTIVE|QUARANTINED|RETIRED`, `ACTIVE -> QUARANTINED|RETIRED`, `QUARANTINED -> RETIRED`, `RETIRED -> none`.
- **Atomic transaction (`apply_transition_atomic`) — all checks run inside the SAME locked transaction:**
  1. Check idempotency on `(tenant_id, rule_id, version, transition_id)`: matching digest -> `200`; differing digest -> `409 TRANSITION_KEY_REUSE`.
  2. Fetch candidate rule; if absent -> `404 RULE_NOT_FOUND`.
  3. Separation of duties: `reviewer_id == candidate.created_by` -> rollback & record `security_rejections` -> `403 SELF_APPROVAL_FORBIDDEN`.
  4. Acquire locks in deterministic global order: all involved `source_pointers` ordered ascending by `source_id` (candidate + parent if any), then `rule_versions` for candidate (and parent if any) ordered ascending by `(rule_id, version)`.
  5. Verify `state == expected_state` (`409 STATE_CONFLICT`) and valid edge (`409 INVALID_TRANSITION`).
  6. If `target_state == ACTIVE`:
     - Verify `source_revision == current_revision` and `valid_until > now` (`409 STALE_SOURCE`).
     - Verify no other version of `(tenant_id, rule_id)` is `ACTIVE` (`409 ACTIVE_VERSION_EXISTS`, reinforced by `uq_rule_versions_single_active`).
     - If parent specified, verify parent is still `ACTIVE`, its source is current & unexpired, and monotonic inheritance still holds (`409 PARENT_RULE_UNAVAILABLE`).
     - **Critical evidence gate:** Verify ZERO recorded `EVAL` or `HOLDOUT` pairs with `critical_regression = TRUE` exist across ANY cohort for `(tenant_id, rule_id, version)` (even if excluded or unfinalized!) -> else `409 CRITICAL_REGRESSION_BLOCKED`.
     - **PAWL policy gate (opt-in):** When service config `enforce_pawl_retirement_gate=True`, verify no `CERTIFIED_RETIRE` certificate exists for `(tenant_id, 'RULE', f"{rule_id}:v{version}")` -> else `409 CERTIFIED_RETIREMENT_OVERRIDE`. (Default `enforce_pawl_retirement_gate=False`: PAWL certificates remain diagnostic until validated on delayed-outcome traffic, per review handoff.)
     - Set `was_activated = TRUE`.
  7. Update `rule_versions.state = target_state`, insert `rule_transitions` row, commit.

#### 4. `POST /v1/evaluations` (Strictly Read-Only, Single Snapshot, No Cache)
- Request (`extra="forbid"`): optional `rule_id`, `tool`, `currency`, `amount_minor` (`AmountMinor`: strict `int`, signed 64-bit), `scope_path = "base"`, optional `tool_schema_digest`, `observation: dict[str, str | int | bool] = {}`, optional `belief_entropy: float | None = None`.
- Executes inside ONE read-only DB snapshot (`REPEATABLE READ READ ONLY` in PostgreSQL; single read transaction in SQLite). Freshness is evaluated at the snapshot timestamp; overlapping writes committing concurrently become visible to subsequent snapshots.
- **Resolution & Verdict Rules:**
  1. Validate `scope_path` contiguous hierarchy & tenant binding (`403 TENANT_MISMATCH` if foreign `/tenant:` segment).
  2. **Direct mode (`rule_id` provided):** Fetch `ACTIVE` version for `(tenant_id, rule_id)` joined with `source_pointers` & `source_revisions`. If absent or `tool`/`currency` differs -> `NO_ADVICE / NO_ACTIVE`. If `not is_scope_prefix(rule.scope_path, req.scope_path)` (whole-segment match!) -> `NO_ADVICE / SCOPE_MISMATCH`.
  3. **Scoped mode (`rule_id` omitted):** Fetch all routing candidates for `(tenant_id, tool, currency)` where `state = 'ACTIVE' OR (state = 'QUARANTINED' AND was_activated = TRUE)` whose `scope_path` is a whole-segment prefix of `req.scope_path`.
     - If none -> `NO_ADVICE / NO_ACTIVE`.
     - Select candidates at the **maximum matching specificity** (strict shadowing — never fall back to a coarser parent!).
     - Partition max-specificity candidates into `active_at_max` and `quarantined_activated_at_max`:
       - If `active_at_max` is empty (meaning only previously-activated `QUARANTINED` workflow override(s) exist at that scope, not yet replaced or explicitly `RETIRED`) -> return `NO_ADVICE / STALE`, `drift_probe_triggered: true`! (Never silently fall back to a coarser parent; never-activated `SHADOW` rules are never included.)
       - Filter `active_at_max` by `ApplicabilityHeader.preconditions` against `observation` (using strict typed equality so `True != 1`).
       - If 0 satisfy preconditions -> `NO_ADVICE / PRECONDITION_UNMET` (strict shadowing; no fallback to parent).
       - If >=2 satisfy preconditions -> `NO_ADVICE / AMBIGUOUS_SCOPE`.
       - If 1 satisfies preconditions -> evaluate that single rule.
  4. **Freshness check (Zero Stale Advice):** If `rule.source_revision != pointer.current_revision` OR `now >= source_revision.valid_until` -> `NO_ADVICE / STALE`, `drift_probe_triggered: true`.
  5. **Schema digest check:** If `rule.applicability.tool_schema_digest` is set and `req.tool_schema_digest != rule.applicability.tool_schema_digest` -> `NO_ADVICE / SCHEMA_MISMATCH`, `drift_probe_triggered: true`.
  6. **Direct mode preconditions:** If `rule_id` was provided and preconditions fail -> `NO_ADVICE / PRECONDITION_UNMET`.
  7. **Integer comparison:** Evaluate `operator(amount_minor, source_revision.threshold_minor)`. True -> `("SUGGEST_REVIEW", "MATCH")`; False -> `("NO_ADVICE", "BELOW")`.
  8. **Selective drift probe flag:** `drift_probe_triggered = True` strictly when stale, schema-mismatched, or `belief_entropy is not None and belief_entropy > entropy_threshold` (default `1.5`).
  9. Response includes `decision`, `reason`, `rule_id`, `rule_version`, `source_id`, `source_revision`, `source_valid_until`, `threshold_minor`, `scope_path`, `drift_probe_triggered`, `evaluated_at`.

#### 5. `POST /v1/events` (Closed v1 Event Intake & Concurrent Dedup)
- Validates against `contracts/shared-event-v1.schema.json` (`additionalProperties: false`).
- Auth checks (`P-01`): `tenant_id == principal.tenant_id`, `producer == principal.producer`, `type` in producer allowlist -> mismatch logs one sanitized `security_rejections` row (separate transaction) and returns `403`.
- Recursive disallowed-field check across all nested dicts and lists (case-insensitive keys in `{"prompt", "raw_reasoning", "api_key", "password", "token", "secret", "authorization"}`) -> `422 DISALLOWED_DATA_FIELD` (zero persisted inbox/trace rows; submitted values NEVER echoed in error message or logs!). Same policy applies to direct CLI trace ingestion!
- Concurrent commit-before-acknowledge transaction:
  - Attempts insert with `ON CONFLICT DO NOTHING`; on conflict, resolves the committed row by `(tenant_id, producer, event_id)`:
    - Found with identical canonical digest -> `200 {"status": "DUPLICATE", "event_id": ...}` (zero duplicate trace write).
    - Found with different digest -> `409 EVENT_KEY_COLLISION`.
    - Not found by `event_id` (conflict was on `(tenant_id, producer, stream_id, seq)`) -> `409 SEQUENCE_CONFLICT`.
  - Newly inserted projectable event (`tool.observed`, `case.decided`, `operation.reserved`, `operation.conflict`, `operation.rejected`) deterministically inserts `raw_traces` in the SAME commit -> returns `202 {"status": "ACCEPTED", "event_id": ...}`.
  - Out-of-order `seq` (e.g., `3, 1, 2`) with distinct `event_id`s succeeds cleanly.

---

## 7. Evaluation, PAWL Watchdog & Raw-Trace Subsystems

### 7.1 Fixed-Cohort Paired Evaluation (`memvm.evaluation.pairs`)
- **Cross-Cohort Leakage Guard:** Inspects all pairs in the cohort PLUS all pairs in any other cohorts for the same `(tenant_id, rule_id, version)`. If any `split_group` appears in more than one distinct `split` (`TRAIN`, `EVAL`, `HOLDOUT`), fails with `ValidationError("SPLIT_LEAKAGE_DETECTED")`.
- **Scoring (`EVAL` and `HOLDOUT` rows):**
  - Excludes pairs with `inputs_equivalent == False` (`INPUT_MISMATCH`) or missing outcomes (`MISSING_WITH_OUTCOME`, `MISSING_WITHOUT_OUTCOME`, `MISSING_BOTH_OUTCOMES`).
  - **Safety invariant:** `critical_regressions` counts ALL `EVAL`/`HOLDOUT` pairs with `critical_regression == True`, **even if excluded** or unfinalized!
  - **Zero valid pairs:** Returns `valid_pairs = 0`, `paired_difference = None`, `recommendation = "BLOCKED_REGRESSION"` if `critical_regressions > 0` else `"UNDERPOWERED_SHADOW"` (no fabricated numeric estimate!).
  - Otherwise computes `both_correct`, `helped`, `harmed`, `neither_correct`, `paired_difference = (helped - harmed) / valid_pairs`, `extra_reviews_total`, `mean_cost_delta_minor`, `mean_latency_delta_ms`.
- **Late evidence on already-`ACTIVE` versions:** Recording a critical regression on an already-`ACTIVE` rule does not auto-mutate the rule; it marks the cohort `BLOCKED_REGRESSION` and increments `memvm_shadow_regressions_total` for human review.

### 7.2 PAWL Anytime-Valid Confidence Sequences (`memvm.evaluation.confidence` & `pawl`)
**Separately verified milestone:** Defaults to diagnostic-only mode (`enforce_pawl_retirement_gate=False`, `auto_retire_active=False`) so PAWL outputs never silently block a reviewer until validated on delayed-outcome traffic; enforcement is explicitly opt-in.

- **Server-Registered Experiment Contracts (`pawl_experiments`):**
  - Every PAWL trial belongs to a registered `experiment_id` pinning `subject_kind`, `subject_id`, `subject_revision_digest`, `mode` (`PAIRED` vs `IPW_WITHHOLDING`), `evaluator_version`, `assignment_policy`, `q_min`, `scale_bound`, `alpha` (`error_scope = "PER_EXPERIMENT"`), `min_samples`, and `authorized`.
  - Prevents pooling observations normalized under different bounds or different modes/revisions.
  - For `IPW_WITHHOLDING`: server verifies `experiment.authorized == True` for BOTH arms (`withheld=True` AND `withheld=False`; else `403 UNAUTHORIZED_WITHHOLDING`), verifies `q_min <= withholding_prob <= 1 - q_min` (else `422 INVALID_WITHHOLDING_PROB`), and records pre-action assignment (`assignment_seq`, `eligible`, `withholding_prob`, `withheld`, `baseline_score`, `assigned_at`) BEFORE outcome (`reward`, `critical_regression`, `outcome_delay_s`, `recorded_at`) so pre-action baseline and treatment arm cannot be retroactively forged.
- **Contiguous Assignment-Ordered Resolved Prefix Filtration (Defeats Outcome-Dependent Delay Bias):**
  - Trials are ordered strictly by their pre-outcome `assignment_seq = 1, 2, 3, ...` (NEVER reordered by `outcome_matured_at`!).
  - Evaluation advances sequentially from `assignment_seq = 1` through the **longest contiguous resolved prefix** where every trial has `outcome_recorded == True` AND `outcome_matured_at <= now` (or `eligible == False`, which is skipped and counted in `ineligible_count`).
  - The prefix stops immediately at the first missing `assignment_seq` or unresolved/unmatured trial (`outcome_recorded == False` or `outcome_matured_at > now`), reporting remaining matured-after-gap or pending trials in `pending_count` and `unresolved_gaps`. This guarantees outcome-dependent delays can NEVER select fast positive outcomes ahead of slow negative failures!
- **Exact Normalized Observations & Confidence Sequences (`memvm.evaluation.confidence`):**
  - `x_values` are normalized observations $X_i \in [0, 1]$ (`0` = lift $-B$, `0.5` = lift $0$, `1` = lift $+B$):
    - `PAIRED`: $B = 1.0$, $d_i = r_i^{+} - r_i^{-} \in [-1, 1]$, $X_i = (d_i + 1)/2$.
    - `IPW_WITHHOLDING`: fixed experiment constant $B = 1 / q_{\min}$, $\hat{d}_i = \left(\frac{1 - W_i}{1 - q_i} - \frac{W_i}{q_i}\right)(R_i - b_i) \in [-B, +B]$, $X_i = (\hat{d}_i + B)/(2B)$.
  - **1. Waudby-Smith–Ramdas Predictable Plug-in Empirical-Bernstein CS (`WSR_EB`, Authoritative — WSR 2024 §3.2 Theorem 2):**
    - Predictable running mean $\hat{\mu}_{t-1} = \frac{1/2 + \sum_{i=1}^{t-1} X_i}{t}$, predictable variance $\hat{\sigma}_{t-1}^2 = \frac{1/4 + \sum_{i=1}^{t-1} (X_i - \hat{\mu}_i)^2}{t}$.
    - Predictable weights $\lambda_t = \min\left(c, \sqrt{\frac{2 \ln(2/\alpha)}{\hat{\sigma}_{t-1}^2 t \ln(1 + t)}}\right)$ with $c = 0.5$ and $\psi_E(\lambda) = -\ln(1 - \lambda) - \lambda$, $v_i = (X_i - \hat{\mu}_{i-1})^2$.
    - Weighted center $\hat{\mu}_t^{W} = \frac{\sum_{i=1}^t \lambda_i X_i}{\sum_{i=1}^t \lambda_i}$ and margin $m_t = \frac{\ln(2/\alpha) + \sum_{i=1}^t v_i \psi_E(\lambda_i)}{\sum_{i=1}^t \lambda_i}$.
    - Running intersection $L_t = \max_{s \le t} \max(0, \hat{\mu}_s^W - m_s)$, $U_t = \min_{s \le t} \min(1, \hat{\mu}_s^W + m_s)$ (under common-mean premise).
    - **Empty-intersection safety check:** If $L_t > U_t$ (violated common-mean premise / non-stationary shift), mark `empty_intersection = True` -> return `PROBATION` with `diagnostic_code = "EMPTY_INTERSECTION"`, `lcb = None`, `ucb = None`, suppressing certification and lifecycle actions!
    - Otherwise rescale to lift: $\text{LCB}_t = 2 B L_t - B$, $\text{UCB}_t = 2 B U_t - B$.
  - **2. Howard et al. (2021) Theorem 1 Stitched Empirical-Bernstein CS (`HOWARD_EB`, Cross-Check):**
    - Explicit parameters: epoch spacing $\eta = 2.0$, polynomial stitching exponent $s = 1.4$ ($\zeta(1.4) \approx 3.10555$), minimum intrinsic time $m_{\text{start}} = 1.0$, two-sided equal $\alpha/2$ allocation, scale factor $c_{\text{sub}} = 1.0$ on $[0, 1]$-bounded observations with $V_t = \sum_{i=1}^t (X_i - \hat{\mu}_{i-1})^2$:
      $$h(V_t) = \ln\left(\frac{2 \zeta(s)}{\alpha}\right) + s \ln\left(\ln_\eta\left(\frac{\eta \max(V_t, m_{\text{start}})}{m_{\text{start}}}\right) + 1\right), \quad r_t = \frac{\sqrt{2 \eta \max(V_t, m_{\text{start}}) h(V_t)} + c_{\text{sub}} \eta h(V_t) / 3}{t}$$
      Running intersection of $[\max(0, \bar{X}_t - r_t), \min(1, \bar{X}_t + r_t)]$ mapped to $[-B, +B]$ (with identical empty-intersection guard).
- **Certificate Decision & Zero-Matured Handling:**
  - If `sample_count == 0` -> `PROBATION`, `diagnostic_code = "UNDERPOWERED"`, `mean_lift = lcb = ucb = None`.
  - If `empty_intersection` -> `PROBATION`, `diagnostic_code = "EMPTY_INTERSECTION"`, `lcb = ucb = None`.
  - If `sample_count < min_samples` -> `PROBATION`, `diagnostic_code = "UNDERPOWERED"`.
  - Else if `ucb < retire_threshold` -> `CERTIFIED_RETIRE`, `retirement_recommended = True`.
  - Else if `lcb > promote_threshold` and `critical_regressions == 0` -> `CERTIFIED_PROMOTE`.
  - Else -> `PROBATION`.
- **Monte Carlo Simulation & Exact Binomial Falsification Alarm (`memvm.evaluation.simulation`):**
  - PR tests verify deterministic exact WSR & Howard reference vectors (including the 80-trial outcome-delay counterexample) AND a documented synthetic sensitivity study with explicit DGP ($p_{\text{with}} = 0.20, p_{\text{without}} = 0.80$, $\Delta = -0.60$, independent 45% and 70% grader false-pass rates, 0% false negatives, $T = 150$) plus a one-sided 1% exact binomial null alarm (`max_misses = 12` out of `120` runs at $\alpha = 0.05$, tail probability $0.00719$, explicitly reported as a falsification alarm rather than a coverage proof).
- **Local Skill Watchdog Flagging (`.claude/skills/` and OpenClaw):**
  - `memvm watchdog audit <trials.jsonl> --skill-id <id> [--skills-dir <dir>]` computes the SHA-256 digest of `<skills-dir>/<skill_id>/SKILL.md` (if present, or accepts `--skill-revision <sha256:...>`) and binds the certificate immutably to that exact revision.
  - Non-destructive default: writes `<skills-dir>/.memvm/retirements/<skill_id>.retirement.json` and updates `<skills-dir>/.memvm/status.json`. Only edits `SKILL.md` YAML frontmatter (creating `.bak`) if `--apply-frontmatter` is explicitly passed.

### 7.3 Raw-Trace Archival & Event Mapping (`memvm.traces`)
- Deterministically populated inside `ingest_event_atomic` for newly `ACCEPTED` projectable events (`tool.observed`, `case.decided`, `operation.reserved`, `operation.conflict`, `operation.rejected`), never on `DUPLICATE`.
- Strict typed extraction (NEVER `bool("false")` coercion!):
  - `independent_success`: accepted ONLY if `isinstance(val, bool)` (else `None`).
  - `retrieval_mode`: explicit `"COMPILED_RULE"` / `"RAW_TRACE_SEARCH"` / `"UNKNOWN"` (mapped from strict `bool` `used_compiled_rule` ONLY if `isinstance(val, bool)` or explicit `retrieval_mode` string; defaults to `"UNKNOWN"` so missing telemetry never silently inflates `raw_trace_search`!).
  - Direct CLI `memvm trace ingest` applies the exact same recursive disallowed-key validation (`DISALLOWED_DATA_FIELD`) as `POST /v1/events`.

---

## 8. Scoped Inheritance & Constraint Package Export

### 8.1 Whole-Segment Scoped Inheritance (`memvm.core.scope`)
- Strict contiguous 4-tier hierarchy: `base` (rank 1) -> `base/tool:<tool>` (rank 2) -> `base/tool:<tool>/workflow:<wf>` (rank 3) -> `base/tool:<tool>/workflow:<wf>/tenant:<tn>` (rank 4).
- Prefix matching operates strictly on parsed segment tuples (`prefix_segs == target_segs[:len(prefix_segs)]`), so `base/tool:pay` NEVER matches `base/tool:payroll`.
- Monotonic inheritance (`validate_monotonic_inheritance`):
  - `parent.scope_path` is a strict proper whole-segment prefix of `child.scope_path`.
  - Same `tool`, `currency`, `operator`, and `action == "SUGGEST_REVIEW"`.
  - Preconditions subset check uses canonical typed representations (`("bool", True) != ("int", 1)`, sorted deduplicated typed tuples for `IN` lists): `child_canonical_preconds <= parent_canonical_preconds`.
  - Threshold tightening: `GTE`/`GT` -> `child <= parent`; `LTE`/`LT` -> `child >= parent`; `EQ` -> `child == parent`.

### 8.2 Reviewed `ConstraintPackage` Export for Epoch (`memvm.core.guard_export`)
- Exports ONLY an `ACTIVE` rule whose source revision equals `current_revision` and has `valid_until > now`, referencing its promoting `rule_transitions` record (`review_id`, `reviewer_id`).
- Includes `package_version: "1"`, `tenant_id`, `rule_id`, `rule_version`, `source_id`, `source_revision`, `source_digest`, `valid_until`, `tool`, `currency`, `operator`, `threshold_minor`, `scope_path`, `tool_schema_digest`, `preconditions`, `mode: "TIGHTEN_ONLY"`, `review_id`, `reviewer_id`, `exported_at`, unkeyed canonical `package_digest` (`"sha256:..."`), and optional HMAC-SHA256 `signature: {"alg": "HS256", "key_id": "...", "value": "..."}`.
- **Revocation / refresh contract:** Exported packages are time-bounded by `valid_until`; Epoch must enforce `now < valid_until` locally and refresh or revoke pinned packages whenever MemVM publishes a newer `source_revision` or transitions the rule out of `ACTIVE`.

---

## 9. Fenced Leased Worker, CLI, MCP Server & Observability

### 9.1 Fenced Leased Worker (`memvm.worker.evaluator_worker`)
- **Separation of privileges:** Tenant-facing APIs only read/create jobs scoped to `principal.tenant_id`; the background dispatcher uses an explicit privileged claim method `lease_next_job_privileged(now, lease_seconds=30)` (`FOR UPDATE SKIP LOCKED` in PostgreSQL; `BEGIN IMMEDIATE` in SQLite).
- **Atomic fenced completion (`commit_job_result_atomic`):**
  - Computation runs outside DB locks.
  - All DB side effects (`update_cohort_result`, `save_pawl_certificate`, `quarantine_active_rule_system`, `quarantine_expired_rules`) execute inside ONE short transaction with a fenced completion predicate:
    ```sql
    UPDATE worker_jobs
    SET status = 'COMPLETED', lease_token = NULL, lease_expires_at = NULL,
        result_json = :result_json, updated_at = :now
    WHERE tenant_id = :tenant_id
      AND job_id = :job_id
      AND status = 'LEASED'
      AND lease_token = :lease_token
      AND lease_expires_at > :deadline_now
    ```
  - In PostgreSQL (when using live system clock), `:deadline_now` uses `clock_timestamp()` evaluated AFTER acquiring locks (not `transaction_timestamp()`). If `rowcount == 0`, the **entire transaction rolls back** so zero stale certificates, cohort updates, or rule quarantines persist.
- **Fenced renewal & failure:** `renew_job_lease` and `fail_job` enforce the identical `WHERE tenant_id = ... AND job_id = ... AND status = 'LEASED' AND lease_token = ... AND lease_expires_at > :deadline_now` predicate and clear `lease_token = NULL, lease_expires_at = NULL` whenever releasing a lease (`PENDING`, `PARKED`, `REJECTED`).
- **Backoff & rejection:** Validation/schema/leakage errors (`KeyError`, `ValueError`, `ValidationError`) reject immediately (`REJECTED`, no retry); transient errors retry with capped exponential backoff + jitter (`min(300, 2**attempts) + jitter`) and park after `max_attempts = 10` (`PARKED`).
- **Handlers:** `EVAL_COHORT`, `PAWL_CHECK` (default `auto_retire_active=False`), `DRIFT_PROBE` (quarantines expired `valid_until <= now` rules atomically within the fenced transaction).

### 9.2 CLI & MCP Stdio Server (MCP 2025-11-25 Lifecycle)
- **CLI (`memvm` via `click`):** `serve`, `worker`, `source put|get`, `rule compile|transition|eval|export-guard`, `eval run`, `watchdog audit|status|simulate`, `trace ingest|search|telemetry`, `mcp`. All structured commands support `--json`.
- **MCP Server (`memvm.mcp.server`, JSON-RPC 2.0 over stdio):**
  - Binds `tenant_id` and `subject` at subprocess startup (`--tenant` / `--subject` or `MEMVM_TENANT_ID` / `MEMVM_SUBJECT`); refuses to start without explicit identity; rejects model-authored identity fields (`extra="forbid"` -> `isError: true`).
  - Full MCP 2025-11-25 lifecycle: negotiates `initialize`, accepts `notifications/initialized` (and any JSON-RPC notification without `"id"`) with **NO response emitted**, handles `tools/list` and `tools/call` for `memvm.evaluate`, `memvm.trace_search`, `memvm.watchdog_status`, `memvm.source_get`. All diagnostic logging goes strictly to `stderr` so `stdout` carries clean newline-delimited JSON-RPC only.

### 9.3 Observability & Performance Targets
- Pilot target: warm rule evaluation `p95 < 25 ms` (measured in a dedicated benchmark check naming backend, runner, concurrency, dataset, and timing boundary), zero stale suggestions.
- Prometheus `/metrics`: `memvm_evaluations_total{decision,reason}`, `memvm_evaluation_duration_ms`, `memvm_source_age_seconds`, `memvm_shadow_regressions_total`, `memvm_advisory_timeouts_total`, `memvm_worker_jobs_total{job_type,status}`.
- **Strict label invariant:** Reject registering or emitting `tenant_id`, `order_id`, or `operation_id` as metric labels at the registration API level.

---

## 10. Acceptance Gates & Release Criteria

| Gate | Required Pass Condition |
|---|---|
| **M-01** | Separate fixtures for (a) clock expiry (`valid_until - 1µs -> MATCH`, `valid_until -> STALE`, `valid_until + 1µs -> STALE`, bearer token kept valid + separate `401` token-expiry test), and (b) live revision drift (`5000 -> MATCH` at `7000`, rev 2 `8000` quarantines rev 1 so direct eval yields `NO_ACTIVE` while live activated sibling with its own source digest keeps serving `MATCH`, rev 2 promoted -> `7000 -> BELOW`, `8000 -> MATCH`). Tested on both SQLite and PostgreSQL CI. |
| **M-02** | Reject second `ACTIVE` version (`409`), self-approval (`403`), unknown operator (`422`), executable/extra fields (`422`), strict-int violations (`bool`, `5000.0`, `50.5`, `"5000"`, `2**63` -> `422`, zero mutation), invalid state transitions (`409`), keeping active rule intact and persisting one sanitized `security_rejections` row surviving rollback. |
| **P-01** | Full auth & tenant matrix: wrong `iss`, wrong `aud`, exact `exp` (`401`), missing role (`403`), foreign-tenant reads (`404`, no disclosure), `X-Tenant-Id` mismatch (`403`), event `tenant_id` / `producer` / disallowed `type` mismatch (`403`), foreign `/tenant:` scope (`403`), nested list/dict mixed-case secret keys (`422 DISALLOWED_DATA_FIELD`, zero inbox/trace rows, secret marker absent from errors/logs). |
| **P-02** | Worker lease timeline (`0s` lease, `30s` pre-reclaim complete/renew/fail all denied with zero side effects, `31s` reclaim + delayed A denied, `32s` duplicate complete -> single effect); event `seq=3,1,2` out-of-order + `DUPLICATE` + `EVENT_KEY_COLLISION` + `SEQUENCE_CONFLICT`; SQLite backup/restore after drift + active sibling + events verifying pointers, transitions, states, inbox, traces, live evals, and duplicate replay; PostgreSQL 17 two-connection concurrency barrier suite in CI. |
| **PAWL-01** | Deterministic WSR Theorem 2 & Howard exact reference vectors (including 80-trial outcome-delay counterexample, empty-intersection -> `PROBATION / EMPTY_INTERSECTION`, contiguous resolved-prefix stopping at unresolved gaps); registered `pawl_experiments` enforcing auth on BOTH arms + `q_min` bounds; synthetic sensitivity study with exact binomial 1% null alarm (`<= 12/120` misses at $\alpha=0.05$); diagnostic-default mode (`enforce_pawl_retirement_gate=False`) + opt-in enforcement (`409 CERTIFIED_RETIREMENT_OVERRIDE`). |
| **SCOPE-01** | Four fresh independent fixtures: (1) two applicable workflow rules -> `AMBIGUOUS_SCOPE`; (2) expired workflow child + live parent at `5500` -> `STALE` before cleanup AND post-cleanup retained shadow until replaced/retired (never-activated `SHADOW` never suppresses); (3) unmet precondition on more-specific rule -> `PRECONDITION_UNMET`; (4) parent source revision drift cascades quarantine to explicit child while sibling survives; plus whole-segment `pay` vs `payroll` and direct `rule_id` outside workflow (`SCOPE_MISMATCH`). |
| **CONTRACT-01** | Full canonical comparison of `contracts/memvm-openapi-v0.1.json` vs live `app.openapi()` (paths, methods, schemas, status codes, `422` envelope); Draft 2020-12 validation of event examples, scenario validation of `canonical_ord7_drift.json`, `PairRecordInput` validation of `paired_cohort_sample.jsonl`; wheel-install migration smoke check; real subprocess MCP stdio `initialize -> notifications/initialized -> tools/list -> tools/call` session; separate scoped warm evaluation `p95 < 25 ms` benchmark. |

---

## 11. Decisions Made (Calls Settled in Rev 0.3)

1. **SQLite timestamp encoding:** Fixed-width 27-char UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) in all SQLite timestamp columns so SQL comparisons are exact to the microsecond, while wire JSON preserves canonical `format_utc()`.
2. **Atomic fenced worker completion:** All worker DB effects commit inside the same transaction as the ownership + `lease_expires_at > now` (`clock_timestamp()` in PG) guard and roll back atomically on zero updated rows.
3. **Critical regression blocking:** Any recorded `EVAL`/`HOLDOUT` pair with `critical_regression = TRUE` blocks promotion immediately (even if excluded or awaiting `EVAL_COHORT` finalization); finalizing a cohort atomically seals it (`SEALED`) and enqueues `EVAL_COHORT`.
4. **Post-quarantine workflow shadow retention (Policy Decision):** Previously-activated (`was_activated = TRUE`) quarantined workflow overrides continue returning `NO_ADVICE / STALE` rather than silently falling back to a coarser parent until replaced by a new `ACTIVE` version or explicitly `RETIRED`; never-activated `SHADOW` rules never shadow.
5. **PAWL diagnostic-first rollout (Policy Decision):** `enforce_pawl_retirement_gate=False` and `auto_retire_active=False` by default (diagnostic certificates only until validated on delayed-outcome traffic), with explicit opt-in switches tested in `PAWL-01` and worker tests.
6. **Contiguous assignment-ordered PAWL filtration:** Processes only the contiguous resolved prefix `assignment_seq = 1..k` against server-registered `pawl_experiments`, stopping at unresolved gaps and returning `PROBATION / EMPTY_INTERSECTION` if an intersection ever becomes empty.
7. **Installable migrations:** SQL migrations live in `src/memvm/storage/migrations/{postgres,sqlite}/001_initial.sql` as package data loaded via `importlib.resources`.
