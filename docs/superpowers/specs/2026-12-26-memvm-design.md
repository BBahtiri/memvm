# MemVM Architecture & System Design Specification

**Date:** 2026-12-26  
**Repository:** `https://github.com/BBahtiri/memvm` (Public, Apache-2.0)  
**Revision:** 0.2 (Post-Builder-Review)  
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
- **Deterministic typed rule compilation:** Compile authoritative, versioned source clauses into immutable `SHADOW` rules with strict schema validation and clause-bound applicability headers.
- **Zero-stale-advice drift invalidation:** Atomically quarantine all linked `SHADOW` and `ACTIVE` rules (and any explicit child rules inheriting from them) when a source clause advances to a new revision while leaving unrelated sibling rules untouched, and return `NO_ADVICE / STALE` immediately at or after clause expiry (`now >= valid_until`).
- **Dual-control lifecycle governance:** Enforce the exact state machine (`SHADOW -> ACTIVE | QUARANTINED | RETIRED`, `ACTIVE -> QUARANTINED | RETIRED`, `QUARANTINED -> RETIRED`, `RETIRED -> none`), single `ACTIVE` version per `(tenant_id, rule_id)`, and strict separation between author and reviewer.
- **Statistically rigorous evaluation:** Support both fixed-cohort paired evaluation (`mem_pairs` with independent oracle scoring, leakage checks, and critical-regression promotion blocking) and PAWL randomized paired withholding with anytime-valid confidence sequences (Waudby-Smith–Ramdas Empirical-Bernstein as authoritative, Howard stitched Empirical-Bernstein for cross-verification) plus Monte Carlo coverage verification.
- **Scoped inheritance & raw-trace preservation:** Provide deterministic contiguous hierarchical scope resolution (`base -> tool -> workflow -> tenant`) with strict monotonic tightening, rejection of ambiguous equal-specificity matches, lossless structured raw episodic trace archiving, and deterministic search.
- **Complete standalone + enterprise interoperability:** Ship OpenAPI 3.1.1 contract (`contracts/memvm-openapi-v0.1.json`), closed shared v1 event JSON Schema (`contracts/shared-event-v1.schema.json`), production PostgreSQL 17 and local SQLite 3.45+ migrations, FastAPI `/v1` service, leased background worker, CLI, and MCP stdio server.
- **Versioned constraint package export:** Export reviewed, digest-verified (and optionally HMAC-signed) `ConstraintPackage` artifacts for Epoch to pin locally (strictly tightening; never granting authority or relaxing mandatory constraints).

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
| **C. Layered Core (Selected)** | Hexagonal Python architecture: pure domain core (typed compiler, drift invalidator, scoped evaluator, `mem_pairs` + PAWL confidence sequences, trace archive) behind pluggable storage (`PostgreSQL`, `SQLite`) and transport adapters (`FastAPI /v1`, `Leased Worker`, `CLI`, `MCP stdio`). | Slightly more upfront boundary design between core, storage, and transport layers; delivers 100% of Enterprise Architecture gates (`M-01`, `M-02`, `P-01`, `P-02`) AND Day-1 local CLI/MCP/PAWL utility with zero rewrite. | **Selected** |

---

## 4. System Architecture

### 4.1 Hexagonal Package Layout

```text
memvm/
├── contracts/
│   ├── memvm-openapi-v0.1.json          # OpenAPI 3.1.1 spec (JSON, validated 1:1 against FastAPI)
│   └── shared-event-v1.schema.json      # Closed JSON Schema Draft 2020-12 for v1 events
├── db/
│   └── migrations/
│       ├── postgres/001_initial.sql     # Production PostgreSQL 17 DDL + locks/indexes
│       └── sqlite/001_initial.sql       # Local SQLite 3.45+ equivalent DDL
├── examples/
│   ├── canonical_ord7_drift.json        # ord-7 5,000 -> 8,000 threshold drift fixture
│   └── paired_cohort_sample.jsonl       # 100-pair illustrative cohort fixture (Arch p. 11)
├── src/memvm/
│   ├── __init__.py
│   ├── core/
│   │   ├── models.py                    # Strict Pydantic v2 domain models & enums
│   │   ├── errors.py                    # Typed domain exceptions & stable error codes
│   │   ├── canonical.py                 # Canonical JSON serialization & SHA-256 digests
│   │   ├── compiler.py                  # Restricted RuleInput compiler + ApplicabilityHeader
│   │   ├── scope.py                     # Strict contiguous scope resolver & monotonicity checks
│   │   ├── lifecycle.py                 # State machine, separation-of-duties & atomic drift rules
│   │   ├── evaluator.py                 # Integer minor-unit interpreter & selective drift probes
│   │   ├── guard_export.py              # Reviewed versioned ConstraintPackage exporter for Epoch
│   │   └── events.py                    # Closed v1 event validator, allowlists & builder
│   ├── evaluation/
│   │   ├── pairs.py                     # Fixed-cohort mem_pairs scoring, leakage guard & gate
│   │   ├── confidence.py                # Anytime-valid CS (Waudby-Smith–Ramdas + Howard)
│   │   ├── pawl.py                      # PAWL paired/IPW withholding watchdog & certificates
│   │   └── simulation.py                # Monte Carlo CS coverage & noisy-grader verification
│   ├── traces/
│   │   ├── store.py                     # Lossless raw episodic trace archive & query engine
│   │   └── telemetry.py                 # Compiled-rule vs. raw-trace cost/accuracy comparator
│   ├── storage/
│   │   ├── protocol.py                  # StorageRepository Protocol + Clock abstraction
│   │   ├── sqlite.py                    # SQLite 3.45+ adapter (BEGIN IMMEDIATE, migrations)
│   │   └── postgres.py                  # PostgreSQL 17 adapter (psycopg3, FOR UPDATE, SKIP LOCKED)
│   ├── auth/
│   │   └── principal.py                 # Principal, RBAC, HMAC-SHA256 JWT + opt-in local verifier
│   ├── observability/
│   │   └── metrics.py                   # Structured JSON logging, OTel context, safe-label metrics
│   ├── api/
│   │   ├── app.py                       # FastAPI application factory, exception handlers, middleware
│   │   └── routes_v1.py                 # Complete /v1 HTTP surface (core + audit/eval/export)
│   ├── worker/
│   │   └── evaluator_worker.py          # Leased background worker (30s lease, backoff, 10-try park)
│   ├── mcp/
│   │   └── server.py                    # MCP JSON-RPC 2.0 stdio server (startup-bound host identity)
│   └── cli/
│       └── main.py                      # Click CLI (serve, worker, source, rule, eval, watchdog, trace, mcp)
├── tests/                               # unittest + pytest compatible test suite
└── pyproject.toml
```

### 4.2 Canonical JSON & Digest Standard (`memvm.core.canonical`)
Used identically across `source_revisions.payload_digest`, `rule_versions.compiled_digest`, `rule_transitions.request_digest`, `event_inbox.canonical_digest`, and `ConstraintPackage.package_digest` (shared with Epoch):
- Deterministic JSON serialization: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`.
- Explicit `null` fields are preserved (never silently dropped).
- All timestamps normalized to UTC RFC3339 with trailing `Z` (`YYYY-MM-DDTHH:MM:SSZ`, including `.ffffffZ` only when `microsecond != 0`).
- Rejects `NaN`, `Infinity`, `-Infinity`, and non-JSON-primitive objects.
- Digest format: `"sha256:" + hashlib.sha256(canonical_bytes).hexdigest()`.

---

## 5. Exact Data Model & Database Schema

All tables are strictly tenant-scoped; every lookup and unique constraint includes `tenant_id`. All timestamps are stored as UTC (`TIMESTAMPTZ` in PostgreSQL; normalized RFC3339 UTC `TEXT` in SQLite). All monetary/quantity thresholds use 64-bit signed integers (`BIGINT` / `INTEGER`) representing minor units—floating-point amounts are forbidden.

### 5.1 Core Tables

1. **`source_pointers`** — Authoritative pointer per `(tenant_id, source_id)` (locked FIRST on every publish, promotion, and drift check to enforce global lock order and prevent deadlocks):
   - PK: `(tenant_id, source_id)`
   - Columns: `current_revision BIGINT NOT NULL CHECK (current_revision >= 1)`, `updated_at`, `updated_by`

2. **`source_revisions`** — Immutable clause revisions:
   - PK: `(tenant_id, source_id, revision)`
   - Columns: `threshold_minor BIGINT NOT NULL CHECK (threshold_minor >= 0)`, `valid_until TIMESTAMPTZ NOT NULL`, `metadata_json TEXT NOT NULL DEFAULT '{}'`, `payload_digest TEXT NOT NULL`, `created_by TEXT NOT NULL`, `created_at TIMESTAMPTZ NOT NULL`
   - Constraint: `revision >= 1`

3. **`rule_versions`** — Immutable compiled rule definitions + mutable lifecycle `state`:
   - PK: `(tenant_id, rule_id, version)`
   - Columns:
     - `source_id TEXT NOT NULL`, `source_revision BIGINT NOT NULL` (FK -> `source_revisions(tenant_id, source_id, revision)`)
     - `tool TEXT NOT NULL`, `currency TEXT NOT NULL`, `operator TEXT NOT NULL CHECK (operator IN ('GTE','GT','LTE','LT','EQ'))`, `action TEXT NOT NULL CHECK (action = 'SUGGEST_REVIEW')`
     - `scope_path TEXT NOT NULL DEFAULT 'base'`
     - `parent_rule_id TEXT NULL`, `parent_version BIGINT NULL` (CHECK: both NULL or both NOT NULL)
     - `applicability_json TEXT NOT NULL` (canonical `ApplicabilityHeader` including `source_digest`, `tool_schema_digest`, `preconditions`)
     - `compiled_json TEXT NOT NULL`, `compiled_digest TEXT NOT NULL`
     - `state TEXT NOT NULL CHECK (state IN ('SHADOW','ACTIVE','QUARANTINED','RETIRED'))`
     - `created_by TEXT NOT NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`
   - **Critical Partial Unique Index:**
     `CREATE UNIQUE INDEX uq_rule_versions_single_active ON rule_versions (tenant_id, rule_id) WHERE state = 'ACTIVE';`
   - Index for atomic drift invalidation:
     `CREATE INDEX idx_rule_versions_source_live ON rule_versions (tenant_id, source_id, state) WHERE state IN ('SHADOW', 'ACTIVE');`
   - Index for child inheritance cascade:
     `CREATE INDEX idx_rule_versions_parent ON rule_versions (tenant_id, parent_rule_id, parent_version) WHERE parent_rule_id IS NOT NULL;`
   - Index for scope resolution:
     `CREATE INDEX idx_rule_versions_active_lookup ON rule_versions (tenant_id, tool, currency, scope_path) WHERE state = 'ACTIVE';`

4. **`rule_transitions`** — Durable, append-only transition ledger (human reviewer transitions, atomic source-drift quarantines, expiry quarantines, and opt-in PAWL auto-retirements):
   - PK: `(tenant_id, rule_id, version, transition_id)`
   - Columns: `from_state TEXT NOT NULL`, `to_state TEXT NOT NULL`, `review_id TEXT NOT NULL`, `reviewer_id TEXT NOT NULL`, `reason TEXT NOT NULL DEFAULT ''`, `request_digest TEXT NOT NULL`, `created_at TIMESTAMPTZ NOT NULL`

5. **`event_inbox`** — Deduplicated normalized v1 event inbox:
   - PK: `(tenant_id, producer, event_id)`
   - Unique sequence constraint: `UNIQUE (tenant_id, producer, stream_id, seq)`
   - Columns: `v INT NOT NULL CHECK (v = 1)`, `stream_id TEXT NOT NULL`, `seq BIGINT NOT NULL CHECK (seq >= 1)`, `run_id TEXT NOT NULL`, `occurred_at TIMESTAMPTZ NOT NULL`, `event_type TEXT NOT NULL`, `trace_id TEXT NULL`, `data_json TEXT NOT NULL`, `canonical_digest TEXT NOT NULL`, `received_at TIMESTAMPTZ NOT NULL`

6. **`security_rejections`** — Sanitized rejection audit log (for `P-01`, `M-02`):
   - PK: `rejection_id TEXT`
   - Columns: `auth_tenant_id TEXT NOT NULL`, `auth_subject TEXT NOT NULL`, `reason_code TEXT NOT NULL`, `endpoint TEXT NOT NULL`, `occurred_at TIMESTAMPTZ NOT NULL`, `sanitized_context_json TEXT NOT NULL` (strictly allowlisted non-secret keys only; never stores raw payloads, credentials, or foreign-tenant details)

7. **`eval_cohorts`** & **`mem_pairs`** — Fixed-cohort paired evaluation:
   - `eval_cohorts`: PK `(tenant_id, cohort_id)`, columns `rule_id`, `candidate_version`, `use_case`, `model_revision`, `tool_set_json`, `source_id`, `source_revision`, `target_population`, `sample_count INT`, `decision_threshold DOUBLE PRECISION`, `min_pairs INT`, `status TEXT CHECK (status IN ('FROZEN','RUNNING','COMPLETED','FAILED'))`, `summary_json TEXT NULL`, `created_by`, `created_at`, `updated_at`.
   - `mem_pairs`: PK `(tenant_id, cohort_id, pair_id)`, columns `case_id TEXT NOT NULL`, `split TEXT NOT NULL CHECK (split IN ('TRAIN','EVAL','HOLDOUT'))`, `split_group TEXT NOT NULL`, `branch_order TEXT NOT NULL CHECK (branch_order IN ('WITH_FIRST','WITHOUT_FIRST'))`, `inputs_equivalent BOOLEAN NOT NULL`, `with_advice_correct BOOLEAN NULL`, `without_advice_correct BOOLEAN NULL`, `critical_regression BOOLEAN NOT NULL DEFAULT FALSE`, `exclusion_reason TEXT NULL`, `extra_reviews INT NOT NULL DEFAULT 0`, `cost_delta_minor BIGINT NOT NULL DEFAULT 0`, `latency_delta_ms INT NOT NULL DEFAULT 0`, `oracle_type TEXT NOT NULL CHECK (oracle_type IN ('FIXED_EXPECTED','VERIFIED_STATE','REVIEWED_LABEL'))`, `recorded_at TIMESTAMPTZ NOT NULL`.

8. **`pawl_trials`** & **`pawl_certificates`** — Anytime-valid paired withholding watchdog:
   - `pawl_trials`: PK `(tenant_id, subject_kind, subject_id, trial_id)` (`subject_kind IN ('RULE','SKILL')`), columns:
     - `mode TEXT NOT NULL CHECK (mode IN ('PAIRED','IPW_WITHHOLDING'))`
     - `eligible BOOLEAN NOT NULL DEFAULT TRUE`
     - `withholding_prob DOUBLE PRECISION NOT NULL DEFAULT 0.0`
     - `withheld BOOLEAN NOT NULL DEFAULT FALSE`
     - `experiment_authorized BOOLEAN NOT NULL DEFAULT FALSE`
     - `reward DOUBLE PRECISION NOT NULL CHECK (reward >= 0.0 AND reward <= 1.0)` (in `PAIRED` mode: `with_advice` reward; in `IPW_WITHHOLDING` mode: observed arm reward)
     - `baseline_score DOUBLE PRECISION NOT NULL CHECK (baseline_score >= 0.0 AND baseline_score <= 1.0)` (in `PAIRED` mode: `without_advice` reward; in `IPW_WITHHOLDING` mode: predictable pre-action baseline $b_t$)
     - `critical_regression BOOLEAN NOT NULL DEFAULT FALSE`
     - `outcome_delay_s DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (outcome_delay_s >= 0.0)`
     - `recorded_at TIMESTAMPTZ NOT NULL`
     - `outcome_matured_at TIMESTAMPTZ NOT NULL` (`recorded_at + outcome_delay_s`)
   - `pawl_certificates`: PK `(tenant_id, certificate_id)`, columns `subject_kind`, `subject_id`, `decision TEXT CHECK (decision IN ('PROBATION','CERTIFIED_PROMOTE','CERTIFIED_RETIRE'))`, `sample_count INT`, `pending_count INT`, `ineligible_count INT`, `critical_regressions INT`, `mean_lift DOUBLE PRECISION`, `lcb DOUBLE PRECISION`, `ucb DOUBLE PRECISION`, `alpha DOUBLE PRECISION`, `method TEXT CHECK (method IN ('WSR_EB','HOWARD_EB'))`, `retirement_recommended BOOLEAN NOT NULL DEFAULT FALSE`, `issued_at TIMESTAMPTZ NOT NULL`.

9. **`raw_traces`** — Lossless episodic trace archive (allowlisted structured fields only; no raw prompts/credentials):
   - PK: `(tenant_id, trace_record_id)`
   - Columns: `run_id`, `workflow`, `tool`, `input_shape_json`, `source_refs_json`, `observation_json`, `result_status`, `independent_success BOOLEAN NULL`, `cost_minor BIGINT NOT NULL DEFAULT 0`, `latency_ms INT NOT NULL DEFAULT 0`, `used_compiled_rule BOOLEAN NOT NULL DEFAULT FALSE`, `occurred_at TIMESTAMPTZ NOT NULL`.

10. **`worker_jobs`** — Leased background job queue (`FOR UPDATE SKIP LOCKED`):
    - PK: `job_id TEXT`
    - Columns: `tenant_id TEXT NOT NULL`, `job_type TEXT NOT NULL CHECK (job_type IN ('EVAL_COHORT','PAWL_CHECK','DRIFT_PROBE'))`, `payload_json TEXT NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('PENDING','LEASED','COMPLETED','PARKED','REJECTED'))`, `attempts INT NOT NULL DEFAULT 0`, `max_attempts INT NOT NULL DEFAULT 10`, `lease_token TEXT NULL`, `lease_expires_at TIMESTAMPTZ NULL`, `available_at TIMESTAMPTZ NOT NULL`, `last_error TEXT NULL`, `result_json TEXT NULL`, `created_at TIMESTAMPTZ NOT NULL`, `updated_at TIMESTAMPTZ NOT NULL`.

---

## 6. Exact API, Auth & Protocol Contracts

### 6.1 Authentication, Roles & Cross-Tenant Rules (`memvm.auth.principal`)
- Every `/v1` endpoint requires an authenticated `Principal(tenant_id, subject, roles, producer)`.
- **Pluggable `AuthVerifier`:**
  1. **Signed HMAC-SHA256 JWT Bearer verifier (default):** Validates `iss`, `aud`, `exp`, `sub`, `tenant_id`, `roles` (list of strings), and optional `producer`.
  2. **Explicit opt-in local/test header verifier:** Disabled by default; enabled only via explicit configuration for local test harnesses (`X-Auth-Tenant`, `X-Auth-Subject`, `X-Auth-Roles`, `X-Auth-Producer`).
- **Roles:**
  - `publisher`: `PUT /v1/sources/{source_id}`, `PUT /v1/rules/{rule_id}/versions/{version}`
  - `reviewer`: `PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}`, `POST /v1/cohorts`, `POST /v1/cohorts/{cohort_id}/pairs`, `POST /v1/cohorts/{cohort_id}/finalize`, `POST /v1/pawl/trials`, `POST /v1/jobs/drift-probe`
  - `host`: `POST /v1/evaluations`, `GET /v1/sources/{source_id}`, `GET /v1/rules/{rule_id}/versions/{version}`, `GET /v1/rules/{rule_id}/versions/{version}/constraint-package`
  - `event_producer`: `POST /v1/events` (bound to `principal.producer` + event-type allowlist)
  - `auditor`: read-only access within `principal.tenant_id` to `GET /v1/sources/{source_id}`, `GET /v1/rules/{rule_id}/versions/{version}`, `GET /v1/rules/{rule_id}/versions/{version}/constraint-package`, `GET /v1/cohorts/{cohort_id}`, `GET /v1/pawl/certificates/{subject_kind}/{subject_id}`, `GET /v1/security/rejections`.
- **Cross-Tenant Isolation (`P-01`):**
  - All storage read/evaluation queries filter strictly by `WHERE tenant_id = :principal_tenant_id`. MemVM NEVER runs cross-tenant existence queries on `GET` or `POST /v1/evaluations` (preventing disclosure and timing side channels); foreign reads naturally return `404` (or `NO_ACTIVE`).
  - Explicit tenant mismatch triggers `403 TENANT_MISMATCH` + a sanitized row in `security_rejections` whenever:
    1. Optional request header `X-Tenant-Id` is sent and differs from `principal.tenant_id`.
    2. `POST /v1/events` body `tenant_id` differs from `principal.tenant_id`.
    3. `scope_path` includes `/tenant:<t>` where `<t> != principal.tenant_id`.
  - Explicit `producer` or disallowed `event_type` mismatch on `POST /v1/events`, self-approval on transitions, unauthorized withholding on PAWL trials, and executable-field rule submissions also persist sanitized `security_rejections` records.

### 6.2 Complete HTTP Surface under `/v1` (Included 1:1 in `contracts/memvm-openapi-v0.1.json`)

All error responses use one uniform JSON envelope:
```json
{
  "error": {
    "code": "STALE_SOURCE",
    "message": "Source revision 1 is superseded by revision 2"
  }
}
```

#### Core Architecture PDF Endpoints
1. **`PUT /v1/sources/{source_id}`** (Role: `publisher`)
   - Request (`extra="forbid"`): `revision` (strict `int >= 1`), `threshold_minor` (strict `int >= 0`), `valid_until` (UTC RFC3339), optional `metadata` (strict `SourceMetadata` with `extra="forbid"`, allowlisted keys ONLY: `currency` (`^[A-Z]{3}$`), `clause_ref`, `policy_id`, `jurisdiction`, `owner`, `description`, `effective_from` (UTC RFC3339) — bounded strings max 256 chars rejecting script/URL/path/shell patterns).
   - Transaction lock order & atomicity:
     1. Lock `source_pointers` for `(tenant_id, source_id)` (or insert on first revision).
     2. Same `(tenant_id, source_id, revision)` with identical canonical digest -> return `200` idempotently (`quarantined_rules: []`). Different digest -> `409 REVISION_PAYLOAD_MISMATCH`.
     3. New revision with `revision <= current_revision` -> `409 NON_MONOTONIC_REVISION`.
     4. Insert immutable `source_revisions`, advance `source_pointers.current_revision = revision`.
     5. Lock and quarantine all `rule_versions` for `(tenant_id, source_id)` in `SHADOW` or `ACTIVE` referencing `source_revision < revision`, PLUS recursively quarantine any `SHADOW`/`ACTIVE` child rules whose `(parent_rule_id, parent_version)` points to a newly quarantined rule, recording durable `rule_transitions` rows (`transition_id = f"drift-rev-{revision}-{rule_id}-v{version}"`, `review_id = f"source-rev-{revision}"`, `reviewer_id = principal.subject`, `reason = "SOURCE_REVISION_SUPERSEDED"` / `"PARENT_RULE_QUARANTINED"`) in the SAME commit.
     6. Unrelated sibling rules bound to other `source_id`s with no parent link are NEVER touched.
   - Returns `201` (new revision) or `200` (idempotent replay) with revision record, `payload_digest`, and `quarantined_rules`.

2. **`GET /v1/sources/{source_id}`** (Roles: `publisher | reviewer | host | auditor`)
   - Returns `200` with `current_revision` and latest revision record, or `404 SOURCE_NOT_FOUND`.

3. **`PUT /v1/rules/{rule_id}/versions/{version}`** (Role: `publisher`)
   - Path `version`: strict `int >= 1`.
   - Request (`RuleInput`, strict `extra="forbid"`):
     - `source_id: str`
     - `source_revision: int` (`>= 1`)
     - `tool: str` (`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
     - `currency: str` (`^[A-Z]{3}$`)
     - `operator: Literal["GTE", "GT", "LTE", "LT", "EQ"]`
     - `action: Literal["SUGGEST_REVIEW"]`
     - `scope_path: str = "base"` (strict contiguous hierarchy: `^base(/tool:[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+(/workflow:[a-zA-Z0-9._-]+(/tenant:[a-zA-Z0-9._-]+)?)?)?$`)
     - `parent_rule_id: str | None = None`, `parent_version: int | None = None` (both set or both `None`)
     - `tool_schema_digest: str | None = None` (`^sha256:[0-9a-f]{64}$` if provided)
     - `preconditions: list[PreconditionClause] = []` (max 8 items; each `{field, operator, value}` with `field` matching `^[a-z][a-z0-9_]{0,63}$`, `operator` in `{"EQ","NEQ","GTE","GT","LTE","LT","IN"}`, primitive `str | int | bool` or bounded list of <=16 primitives for `IN`; strings max 128 chars, rejecting URLs, shell metacharacters, filesystem paths, and code tokens).
   - Validations:
     - Any unknown/executable field (`script`, `code`, `eval`, `exec`, `expr`, `lambda`, `command`, `url`, `path`, etc.), unknown operator, or disallowed action -> `422 INVALID_RULE_INPUT` (+ sanitized `security_rejections` row on executable/disallowed-action attempts).
     - Scope consistency: if `scope_path` contains `/tool:<t>`, `<t>` MUST equal `tool`; if it contains `/tenant:<tn>`, `<tn>` MUST equal `principal.tenant_id` (else `403 TENANT_MISMATCH` + rejection log).
     - Source resolution: `(tenant_id, source_id, source_revision)` must exist (`404 SOURCE_NOT_FOUND`), match `current_revision` (`409 STALE_SOURCE`), and have `valid_until > now` (`422 EXPIRED_SOURCE`).
     - Parent inheritance validation (when `parent_rule_id` is set): parent must exist in tenant (`404 PARENT_RULE_NOT_FOUND`), be `SHADOW` or `ACTIVE` (not `QUARANTINED`/`RETIRED`, else `409 PARENT_RULE_UNAVAILABLE`), have `parent.scope_path` as a strict proper prefix of `child.scope_path`, and satisfy monotonic constraint tightening (Section 8.1).
     - Idempotency: existing `(tenant_id, rule_id, version)` with identical canonical digest returns `200`; changed payload returns `409 VERSION_PAYLOAD_MISMATCH`.
   - Compiles immutable `ApplicabilityHeader` and inserts rule in `SHADOW` state (`201`).

4. **`GET /v1/rules/{rule_id}/versions/{version}`** (Roles: `publisher | reviewer | host | auditor`)
   - Returns `200` with immutable compiled rule, `applicability_header`, `state`, `created_by`, and ordered `transitions`, or `404 RULE_NOT_FOUND`.

5. **`PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}`** (Role: `reviewer`)
   - Request (`extra="forbid"`): `expected_state`, `target_state`, `review_id`, `reason: str = ""`.
   - State machine: `SHADOW -> ACTIVE|QUARANTINED|RETIRED`, `ACTIVE -> QUARANTINED|RETIRED`, `QUARANTINED -> RETIRED`, `RETIRED -> none`.
   - Enforced atomically:
     1. Idempotency by `(tenant_id, rule_id, version, transition_id)`: same canonical digest -> `200`; changed digest -> `409 TRANSITION_KEY_REUSE`.
     2. Separation of duties: `principal.subject == rule_version.created_by` -> `403 SELF_APPROVAL_FORBIDDEN` (+ `security_rejections` row).
     3. Lock `source_pointers` first (when `target_state == ACTIVE`), then lock `rule_versions`.
     4. Check `state == expected_state` (`409 STATE_CONFLICT`) and valid edge (`409 INVALID_TRANSITION`).
     5. When `target_state == ACTIVE`:
        - Source still current and unexpired (`409 STALE_SOURCE`).
        - No other `ACTIVE` version for `(tenant_id, rule_id)` (`409 ACTIVE_VERSION_EXISTS`, backed by partial unique index).
        - If parent rule specified, parent must still be `ACTIVE` and monotonic check must hold (`409 PARENT_RULE_UNAVAILABLE`).
        - No `COMPLETED` cohort for `(tenant_id, rule_id, version)` has `critical_regressions > 0` (`409 CRITICAL_REGRESSION_BLOCKED`).
        - No `CERTIFIED_RETIRE` PAWL certificate exists for `(tenant_id, 'RULE', f"{rule_id}:v{version}")` (`409 CERTIFIED_RETIREMENT_OVERRIDE`).
     6. Update state and append `rule_transitions`. Commit. Return `200`.

6. **`POST /v1/evaluations`** (Role: `host`) — **Strictly Read-Only, Single Snapshot, No Cache**
   - Request (`extra="forbid"`):
     - `rule_id: str | None = None` (direct lookup if provided; hierarchical scope lookup if omitted)
     - `tool: str`
     - `currency: str`
     - `amount_minor: int` (strict `int`, rejects `bool` and `float`)
     - `scope_path: str = "base"` (validated contiguous hierarchy; if `/tenant:<t>` present, must match `principal.tenant_id` else `403 TENANT_MISMATCH`)
     - `tool_schema_digest: str | None = None`
     - `observation: dict[str, str | int | bool] = {}`
     - `belief_entropy: float | None = None` (finite non-negative float if supplied)
   - Execution in ONE read-only DB snapshot (`REPEATABLE READ` in Postgres; single read transaction in SQLite):
     1. **Direct mode (`rule_id` provided):** Fetch `ACTIVE` version for `(tenant_id, rule_id)` joined with `source_pointers` & `source_revisions`. If absent or `tool`/`currency` differs -> `NO_ADVICE` / `NO_ACTIVE`.
     2. **Scoped mode (`rule_id` omitted):** Fetch all `ACTIVE` rules for `(tenant_id, tool, currency)` whose `scope_path` is a prefix of the requested `scope_path`. If none -> `NO_ADVICE` / `NO_ACTIVE`. Select rules at the **maximum matching specificity** (strict shadowing—never fall back to a coarser parent scope if a rule exists at a higher matching specificity!).
        - Among rules at that maximum specificity, filter by `ApplicabilityHeader.preconditions` against `observation`.
        - If 0 satisfy preconditions -> `NO_ADVICE` / `PRECONDITION_UNMET`.
        - If >=2 satisfy preconditions -> `NO_ADVICE` / `AMBIGUOUS_SCOPE`.
        - If 1 satisfies preconditions -> proceed with that rule.
     3. **Freshness check (Zero Stale Advice):** If `rule.source_revision != pointer.current_revision` OR `now >= source_revision.valid_until` -> `NO_ADVICE` / `STALE`, `drift_probe_triggered: true`.
     4. **Schema digest check:** If `rule.applicability.tool_schema_digest` is set and `request.tool_schema_digest != rule.applicability.tool_schema_digest` -> `NO_ADVICE` / `SCHEMA_MISMATCH`, `drift_probe_triggered: true`.
     5. **Direct mode precondition check:** If `rule_id` was provided and any precondition fails against `observation` -> `NO_ADVICE` / `PRECONDITION_UNMET`.
     6. **Integer minor-unit predicate evaluation:** Evaluate `operator(amount_minor, source_revision.threshold_minor)`.
        - True -> `decision: "SUGGEST_REVIEW"`, `reason: "MATCH"`.
        - False -> `decision: "NO_ADVICE"`, `reason: "BELOW"`.
     7. **Selective drift probe flag:** `drift_probe_triggered = True` strictly when stale, schema-mismatched, or `belief_entropy is not None and belief_entropy > entropy_threshold` (default `1.5`).

7. **`POST /v1/events`** (Role: `event_producer`)
   - Validates against closed `contracts/shared-event-v1.schema.json` (`v=1`, `tenant_id`, `producer`, `stream_id`, `seq>=1`, `event_id`, `run_id`, `occurred_at`, `type`, `data`, optional `trace_id`, `additionalProperties: false`).
   - Auth checks (`P-01`): `tenant_id == principal.tenant_id`, `producer == principal.producer`, `type` in producer's allowlist (`epoch`: `operation.reserved|operation.conflict|operation.rejected`; `case_adapter`: `case.started|tool.observed|effect.recorded|case.decided`; `memvm`: `rule.evaluated|rule.transitioned|pawl.certified`) -> mismatch logs sanitized `security_rejections` row and returns `403`.
   - Data safety check: recursively rejects disallowed secret/prompt keys (`prompt`, `raw_reasoning`, `api_key`, `password`, `token`, `secret`, `authorization`) -> `422 DISALLOWED_DATA_FIELD`.
   - Commit-before-acknowledge transaction:
     - Existing `(tenant_id, producer, event_id)` with same canonical digest -> `200 {"status": "DUPLICATE", "event_id": ...}` (no duplicate `raw_traces` write).
     - Existing `(tenant_id, producer, event_id)` with different digest -> `409 EVENT_KEY_COLLISION`.
     - Existing `(tenant_id, producer, stream_id, seq)` with different `event_id` -> `409 SEQUENCE_CONFLICT`.
     - New event: commit `event_inbox` row AND (deterministically for `tool.observed`, `case.decided`, `operation.reserved`, `operation.conflict`, `operation.rejected`) append the allowlisted projection into `raw_traces` in the same commit -> return `202 {"status": "ACCEPTED", "event_id": ...}`.

#### Operational, Evaluation, Audit & Export Endpoints under `/v1`
8. **`GET /v1/rules/{rule_id}/versions/{version}/constraint-package`** (Roles: `host | auditor | reviewer`) — Exports reviewed `ACTIVE` rule as a `ConstraintPackage` JSON artifact for Epoch (Section 8.2).
9. **`POST /v1/cohorts`** (Role: `reviewer`) — Creates a frozen `eval_cohorts` record.
10. **`POST /v1/cohorts/{cohort_id}/pairs`** (Role: `reviewer`) — Appends one or more `mem_pairs` records to a cohort.
11. **`POST /v1/cohorts/{cohort_id}/finalize`** (Role: `reviewer`) — Enqueues an `EVAL_COHORT` worker job (`202` with `job_id`).
12. **`GET /v1/cohorts/{cohort_id}`** (Roles: `reviewer | auditor`) — Reads cohort status and scored paired summary.
13. **`POST /v1/pawl/trials`** (Role: `reviewer`) — Records a PAWL trial (`PAIRED` or `IPW_WITHHOLDING`), enforcing `403 UNAUTHORIZED_WITHHOLDING` if `withheld=True` without `experiment_authorized=True` or invalid `withholding_prob`, and optionally enqueues `PAWL_CHECK`.
14. **`GET /v1/pawl/certificates/{subject_kind}/{subject_id}`** (Roles: `reviewer | auditor | host`) — Reads the latest PAWL certificate and history for a rule or skill.
15. **`POST /v1/jobs/drift-probe`** (Role: `reviewer`) — Enqueues a `DRIFT_PROBE` worker job (`202` with `job_id`).
16. **`GET /v1/security/rejections`** (Role: `auditor`) — Lists sanitized rejection audit records for `principal.tenant_id`.
17. **`GET /healthz`** & **`GET /metrics`** — Unauthenticated liveness check and Prometheus-text safe-label metrics endpoint.

---

## 7. Evaluation, PAWL Watchdog & Raw-Trace Subsystems

### 7.1 Fixed-Cohort Paired Evaluation (`memvm.evaluation.pairs`)
- **Leakage Guard:** Inspects all rows in the cohort (plus any other cohorts for the same `(tenant_id, rule_id, version)`). If any `split_group` appears across more than one distinct `split` (`TRAIN`, `EVAL`, `HOLDOUT`), cohort evaluation fails with `SPLIT_LEAKAGE_DETECTED`.
- **Scoring (`EVAL` and `HOLDOUT` rows):**
  - Any pair with `inputs_equivalent == False` is excluded (`INPUT_MISMATCH`).
  - Any pair missing `with_advice_correct` or `without_advice_correct` is excluded (`MISSING_WITH_OUTCOME`, `MISSING_WITHOUT_OUTCOME`, `MISSING_BOTH_OUTCOMES`).
  - **Safety invariant:** `critical_regressions` counts ALL `EVAL`/`HOLDOUT` pairs with `critical_regression == True`, **even if the pair was otherwise excluded**!
  - On valid pairs: computes `both_correct`, `helped` (`with=1, without=0`), `harmed` (`with=0, without=1`), `neither_correct`, `paired_difference = (helped - harmed) / valid_pairs`, `extra_reviews_total`, `mean_cost_delta_minor`, `mean_latency_delta_ms`.
- **Recommendation:**
  - `BLOCKED_REGRESSION` if `critical_regressions > 0` (hard promotion block in `lifecycle.py`)
  - `UNDERPOWERED_SHADOW` if `valid_pairs < min_pairs` (advisory; human reviewer decides in pilot)
  - `RECOMMEND_PROMOTE` if `paired_difference >= decision_threshold` and `critical_regressions == 0`
  - `KEEP_SHADOW` otherwise

### 7.2 PAWL Anytime-Valid Confidence Sequences (`memvm.evaluation.confidence` & `pawl`)
- **Filtration & Delayed Outcomes:** Only trials with `eligible == True` and `outcome_matured_at <= now` enter the martingale filtration, ordered deterministically by `(outcome_matured_at, trial_id)`. Unmatured delayed trials are reported in `pending_count`; ineligible trials in `ineligible_count`.
- **Exact Bounded Residual Mapping to $X_t \in [0, 1]$:**
  - **`PAIRED` mode:** `withholding_prob == 0.0`, `withheld == False`. Direct lift $d_t = \text{reward}_t - \text{baseline\_score}_t \in [-1, 1]$, scale bound $B = 1.0$, $X_t = \frac{d_t + 1}{2} \in [0, 1]$.
  - **`IPW_WITHHOLDING` mode:** Requires `experiment_authorized == True` (else `403 UNAUTHORIZED_WITHHOLDING`) and `q_min <= withholding_prob <= 1 - q_min` (default `q_min = 0.10`, else `422 INVALID_WITHHOLDING_PROB`). Let $W_t = 1$ if `withheld` else $0$, $q_t = \text{withholding\_prob}$, $R_t = \text{reward}_t \in [0, 1]$, predictable $b_t = \text{baseline\_score}_t \in [0, 1]$.
    $$\hat{d}_t = \left(\frac{1 - W_t}{1 - q_t} - \frac{W_t}{q_t}\right)(R_t - b_t)$$
    With fixed experiment constant $B = 1 / q_{\min}$ (e.g., $B = 10.0$ for $q_{\min} = 0.10$), $|\hat{d}_t| \le B$ deterministically, so:
    $$X_t = \frac{\hat{d}_t + B}{2B} \in [0, 1]$$
    Because $B$ is a constant independent of $(W_t, R_t)$, $\mathbb{E}[X_t \mid \mathcal{F}_{t-1}] = \frac{\Delta_t + B}{2B}$ is an exact bounded martingale, and any valid $[0, 1]$-CS $[L_t, U_t]$ rescales linearly to an exact anytime-valid CS $[\text{LCB}_t, \text{UCB}_t] = [2BL_t - B, 2BU_t - B]$ on the true lift $\Delta$.
- **Implemented Confidence Sequences (Pure stdlib `math`):**
  1. **Waudby-Smith–Ramdas Predictable Plug-in Empirical-Bernstein (`WSR_EB`, Authoritative):**
     - Predictable running mean $\hat{\mu}_{t-1} = \frac{1/2 + \sum_{i=1}^{t-1} X_i}{t}$ and predictable variance $\hat{\sigma}_{t-1}^2 = \frac{1/4 + \sum_{i=1}^{t-1} (X_i - \hat{\mu}_i)^2}{t}$.
     - Adaptive weights $\lambda_t = \min\left(c, \sqrt{\frac{2 \ln(2/\alpha)}{\hat{\sigma}_{t-1}^2 t \ln(1 + t)}}\right)$ with $c = 0.5$ and $\psi_E(\lambda) = -\ln(1 - \lambda) - \lambda$.
     - Running intersection $[L_t, U_t]$ over $1..t$ guaranteeing $\mathbb{P}(\exists t \ge 1 : \mu \notin [L_t, U_t]) \le \alpha$.
  2. **Howard et al. Conjugate-Mixture / Stitched Empirical-Bernstein (`HOWARD_EB`, Cross-Check):**
     - Closed-form stitched boundary using intrinsic time $V_t = \sum_{i=1}^t (X_i - \hat{\mu}_{i-1})^2$ for cross-verification in CLI and simulations.
- **Certificate Decision Rules (Defaults: `alpha=0.05`, `min_samples=20`, `retire_threshold=0.0`, `promote_threshold=0.0`):**
  - If `sample_count >= min_samples` and `ucb < retire_threshold` -> `CERTIFIED_RETIRE` (`retirement_recommended=True`).
  - Else if `sample_count >= min_samples` and `lcb > promote_threshold` and `critical_regressions == 0` -> `CERTIFIED_PROMOTE`.
  - Else -> `PROBATION`.
  - `CERTIFIED_RETIRE` strictly overrides admission (`SHADOW -> ACTIVE` always rejected with `409 CERTIFIED_RETIREMENT_OVERRIDE`).
- **Local Skill Watchdog Flagging Format (`.claude/skills/` and OpenClaw):**
  - **Safe default (non-destructive):** `memvm watchdog audit --skills-dir <dir>` NEVER mutates user skill files in place. On `CERTIFIED_RETIRE`, it writes a sidecar certificate `<skills-dir>/.memvm/retirements/<skill_id>.retirement.json` and updates `<skills-dir>/.memvm/status.json`.
  - **Explicit opt-in (`--apply-frontmatter`):** Only when explicitly requested, adds `memvm_status: retired` and `memvm_certificate_id: <id>` to the YAML frontmatter of the matching `SKILL.md` (after saving a `.bak` backup).

### 7.3 Raw-Trace Archival & Event Mapping (`memvm.traces`)
- Deterministically populated on `POST /v1/events` for newly `ACCEPTED` events of types `tool.observed`, `case.decided`, `operation.reserved`, `operation.conflict`, `operation.rejected` (never on `DUPLICATE`):
  - `trace_record_id = f"evt:{event.producer}:{event.event_id}"`
  - `run_id = event.run_id`
  - `workflow = str(event.data.get("workflow", "default"))`
  - `tool = str(event.data.get("tool", event.type))`
  - `input_shape_json = canonical_json({k: type(v).__name__ for k, v in event.data.items()})`
  - `source_refs_json = canonical_json(event.data.get("source_refs", []))`
  - `observation_json = canonical_json(event.data)`
  - `result_status = str(event.data.get("result_status") or event.data.get("status") or "OBSERVED")`
  - `independent_success = event.data.get("independent_success")` (strict `bool | None`)
  - `cost_minor = int(event.data.get("cost_minor", 0))`
  - `latency_ms = int(event.data.get("latency_ms", 0))`
  - `used_compiled_rule = bool(event.data.get("used_compiled_rule", False))`
- Also ingestible directly via CLI `memvm trace ingest <traces.jsonl>`, searchable via deterministic filters, and summarized by `memvm trace telemetry` comparing compiled-rule vs. raw-trace-search accuracy, cost, and latency.

---

## 8. Scoped Inheritance & Constraint Package Export

### 8.1 Monotonic Scoped Inheritance (`memvm.core.scope`)
- Strict contiguous 4-tier hierarchy: `base` (rank 1) -> `base/tool:<tool>` (rank 2) -> `base/tool:<tool>/workflow:<wf>` (rank 3) -> `base/tool:<tool>/workflow:<wf>/tenant:<tn>` (rank 4).
- When a child rule declares `(parent_rule_id, parent_version)`:
  - `parent.scope_path` MUST be a strict proper prefix of `child.scope_path`.
  - `child.tool == parent.tool`, `child.currency == parent.currency`, `child.operator == parent.operator`, `child.action == "SUGGEST_REVIEW"`.
  - `set(child.preconditions) <= set(parent.preconditions)` (a child may NOT add extra preconditions that suppress `SUGGEST_REVIEW` on cases where the parent would flag a review).
  - Threshold tightening (using resolved source thresholds at compile/promote time):
    - `GTE`, `GT`: `child_threshold <= parent_threshold`
    - `LTE`, `LT`: `child_threshold >= parent_threshold`
    - `EQ`: `child_threshold == parent_threshold`

### 8.2 Reviewed `ConstraintPackage` Export for Epoch (`memvm.core.guard_export`)
- Exports ONLY an `ACTIVE` rule whose source revision equals `current_revision` and has `valid_until > now`, referencing its promoting `rule_transitions` record (`review_id`, `reviewer_id`).
- Payload includes:
  `package_version: "1"`, `tenant_id`, `rule_id`, `rule_version`, `source_id`, `source_revision`, `source_digest`, `valid_until`, `tool`, `currency`, `operator`, `threshold_minor`, `scope_path`, `tool_schema_digest`, `preconditions`, `mode: "TIGHTEN_ONLY"`, `review_id`, `reviewer_id`, `exported_at`, `package_digest` (unkeyed canonical `"sha256:..."`), and optional `signature: {"alg": "HS256", "key_id": "...", "value": "..."}` when `MEMVM_GUARD_SIGNING_KEY` is configured.
- Includes a standalone `verify_constraint_package(pkg, signing_key=None)` verifier so Epoch/tests verify integrity and authenticity symmetrically.

---

## 9. Worker Protocol, CLI, MCP Server & Observability

### 9.1 Leased Worker (`memvm.worker.evaluator_worker`)
- **Leasing:** `FOR UPDATE SKIP LOCKED` in PostgreSQL (`BEGIN IMMEDIATE` in SQLite); 30s default lease (`lease_token` UUID4, `lease_expires_at = now + 30s`, `attempts += 1`, `status = 'LEASED'`), committed before executing work outside the DB lock.
- **Completion & Failure:**
  - Completion updates ONLY `WHERE job_id = :id AND lease_token = :token` (stale workers after lease expiry cannot overwrite).
  - Expired leases (`status = 'LEASED' AND lease_expires_at <= now`) are reclaimed cleanly.
  - Transient errors retry with capped exponential backoff + jitter (`min(300, 2**attempts) + jitter`) up to `max_attempts = 10`, then transition to `PARKED` retaining `last_error`.
  - Validation/schema/leakage errors transition immediately to `REJECTED` without retry.
- **Job Types, Payloads & Handlers:**
  1. `EVAL_COHORT`: `{"cohort_id": "..."}` — enqueued by `POST /v1/cohorts/{cohort_id}/finalize` or CLI. Runs leakage check + paired scoring on `mem_pairs`, updates `eval_cohorts.status` and `summary_json`.
  2. `PAWL_CHECK`: `{"subject_kind": "RULE"|"SKILL", "subject_id": "...", "alpha": 0.05, "min_samples": 20}` — enqueued by `POST /v1/pawl/trials` (optional) or CLI. Runs WSR-EB CS over matured eligible trials and persists a `pawl_certificates` row. On `CERTIFIED_RETIRE` for an `ACTIVE` rule: default (`auto_retire_active=False`) records `retirement_recommended=True` without mutating the `ACTIVE` rule; opt-in (`auto_retire_active=True`) atomically quarantines the `ACTIVE` rule with a durable `rule_transitions` row (`reviewer_id="system:pawl-watchdog"`, `reason="PAWL_CERTIFIED_RETIREMENT"`).
  3. `DRIFT_PROBE`: `{"source_id": "..." | null}` — enqueued by `POST /v1/jobs/drift-probe` or CLI/cron. Scans active/shadow rules whose linked source revision has `valid_until <= now`, atomically quarantines them with durable `rule_transitions` rows (`reviewer_id="system:drift-probe"`, `reason="SOURCE_EXPIRED"`), and records probe counts in `result_json`.

### 9.2 CLI & MCP Stdio Server
- **CLI (`memvm` via `click`):** `serve`, `worker`, `source put|get`, `rule compile|transition|eval|export-guard`, `eval run`, `watchdog audit|status|simulate`, `trace ingest|search|telemetry`, `mcp`. All read/eval/watchdog commands support `--json`.
- **MCP Server (`memvm.mcp.server`, JSON-RPC 2.0 over stdio):**
  - Host binds `tenant_id` and `subject` once at process startup via `--tenant` / `--subject` (or `MEMVM_TENANT_ID` / `MEMVM_SUBJECT`); refuses to start without explicit identity and NEVER reads identity from model-authored tool `arguments`.
  - Tools advertised via `tools/list`: `memvm.evaluate`, `memvm.trace_search`, `memvm.watchdog_status`, `memvm.source_get`.
  - Returns structured JSON results; domain/validation errors return `isError: true` preserving typed error codes.

### 9.3 Observability & Performance Targets
- Pilot target: warm rule evaluation `p95 < 25 ms`, zero stale suggestions.
- Prometheus `/metrics` counters/histograms: `memvm_evaluations_total{decision,reason}`, `memvm_evaluation_duration_ms`, `memvm_source_age_seconds`, `memvm_shadow_regressions_total`, `memvm_advisory_timeouts_total`, `memvm_worker_jobs_total{job_type,status}`.
- **Strict invariant:** Never put `tenant_id`, `order_id`, or `operation_id` in metric labels.
- Optional `trace_id` propagated through OpenTelemetry spans and structured JSON logs; never used for auth or idempotency.

---

## 10. Acceptance Gates & Release Criteria

Every gate MUST have automated tests in `tests/` runnable via both `python3 -m unittest` and `pytest`:

| Gate | Scenario | Required Pass Condition |
|---|---|---|
| **M-01** | Active `large-amount` rev 1 (`5000`): eval `4999` (`BELOW`), `5000` (`MATCH`); advance clock to `valid_until` -> `STALE`/`NO_ADVICE`; publish rev 2 (`8000`) while unrelated sibling rule stays active; compile rev 2, promote after separate review, eval `7000` (`BELOW`) and `8000` (`MATCH`). | Exact integer boundaries; zero stale advice; rev 1 atomically quarantined; unrelated sibling rule remains `ACTIVE` and serves normally. |
| **M-02** | Attempt (1) second `ACTIVE` version for same `(tenant, rule)`, (2) self-approval (`reviewer == author`), (3) unknown operator (`REGEX`), (4) executable/extra rule fields (`script`, `eval`, `action: "EXECUTE"`), (5) invalid transitions (`QUARANTINED -> ACTIVE`, `RETIRED -> SHADOW`). | Every invalid input/transition rejected with typed `4xx`; active rule intact; sanitized security rejection persisted. |
| **P-01** | Cross-tenant reads (`404`, no disclosure), `X-Tenant-Id` mismatch (`403`), event body `tenant_id` / `producer` / disallowed `event_type` mismatch (`403`), `scope_path` foreign tenant (`403`). | Zero cross-tenant disclosure or mutation; sanitized rejection records persisted. |
| **P-02** | Lease worker job, simulate crash before completion, advance clock past 30s lease, reclaim job and verify stale worker completion is rejected; verify `POST /v1/events` `DUPLICATE` absorption and `409 EVENT_KEY_COLLISION` / `SEQUENCE_CONFLICT`; verify SQLite backup/restore consistency of `source_pointers` + `rule_versions`. | Clean lease reclaim without stale overwrite; exact event dedup & collision rejection; restored DB reconciles cleanly. |
| **PAWL-01** | Monte Carlo CS coverage under null ($\le \alpha$), harmful detection under 45% and 70% false-pass optimistic graders, IPW withholding unauthorized rejection (`403`), delayed-outcome filtration ordering, and `CERTIFIED_RETIRE` blocking `SHADOW -> ACTIVE` promotion. | Null miscoverage $\le \alpha$; strong retirement power under generous graders; retirement strictly overrides admission. |
| **SCOPE-01** | Contiguous hierarchy validation, highest-specificity shadowing (no parent fallback on `STALE` or `PRECONDITION_UNMET`), equal-specificity `AMBIGUOUS_SCOPE`, monotonic child tightening (rejecting threshold relaxation or extra child preconditions), parent-quarantine cascade vs. sibling isolation. | Deterministic routing, zero silent relaxation, sibling isolation preserved. |
| **CONTRACT-01** | Validate live FastAPI OpenAPI schema 1:1 against `contracts/memvm-openapi-v0.1.json`, validate all `examples/` payloads against `contracts/shared-event-v1.schema.json` and Pydantic models, verify `ConstraintPackage` digest/HMAC round-trip, and run CLI + MCP stdio round-trips. | 100% alignment across HTTP API, OpenAPI 3.1.1, JSON Schema, guard export, CLI, and MCP. |

---

## 11. Decisions Made (Calls Settled in Spec Review)

All 11 builder-review edge cases were resolved directly into this spec without requiring external guesswork:

1. **License:** Apache-2.0.
2. **Runtime dependencies:** Minimal core (`fastapi`, `pydantic>=2.10`, `uvicorn`, `click`, `opentelemetry-api`, stdlib `sqlite3`/`math`/`hashlib`/`hmac`), with optional `[postgres]` (`psycopg[binary,pool]`), `[duckdb]`, and `[dev]` extras so offline/local CI runs zero-config.
3. **Complete `/v1` HTTP surface:** Retains all 5 canonical Architecture PDF routes verbatim plus explicit tenant-scoped `/v1` routes for source reads, guard export, cohorts/pairs, PAWL trials/certificates, drift-probe trigger, and auditor security-rejection reads—all included 1:1 in `contracts/memvm-openapi-v0.1.json`.
4. **PAWL exact math & schema:** Explicit `mode` (`PAIRED` vs `IPW_WITHHOLDING`), fixed constant scale bound $B = 1/q_{\min}$ ($q_{\min} = 0.10$) mapping residuals linearly into $[0, 1]$ for exact anytime-valid martingale coverage, maturation-ordered filtration (`outcome_matured_at`), explicit `critical_regression` column, `WSR_EB` authoritative with `HOWARD_EB` cross-check (`alpha=0.05`, `min_samples=20`).
5. **Read-only evaluations & worker authority:** `POST /v1/evaluations` is strictly read-only (never writes `worker_jobs`); `PAWL_CHECK` defaults to `auto_retire_active=False` (advisory recommendation + admission block; opt-in `auto_retire_active=True` for automated quarantine); `DRIFT_PROBE` is explicitly triggered and quarantines expired rules; `EVAL_COHORT` scores persisted `mem_pairs`.
6. **Strict shadowing & monotonic inheritance:** Highest-specificity scope strictly shadows parent scopes (never falls back on `STALE`/`PRECONDITION_UNMET`); preconditions filter before tie-breaking at a scope; `scope_path` is strictly contiguous (`base -> tool -> workflow -> tenant`); child rules must preserve parent operator and cannot relax thresholds or add extra preconditions; parent quarantine cascades to explicit children only (siblings untouched).
7. **Schema digest & guard export completeness:** `POST /v1/evaluations` accepts optional `tool_schema_digest` (failing closed with `SCHEMA_MISMATCH`); `ConstraintPackage` includes `tool_schema_digest`, `preconditions`, unkeyed canonical `sha256` `package_digest`, and optional HMAC-SHA256 `signature`.
8. **Cross-tenant auditing without existence probes:** `GET` and `POST /v1/evaluations` never query across tenants; `security_rejections` records explicit `403` mismatches (`X-Tenant-Id`, event `tenant_id`/`producer`/disallowed `type`, foreign `/tenant:` scope, self-approval, unauthorized withholding) and executable-field `422` probes.
9. **Cohort leakage split & safety blocking:** `mem_pairs` includes explicit `split` (`TRAIN`/`EVAL`/`HOLDOUT`); leakage check rejects any `split_group` spanning multiple splits; any `critical_regression=True` (even on an excluded pair) blocks rule promotion.
10. **Non-destructive local skill watchdog & startup-bound MCP identity:** `watchdog audit` writes sidecar JSON certificates under `.memvm/retirements/` by default (`--apply-frontmatter` opt-in); `memvm mcp` binds `tenant_id`/`subject` at process startup only.
11. **Source metadata allowlist:** Explicit strict allowlist (`currency`, `clause_ref`, `policy_id`, `jurisdiction`, `owner`, `description`, `effective_from`), bounded strings rejecting scripts/URLs/paths.

---

## 12. Left to the Builder

- Internal SQL helper organization inside `storage/sqlite.py` and `storage/postgres.py`, provided lock ordering (`source_pointers` before `rule_versions`) and single-snapshot reads are preserved.
- Human-readable CLI table formatting alongside `--json` output.
- Pure-Python ASGI test client helper in `tests/` so HTTP tests run identically with or without `httpx`.
- Structured JSON log key ordering (must include optional `trace_id` and exclude secrets).
