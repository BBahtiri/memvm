-- MemVM v0.1 Initial Schema (PostgreSQL 17)
-- All timestamp columns use native TIMESTAMPTZ; lease deadlines use clock_timestamp().

CREATE TABLE IF NOT EXISTS source_pointers (
    tenant_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    current_revision BIGINT NOT NULL CHECK (current_revision >= 1),
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_id)
);

CREATE TABLE IF NOT EXISTS source_revisions (
    tenant_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision >= 1),
    threshold_minor BIGINT NOT NULL CHECK (threshold_minor >= 0),
    valid_until TIMESTAMPTZ NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    payload_digest TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, source_id, revision)
);

CREATE TABLE IF NOT EXISTS rule_versions (
    tenant_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    version BIGINT NOT NULL CHECK (version >= 1),
    source_id TEXT NOT NULL,
    source_revision BIGINT NOT NULL CHECK (source_revision >= 1),
    tool TEXT NOT NULL,
    currency TEXT NOT NULL,
    operator TEXT NOT NULL CHECK (operator IN ('GTE', 'GT', 'LTE', 'LT', 'EQ')),
    action TEXT NOT NULL CHECK (action = 'SUGGEST_REVIEW'),
    scope_path TEXT NOT NULL DEFAULT 'base',
    parent_rule_id TEXT NULL,
    parent_version BIGINT NULL,
    applicability_json TEXT NOT NULL,
    compiled_json TEXT NOT NULL,
    compiled_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('SHADOW', 'ACTIVE', 'QUARANTINED', 'RETIRED')),
    was_activated BOOLEAN NOT NULL DEFAULT FALSE,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, rule_id, version),
    CHECK (
        (parent_rule_id IS NULL AND parent_version IS NULL)
        OR (parent_rule_id IS NOT NULL AND parent_version IS NOT NULL AND parent_version >= 1)
    ),
    FOREIGN KEY (tenant_id, source_id, source_revision)
        REFERENCES source_revisions (tenant_id, source_id, revision)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_versions_single_active
    ON rule_versions (tenant_id, rule_id)
    WHERE state = 'ACTIVE';

CREATE INDEX IF NOT EXISTS idx_rule_versions_source_live
    ON rule_versions (tenant_id, source_id, state)
    WHERE state IN ('SHADOW', 'ACTIVE');

CREATE INDEX IF NOT EXISTS idx_rule_versions_parent
    ON rule_versions (tenant_id, parent_rule_id, parent_version)
    WHERE parent_rule_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_rule_versions_routing
    ON rule_versions (tenant_id, tool, currency, scope_path, state)
    WHERE state = 'ACTIVE' OR (state = 'QUARANTINED' AND was_activated = TRUE);

CREATE TABLE IF NOT EXISTS rule_transitions (
    tenant_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    version BIGINT NOT NULL CHECK (version >= 1),
    transition_id TEXT NOT NULL,
    from_state TEXT NOT NULL CHECK (from_state IN ('SHADOW', 'ACTIVE', 'QUARANTINED', 'RETIRED')),
    to_state TEXT NOT NULL CHECK (to_state IN ('SHADOW', 'ACTIVE', 'QUARANTINED', 'RETIRED')),
    review_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    request_digest TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, rule_id, version, transition_id),
    FOREIGN KEY (tenant_id, rule_id, version)
        REFERENCES rule_versions (tenant_id, rule_id, version)
);

CREATE INDEX IF NOT EXISTS idx_rule_transitions_rule_created
    ON rule_transitions (tenant_id, rule_id, version, created_at, transition_id);

CREATE TABLE IF NOT EXISTS event_inbox (
    tenant_id TEXT NOT NULL,
    producer TEXT NOT NULL,
    event_id TEXT NOT NULL,
    v INT NOT NULL CHECK (v = 1),
    stream_id TEXT NOT NULL,
    seq BIGINT NOT NULL CHECK (seq >= 1),
    run_id TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    event_type TEXT NOT NULL,
    trace_id TEXT NULL,
    data_json TEXT NOT NULL,
    canonical_digest TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, producer, event_id),
    UNIQUE (tenant_id, producer, stream_id, seq)
);

CREATE TABLE IF NOT EXISTS security_rejections (
    rejection_id TEXT PRIMARY KEY,
    auth_tenant_id TEXT NOT NULL,
    auth_subject TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    sanitized_context_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_security_rejections_tenant_time
    ON security_rejections (auth_tenant_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS eval_cohorts (
    tenant_id TEXT NOT NULL,
    cohort_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    candidate_version BIGINT NOT NULL CHECK (candidate_version >= 1),
    use_case TEXT NOT NULL,
    model_revision TEXT NOT NULL,
    tool_set_json TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_revision BIGINT NOT NULL CHECK (source_revision >= 1),
    target_population TEXT NOT NULL,
    sample_count INT NOT NULL CHECK (sample_count >= 1),
    decision_threshold DOUBLE PRECISION NOT NULL,
    min_pairs INT NOT NULL CHECK (min_pairs >= 1 AND min_pairs <= sample_count),
    status TEXT NOT NULL CHECK (status IN ('FROZEN', 'SEALED', 'COMPLETED', 'FAILED')),
    summary_json TEXT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, cohort_id)
);

CREATE INDEX IF NOT EXISTS idx_eval_cohorts_rule
    ON eval_cohorts (tenant_id, rule_id, candidate_version);

CREATE TABLE IF NOT EXISTS mem_pairs (
    tenant_id TEXT NOT NULL,
    cohort_id TEXT NOT NULL,
    pair_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    split TEXT NOT NULL CHECK (split IN ('TRAIN', 'EVAL', 'HOLDOUT')),
    split_group TEXT NOT NULL,
    branch_order TEXT NOT NULL CHECK (branch_order IN ('WITH_FIRST', 'WITHOUT_FIRST')),
    inputs_equivalent BOOLEAN NOT NULL,
    with_advice_correct BOOLEAN NULL,
    without_advice_correct BOOLEAN NULL,
    critical_regression BOOLEAN NOT NULL DEFAULT FALSE,
    exclusion_reason TEXT NULL,
    extra_reviews INT NOT NULL DEFAULT 0 CHECK (extra_reviews >= 0),
    cost_delta_minor BIGINT NOT NULL DEFAULT 0,
    latency_delta_ms INT NOT NULL DEFAULT 0,
    oracle_type TEXT NOT NULL CHECK (oracle_type IN ('FIXED_EXPECTED', 'VERIFIED_STATE', 'REVIEWED_LABEL')),
    recorded_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, cohort_id, pair_id),
    FOREIGN KEY (tenant_id, cohort_id)
        REFERENCES eval_cohorts (tenant_id, cohort_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_mem_pairs_cohort_case
    ON mem_pairs (tenant_id, cohort_id, case_id);

CREATE INDEX IF NOT EXISTS idx_mem_pairs_cohort_split
    ON mem_pairs (tenant_id, cohort_id, split, critical_regression);

CREATE TABLE IF NOT EXISTS pawl_experiments (
    tenant_id TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('RULE', 'SKILL')),
    subject_id TEXT NOT NULL,
    subject_revision_digest TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('PAIRED', 'IPW_WITHHOLDING')),
    evaluator_version TEXT NOT NULL,
    assignment_policy TEXT NOT NULL,
    q_min DOUBLE PRECISION NOT NULL CHECK (q_min > 0.0 AND q_min <= 0.5),
    scale_bound DOUBLE PRECISION NOT NULL CHECK (scale_bound >= 1.0),
    alpha DOUBLE PRECISION NOT NULL CHECK (alpha > 0.0 AND alpha < 1.0),
    error_scope TEXT NOT NULL DEFAULT 'PER_EXPERIMENT' CHECK (error_scope = 'PER_EXPERIMENT'),
    min_samples INT NOT NULL CHECK (min_samples >= 1),
    authorized BOOLEAN NOT NULL DEFAULT FALSE,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, experiment_id)
);

CREATE TABLE IF NOT EXISTS pawl_trials (
    tenant_id TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    assignment_seq BIGINT NOT NULL CHECK (assignment_seq >= 1),
    trial_id TEXT NOT NULL,
    eligible BOOLEAN NOT NULL DEFAULT TRUE,
    withholding_prob DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (withholding_prob >= 0.0 AND withholding_prob <= 1.0),
    withheld BOOLEAN NOT NULL DEFAULT FALSE,
    baseline_score DOUBLE PRECISION NOT NULL CHECK (baseline_score >= 0.0 AND baseline_score <= 1.0),
    assigned_at TIMESTAMPTZ NOT NULL,
    outcome_recorded BOOLEAN NOT NULL DEFAULT FALSE,
    reward DOUBLE PRECISION NULL CHECK (reward IS NULL OR (reward >= 0.0 AND reward <= 1.0)),
    critical_regression BOOLEAN NOT NULL DEFAULT FALSE,
    outcome_delay_s DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (outcome_delay_s >= 0.0),
    recorded_at TIMESTAMPTZ NULL,
    outcome_matured_at TIMESTAMPTZ NULL,
    PRIMARY KEY (tenant_id, experiment_id, assignment_seq),
    UNIQUE (tenant_id, experiment_id, trial_id),
    FOREIGN KEY (tenant_id, experiment_id)
        REFERENCES pawl_experiments (tenant_id, experiment_id)
);

CREATE TABLE IF NOT EXISTS pawl_certificates (
    tenant_id TEXT NOT NULL,
    certificate_id TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('RULE', 'SKILL')),
    subject_id TEXT NOT NULL,
    subject_revision_digest TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('PROBATION', 'CERTIFIED_PROMOTE', 'CERTIFIED_RETIRE')),
    diagnostic_code TEXT NULL CHECK (
        diagnostic_code IS NULL
        OR diagnostic_code IN (
            'UNDERPOWERED',
            'UNRESOLVED_PREFIX_GAP',
            'EMPTY_INTERSECTION',
            'EVIDENCE_CONTRACT_ERROR'
        )
    ),
    sample_count INT NOT NULL CHECK (sample_count >= 0),
    resolved_prefix_seq BIGINT NOT NULL CHECK (resolved_prefix_seq >= 0),
    pending_count INT NOT NULL CHECK (pending_count >= 0),
    unresolved_gaps INT NOT NULL CHECK (unresolved_gaps >= 0),
    ineligible_count INT NOT NULL CHECK (ineligible_count >= 0),
    critical_regressions INT NOT NULL CHECK (critical_regressions >= 0),
    mean_lift DOUBLE PRECISION NULL,
    lcb DOUBLE PRECISION NULL,
    ucb DOUBLE PRECISION NULL,
    alpha DOUBLE PRECISION NOT NULL CHECK (alpha > 0.0 AND alpha < 1.0),
    error_scope TEXT NOT NULL CHECK (error_scope = 'PER_EXPERIMENT'),
    method TEXT NOT NULL CHECK (method IN ('WSR_EB', 'HOWARD_EB')),
    retirement_recommended BOOLEAN NOT NULL DEFAULT FALSE,
    issued_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, certificate_id)
);

CREATE INDEX IF NOT EXISTS idx_pawl_certificates_subject
    ON pawl_certificates (tenant_id, subject_kind, subject_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS raw_traces (
    tenant_id TEXT NOT NULL,
    trace_record_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    workflow TEXT NULL,
    tool TEXT NOT NULL,
    input_shape_json TEXT NOT NULL DEFAULT '{}',
    source_refs_json TEXT NOT NULL DEFAULT '[]',
    observation_json TEXT NOT NULL DEFAULT '{}',
    result_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    independent_success BOOLEAN NULL,
    cost_minor BIGINT NOT NULL DEFAULT 0,
    latency_ms INT NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    retrieval_mode TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (
        retrieval_mode IN ('COMPILED_RULE', 'RAW_TRACE_SEARCH', 'UNKNOWN')
    ),
    occurred_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, trace_record_id)
);

CREATE INDEX IF NOT EXISTS idx_raw_traces_tenant_tool_time
    ON raw_traces (tenant_id, tool, occurred_at DESC);

CREATE TABLE IF NOT EXISTS worker_jobs (
    job_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    job_type TEXT NOT NULL CHECK (job_type IN ('EVAL_COHORT', 'PAWL_CHECK', 'DRIFT_PROBE')),
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'LEASED', 'COMPLETED', 'PARKED', 'REJECTED')),
    attempts INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INT NOT NULL DEFAULT 10 CHECK (max_attempts >= 1),
    lease_token TEXT NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    available_at TIMESTAMPTZ NOT NULL,
    last_error TEXT NULL,
    result_json TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_worker_jobs_claimable
    ON worker_jobs (status, available_at, lease_expires_at);

CREATE INDEX IF NOT EXISTS idx_worker_jobs_tenant
    ON worker_jobs (tenant_id, created_at DESC);
