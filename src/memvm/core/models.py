"""Strict Pydantic v2 domain models, 64-bit integer aliases, and enums for MemVM."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from memvm.core.canonical import canonical_json, normalize_utc, typed_value_key

# ---------------------------------------------------------------------------
# Strict 64-bit integer, float, boolean & UTC timestamp type aliases
# ---------------------------------------------------------------------------

INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1
INT32_MIN = -(2**31)
INT32_MAX = 2**31 - 1
MAX_OUTCOME_DELAY_SECONDS = 315_360_000.0

AmountMinor = Annotated[int, Field(strict=True, ge=INT64_MIN, le=INT64_MAX)]
ThresholdMinor = Annotated[int, Field(strict=True, ge=0, le=INT64_MAX)]
StrictPositiveInt = Annotated[int, Field(strict=True, ge=1, le=INT64_MAX)]
StrictPositiveInt32 = Annotated[int, Field(strict=True, ge=1, le=INT32_MAX)]
StrictNonNegInt64 = Annotated[int, Field(strict=True, ge=0, le=INT64_MAX)]
StrictNonNegInt32 = Annotated[int, Field(strict=True, ge=0, le=INT32_MAX)]
StrictInt32 = Annotated[int, Field(strict=True, ge=INT32_MIN, le=INT32_MAX)]
StrictBool = Annotated[bool, Field(strict=True)]
StrictFiniteFloat = Annotated[float, Field(strict=True, allow_inf_nan=False)]
StrictUnitFloat = Annotated[float, Field(strict=True, ge=0.0, le=1.0, allow_inf_nan=False)]
StrictNonNegFloat = Annotated[float, Field(strict=True, ge=0.0, allow_inf_nan=False)]
StrictDelaySeconds = Annotated[
    float,
    Field(strict=True, ge=0.0, le=MAX_OUTCOME_DELAY_SECONDS, allow_inf_nan=False),
]
StrictQMinFloat = Annotated[float, Field(strict=True, gt=0.0, le=0.5, allow_inf_nan=False)]
StrictAlphaFloat = Annotated[float, Field(strict=True, gt=0.0, lt=1.0, allow_inf_nan=False)]
StrictScaleBoundFloat = Annotated[float, Field(strict=True, ge=1.0, allow_inf_nan=False)]
StrictLiftThresholdFloat = Annotated[
    float, Field(strict=True, ge=-1.0, le=1.0, allow_inf_nan=False)
]

UTCDateTime = Annotated[AwareDatetime, BeforeValidator(normalize_utc)]

PrimitiveValue = (
    StrictBool
    | AmountMinor
    | Annotated[str, Field(strict=True)]
)

# ---------------------------------------------------------------------------
# Validation regexes & safe-text guards (no code, scripts, URLs, paths, shell)
# ---------------------------------------------------------------------------

SCOPE_PATH_RE = re.compile(
    r"^base(/tool:[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+"
    r"(/workflow:[a-zA-Z0-9._-]+(/tenant:[a-zA-Z0-9._-]+)?)?)?\Z"
)
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\Z")
CURRENCY_RE = re.compile(r"^[A-Z]{3}\Z")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
PRECONDITION_FIELD_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}\Z")
IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9._:@-]{1,128}\Z")

_URL_SCHEME_RE = re.compile(
    r"(?i)(?:\b(?:https?|ftp|file|ssh|sftp|ws|wss)://|\b(?:javascript|data|vbscript):)"
)
_SHELL_META_RE = re.compile(r"(?:`|\$\(|\$\{|;|&&|\|\||\||[<>]|#!)")
_CODE_EXPR_RE = re.compile(
    r"(?:\b(?:eval|exec|__import__|os\.system|popen|compile|subprocess(?:\.[a-zA-Z_][a-zA-Z0-9_]*)?)\s*\("
    r"|\A\s*import\s+[a-z_][a-z0-9_.]*"
    r"|\bimport\s+(?:os|sys|subprocess|shutil|socket|ctypes|importlib|builtins|pickle|marshal|pty|urllib|http|requests|io|re|json|pathlib)\b"
    r"|\bfrom\s+[a-z_][a-z0-9_.]*\s+import\b"
    r"|\blambda(?:\s+[a-zA-Z_0-9,*=\s]*)?:"
    r"|\b(?:bash|sh|zsh|curl|wget)\s+"
    r"|(?i:\b(?:powershell|cmd\.exe)\s+))"
)
_FS_PATH_RE = re.compile(
    r"(?:\\|\.\.[/\\]|[/\\]\.\.|(?:^|\s)(?:/[a-zA-Z0-9._-]+|~/|\./)"
    r"|/[a-zA-Z0-9._-]+\.(?:sh|py|js|rb|pl|exe|bat|ps1|cmd)\b)"
)


def _validate_safe_text(value: str, *, max_length: int = 256, field_name: str = "value") -> str:
    """Reject scripts, URLs, shell metacharacters, filesystem paths, control chars, and overlong strings."""
    if len(value) > max_length:
        raise ValueError(f"{field_name} exceeds maximum length of {max_length}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{field_name} must not contain control characters")
    if _URL_SCHEME_RE.search(value):
        raise ValueError(f"{field_name} must not contain URLs or executable URI schemes")
    if _SHELL_META_RE.search(value):
        raise ValueError(f"{field_name} must not contain shell metacharacters")
    if _CODE_EXPR_RE.search(value):
        raise ValueError(f"{field_name} must not contain code, scripts, or shell commands")
    if _FS_PATH_RE.search(value):
        raise ValueError(f"{field_name} must not contain filesystem paths")
    return value


def _validate_digest(value: str, *, field_name: str = "digest") -> str:
    if not SHA256_DIGEST_RE.fullmatch(value):
        raise ValueError(f"{field_name} must match ^sha256:[0-9a-f]{{64}}$")
    return value


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class RuleState(StrEnum):
    SHADOW = "SHADOW"
    ACTIVE = "ACTIVE"
    QUARANTINED = "QUARANTINED"
    RETIRED = "RETIRED"


class Operator(StrEnum):
    GTE = "GTE"
    GT = "GT"
    LTE = "LTE"
    LT = "LT"
    EQ = "EQ"


class PreconditionOperator(StrEnum):
    EQ = "EQ"
    NEQ = "NEQ"
    IN = "IN"
    NOT_IN = "NOT_IN"


class RuleAction(StrEnum):
    SUGGEST_REVIEW = "SUGGEST_REVIEW"


class EvaluationDecision(StrEnum):
    SUGGEST_REVIEW = "SUGGEST_REVIEW"
    NO_ADVICE = "NO_ADVICE"


class EvaluationReason(StrEnum):
    MATCH = "MATCH"
    BELOW = "BELOW"
    NO_ACTIVE = "NO_ACTIVE"
    STALE = "STALE"
    SCHEMA_MISMATCH = "SCHEMA_MISMATCH"
    PRECONDITION_UNMET = "PRECONDITION_UNMET"
    AMBIGUOUS_SCOPE = "AMBIGUOUS_SCOPE"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"


class TrialMode(StrEnum):
    PAIRED = "PAIRED"
    IPW_WITHHOLDING = "IPW_WITHHOLDING"


class PawlDecision(StrEnum):
    PROBATION = "PROBATION"
    CERTIFIED_PROMOTE = "CERTIFIED_PROMOTE"
    CERTIFIED_RETIRE = "CERTIFIED_RETIRE"


class PawlDiagnostic(StrEnum):
    UNDERPOWERED = "UNDERPOWERED"
    UNRESOLVED_PREFIX_GAP = "UNRESOLVED_PREFIX_GAP"
    EMPTY_INTERSECTION = "EMPTY_INTERSECTION"
    EVIDENCE_CONTRACT_ERROR = "EVIDENCE_CONTRACT_ERROR"


class CSMethod(StrEnum):
    WSR_EB = "WSR_EB"
    HOWARD_EB = "HOWARD_EB"


class CohortStatus(StrEnum):
    FROZEN = "FROZEN"
    SEALED = "SEALED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class PairSplit(StrEnum):
    TRAIN = "TRAIN"
    EVAL = "EVAL"
    HOLDOUT = "HOLDOUT"


class BranchOrder(StrEnum):
    WITH_FIRST = "WITH_FIRST"
    WITHOUT_FIRST = "WITHOUT_FIRST"


class OracleType(StrEnum):
    FIXED_EXPECTED = "FIXED_EXPECTED"
    VERIFIED_STATE = "VERIFIED_STATE"
    REVIEWED_LABEL = "REVIEWED_LABEL"


class RetrievalMode(StrEnum):
    COMPILED_RULE = "COMPILED_RULE"
    RAW_TRACE_SEARCH = "RAW_TRACE_SEARCH"
    UNKNOWN = "UNKNOWN"


class JobType(StrEnum):
    EVAL_COHORT = "EVAL_COHORT"
    PAWL_CHECK = "PAWL_CHECK"
    DRIFT_PROBE = "DRIFT_PROBE"


class JobStatus(StrEnum):
    PENDING = "PENDING"
    LEASED = "LEASED"
    COMPLETED = "COMPLETED"
    PARKED = "PARKED"
    REJECTED = "REJECTED"


# ---------------------------------------------------------------------------
# Strict Base Model
# ---------------------------------------------------------------------------


class StrictModel(BaseModel):
    """Base strict domain model forbidding unknown keys."""

    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------
# Sources & Clause Revisions
# ---------------------------------------------------------------------------


class SourceMetadata(StrictModel):
    """Allowlisted non-executable metadata attached to a source clause revision."""

    currency: str | None = None
    clause_ref: str | None = None
    policy_id: str | None = None
    jurisdiction: str | None = None
    owner: str | None = None
    description: str | None = None
    effective_from: str | None = None

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str | None) -> str | None:
        if value is None:
            return None
        _validate_safe_text(value, max_length=256, field_name="currency")
        if not CURRENCY_RE.fullmatch(value):
            raise ValueError("currency must be a 3-letter uppercase ISO-4217 code")
        return value

    @field_validator(
        "clause_ref",
        "policy_id",
        "jurisdiction",
        "owner",
        "description",
        "effective_from",
    )
    @classmethod
    def _check_safe_fields(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _validate_safe_text(value, max_length=256, field_name=info.field_name)


class SourcePublishRequest(StrictModel):
    """Request payload for PUT /v1/sources/{source_id}."""

    revision: StrictPositiveInt
    threshold_minor: ThresholdMinor
    valid_until: UTCDateTime
    metadata: SourceMetadata = Field(default_factory=SourceMetadata)


class SourceRevisionRecord(StrictModel):
    """Immutable stored revision of an authoritative policy source clause."""

    tenant_id: str = Field(min_length=1, max_length=128)
    source_id: str = Field(min_length=1, max_length=128)
    revision: StrictPositiveInt
    threshold_minor: ThresholdMinor
    valid_until: UTCDateTime
    metadata: SourceMetadata = Field(default_factory=SourceMetadata)
    payload_digest: str
    created_by: str = Field(min_length=1, max_length=128)
    created_at: UTCDateTime

    @field_validator("payload_digest")
    @classmethod
    def _check_payload_digest(cls, value: str) -> str:
        return _validate_digest(value, field_name="payload_digest")


# ---------------------------------------------------------------------------
# Preconditions, Rule Compilation & Lifecycle
# ---------------------------------------------------------------------------


class PreconditionClause(StrictModel):
    """Typed, non-executable applicability precondition clause."""

    field: str
    operator: PreconditionOperator
    value: PrimitiveValue | list[PrimitiveValue]

    @field_validator("field")
    @classmethod
    def _check_field(cls, value: str) -> str:
        if not PRECONDITION_FIELD_RE.fullmatch(value):
            raise ValueError("Precondition field must be a safe identifier")
        return value

    @model_validator(mode="after")
    def _check_operator_and_value(self) -> PreconditionClause:
        if self.operator in (PreconditionOperator.EQ, PreconditionOperator.NEQ):
            if isinstance(self.value, list):
                raise ValueError(f"Operator {self.operator.value} requires a scalar primitive value")
            if isinstance(self.value, str):
                _validate_safe_text(self.value, max_length=256, field_name="value")
        else:
            if not isinstance(self.value, list):
                raise ValueError(f"Operator {self.operator.value} requires a list of primitive values")
            if len(self.value) == 0 or len(self.value) > 16:
                raise ValueError(f"Operator {self.operator.value} requires between 1 and 16 items")
            for item in self.value:
                if isinstance(item, str):
                    _validate_safe_text(item, max_length=256, field_name="value")
        return self

    def canonical_key(self) -> str:
        """Return a hashable, canonical typed key distinguishing bool from int and normalizing IN sets."""
        if self.operator in (PreconditionOperator.IN, PreconditionOperator.NOT_IN):
            assert isinstance(self.value, list)
            normalized_items = sorted({typed_value_key(item) for item in self.value})
            return canonical_json(
                [self.field, self.operator.value, [[tag, v] for tag, v in normalized_items]]
            )
        tag, v = typed_value_key(self.value)
        return canonical_json([self.field, self.operator.value, [tag, v]])


class RuleInput(StrictModel):
    """Restricted declarative input compiled into an immutable SHADOW rule version."""

    source_id: str
    source_revision: StrictPositiveInt
    tool: str
    currency: str
    operator: Operator
    action: RuleAction = RuleAction.SUGGEST_REVIEW
    scope_path: str = "base"
    parent_rule_id: str | None = None
    parent_version: StrictPositiveInt | None = None
    tool_schema_digest: str | None = None
    preconditions: list[PreconditionClause] = Field(default_factory=list, max_length=8)

    @field_validator("source_id")
    @classmethod
    def _check_source_id(cls, value: str) -> str:
        if not IDENTIFIER_RE.fullmatch(value):
            raise ValueError("source_id must be a valid safe identifier")
        return value

    @field_validator("parent_rule_id")
    @classmethod
    def _check_parent_rule_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not IDENTIFIER_RE.fullmatch(value):
            raise ValueError("parent_rule_id must be a valid safe identifier")
        return value

    @field_validator("tool")
    @classmethod
    def _check_tool(cls, value: str) -> str:
        if not TOOL_NAME_RE.fullmatch(value):
            raise ValueError("tool must be a dotted lowercase identifier (e.g. 'refund.reserve')")
        return value

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str) -> str:
        if not CURRENCY_RE.fullmatch(value):
            raise ValueError("currency must be a 3-letter uppercase ISO-4217 code")
        return value

    @field_validator("scope_path")
    @classmethod
    def _check_scope_path(cls, value: str) -> str:
        if not SCOPE_PATH_RE.fullmatch(value):
            raise ValueError(
                "scope_path must follow contiguous hierarchy base[/tool:<t>[/workflow:<w>[/tenant:<tn>]]]"
            )
        return value

    @field_validator("tool_schema_digest")
    @classmethod
    def _check_tool_schema_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_digest(value, field_name="tool_schema_digest")

    @model_validator(mode="after")
    def _check_parent_pair(self) -> RuleInput:
        if (self.parent_rule_id is None) != (self.parent_version is None):
            raise ValueError("parent_rule_id and parent_version must both be set or both be None")
        return self


class ApplicabilityHeader(StrictModel):
    """Clause-bound applicability metadata stored alongside a compiled rule version."""

    source_id: str = Field(min_length=1, max_length=128)
    source_revision: StrictPositiveInt
    source_digest: str
    valid_until: UTCDateTime
    tool: str
    currency: str
    scope_path: str = "base"
    tool_schema_digest: str | None = None
    preconditions: list[PreconditionClause] = Field(default_factory=list, max_length=8)

    @field_validator("source_digest")
    @classmethod
    def _check_source_digest(cls, value: str) -> str:
        return _validate_digest(value, field_name="source_digest")

    @field_validator("tool")
    @classmethod
    def _check_tool(cls, value: str) -> str:
        if not TOOL_NAME_RE.fullmatch(value):
            raise ValueError("tool must be a dotted lowercase identifier")
        return value

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str) -> str:
        if not CURRENCY_RE.fullmatch(value):
            raise ValueError("currency must be a 3-letter uppercase ISO-4217 code")
        return value

    @field_validator("scope_path")
    @classmethod
    def _check_scope_path(cls, value: str) -> str:
        if not SCOPE_PATH_RE.fullmatch(value):
            raise ValueError("Invalid scope_path")
        return value

    @field_validator("tool_schema_digest")
    @classmethod
    def _check_tool_schema_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_digest(value, field_name="tool_schema_digest")


class RuleVersionRecord(StrictModel):
    """Persisted compiled rule version with mutable lifecycle state and activation marker."""

    tenant_id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    version: StrictPositiveInt
    source_id: str = Field(min_length=1, max_length=128)
    source_revision: StrictPositiveInt
    tool: str
    currency: str
    operator: Operator
    action: RuleAction = RuleAction.SUGGEST_REVIEW
    scope_path: str = "base"
    parent_rule_id: str | None = None
    parent_version: StrictPositiveInt | None = None
    applicability: ApplicabilityHeader
    compiled: dict[str, Any] = Field(default_factory=dict)
    compiled_digest: str
    state: RuleState
    was_activated: bool = False
    created_by: str = Field(min_length=1, max_length=128)
    created_at: UTCDateTime
    updated_at: UTCDateTime

    @field_validator("compiled_digest")
    @classmethod
    def _check_compiled_digest(cls, value: str) -> str:
        return _validate_digest(value, field_name="compiled_digest")

    @field_validator("scope_path")
    @classmethod
    def _check_scope_path(cls, value: str) -> str:
        if not SCOPE_PATH_RE.fullmatch(value):
            raise ValueError("Invalid scope_path")
        return value

    @model_validator(mode="after")
    def _check_parent_pair(self) -> RuleVersionRecord:
        if (self.parent_rule_id is None) != (self.parent_version is None):
            raise ValueError("parent_rule_id and parent_version must both be set or both be None")
        return self


class TransitionRequest(StrictModel):
    """Dual-control lifecycle transition request."""

    expected_state: RuleState
    target_state: RuleState
    review_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="", max_length=512)


class TransitionRecord(StrictModel):
    """Immutable append-only rule lifecycle transition ledger entry."""

    tenant_id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    version: StrictPositiveInt
    transition_id: str = Field(min_length=1, max_length=128)
    from_state: RuleState
    to_state: RuleState
    review_id: str = Field(min_length=1, max_length=128)
    reviewer_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="", max_length=512)
    request_digest: str
    created_at: UTCDateTime

    @field_validator("request_digest")
    @classmethod
    def _check_request_digest(cls, value: str) -> str:
        return _validate_digest(value, field_name="request_digest")


# ---------------------------------------------------------------------------
# Rule Evaluation
# ---------------------------------------------------------------------------


class EvaluationRequest(StrictModel):
    """Strictly read-only single-snapshot rule evaluation request."""

    run_id: str | None = Field(default=None, min_length=1, max_length=128)
    rule_id: str | None = Field(default=None, min_length=1, max_length=128)
    tool: str
    currency: str
    amount_minor: AmountMinor
    scope_path: str = "base"
    tool_schema_digest: str | None = None
    observation: dict[str, PrimitiveValue] = Field(default_factory=dict)
    belief_entropy: StrictNonNegFloat | None = None

    @field_validator("run_id")
    @classmethod
    def _check_run_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            raise ValueError("run_id must not be blank")
        return value

    @field_validator("tool")
    @classmethod
    def _check_tool(cls, value: str) -> str:
        if not TOOL_NAME_RE.fullmatch(value):
            raise ValueError("tool must be a dotted lowercase identifier")
        return value

    @field_validator("currency")
    @classmethod
    def _check_currency(cls, value: str) -> str:
        if not CURRENCY_RE.fullmatch(value):
            raise ValueError("currency must be a 3-letter uppercase ISO-4217 code")
        return value

    @field_validator("scope_path")
    @classmethod
    def _check_scope_path(cls, value: str) -> str:
        if not SCOPE_PATH_RE.fullmatch(value):
            raise ValueError("Invalid scope_path")
        return value

    @field_validator("tool_schema_digest")
    @classmethod
    def _check_tool_schema_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_digest(value, field_name="tool_schema_digest")


class EvaluationResponse(StrictModel):
    """Advisory rule evaluation decision response."""

    decision: EvaluationDecision
    reason: EvaluationReason
    rule_id: str | None = None
    rule_version: StrictPositiveInt | None = None
    source_id: str | None = None
    source_revision: StrictPositiveInt | None = None
    source_valid_until: UTCDateTime | None = None
    threshold_minor: ThresholdMinor | None = None
    scope_path: str | None = None
    drift_probe_triggered: bool = False
    evaluated_at: UTCDateTime


# ---------------------------------------------------------------------------
# Shared v1 Events & Raw Traces
# ---------------------------------------------------------------------------


class EventEnvelope(StrictModel):
    """Closed shared v1 event envelope (contracts/shared-event-v1.schema.json)."""

    v: Literal[1] = 1
    tenant_id: str = Field(min_length=1, max_length=128)
    producer: str = Field(min_length=1, max_length=128)
    stream_id: str = Field(min_length=1, max_length=128)
    seq: StrictPositiveInt
    event_id: str = Field(min_length=1, max_length=128)
    run_id: str = Field(min_length=1, max_length=128)
    occurred_at: UTCDateTime
    type: str = Field(min_length=1, max_length=128)
    trace_id: str | None = Field(default=None, min_length=1, max_length=128)
    data: dict[str, Any]

    @field_validator("v", mode="before")
    @classmethod
    def _check_strict_version(cls, value: Any) -> int:
        if type(value) is not int or value != 1:
            raise ValueError("v must be strict integer 1")
        return value


class RawTraceRecord(StrictModel):
    """Lossless structured episodic trace archive record (allowlisted fields only)."""

    tenant_id: str = Field(min_length=1, max_length=128)
    trace_record_id: str = Field(min_length=1, max_length=128)
    run_id: str = Field(min_length=1, max_length=128)
    workflow: str | None = None
    tool: str = Field(min_length=1, max_length=128)
    input_shape: dict[str, Any] = Field(default_factory=dict)
    source_refs: list[str | dict[str, Any]] = Field(default_factory=list)
    observation: dict[str, Any] = Field(default_factory=dict)
    result_status: str = Field(default="UNKNOWN", min_length=1, max_length=64)
    independent_success: StrictBool | None = None
    cost_minor: AmountMinor = 0
    latency_ms: StrictNonNegInt32 = 0
    retrieval_mode: RetrievalMode = RetrievalMode.UNKNOWN
    occurred_at: UTCDateTime


# ---------------------------------------------------------------------------
# Fixed-Cohort Paired Evaluation (mem_pairs)
# ---------------------------------------------------------------------------


class CohortCreateRequest(StrictModel):
    """Request to create a frozen evaluation cohort."""

    cohort_id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    candidate_version: StrictPositiveInt
    use_case: str = Field(min_length=1, max_length=256)
    model_revision: str = Field(min_length=1, max_length=128)
    tool_set: list[str] = Field(min_length=1)
    source_id: str = Field(min_length=1, max_length=128)
    source_revision: StrictPositiveInt
    target_population: str = Field(min_length=1, max_length=256)
    sample_count: StrictPositiveInt32 = 100
    decision_threshold: StrictLiftThresholdFloat = 0.05
    min_pairs: StrictPositiveInt32 = 20

    @model_validator(mode="after")
    def _check_min_pairs_bounds(self) -> CohortCreateRequest:
        if self.min_pairs > self.sample_count:
            raise ValueError("min_pairs cannot exceed sample_count")
        return self


class PairRecordInput(StrictModel):
    """Single paired evaluation trial appended to an unsealed cohort."""

    pair_id: str = Field(min_length=1, max_length=128)
    case_id: str = Field(min_length=1, max_length=128)
    split: PairSplit
    split_group: str = Field(min_length=1, max_length=128)
    branch_order: BranchOrder
    inputs_equivalent: StrictBool
    with_advice_correct: StrictBool | None = None
    without_advice_correct: StrictBool | None = None
    critical_regression: StrictBool = False
    exclusion_reason: str | None = None
    extra_reviews: StrictNonNegInt32 = 0
    cost_delta_minor: AmountMinor = 0
    latency_delta_ms: StrictInt32 = 0
    oracle_type: OracleType = OracleType.FIXED_EXPECTED

    @field_validator("case_id")
    @classmethod
    def _check_case_id(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("case_id must not be blank or have leading/trailing whitespace")
        return value


# ---------------------------------------------------------------------------
# PAWL Experiments, Trials & Certificates
# ---------------------------------------------------------------------------


class PawlExperimentCreateRequest(StrictModel):
    """Server-registered PAWL experiment contract creation request."""

    experiment_id: str = Field(min_length=1, max_length=128)
    subject_kind: Literal["RULE", "SKILL"]
    subject_id: str = Field(min_length=1, max_length=256)
    subject_revision_digest: str
    mode: TrialMode
    evaluator_version: str = Field(min_length=1, max_length=128)
    assignment_policy: str = Field(min_length=1, max_length=128)
    q_min: StrictQMinFloat = 0.10
    alpha: StrictAlphaFloat = 0.05
    min_samples: StrictPositiveInt32 = 20
    authorized: StrictBool = False

    @field_validator("subject_revision_digest")
    @classmethod
    def _check_subject_digest(cls, value: str) -> str:
        return _validate_digest(value, field_name="subject_revision_digest")


class PawlExperimentRecord(PawlExperimentCreateRequest):
    """Persisted PAWL experiment contract pinning bounds, mode, and authorization."""

    tenant_id: str = Field(min_length=1, max_length=128)
    scale_bound: StrictScaleBoundFloat
    error_scope: Literal["PER_EXPERIMENT"] = "PER_EXPERIMENT"
    created_by: str = Field(min_length=1, max_length=128)
    created_at: UTCDateTime


class PawlTrialInput(StrictModel):
    """PAWL trial assignment and/or outcome submission."""

    trial_id: str = Field(min_length=1, max_length=128)
    assignment_seq: StrictPositiveInt
    eligible: StrictBool = True
    withholding_prob: StrictUnitFloat = 0.0
    withheld: StrictBool = False
    baseline_score: StrictUnitFloat
    reward: StrictUnitFloat | None = None
    critical_regression: StrictBool = False
    outcome_delay_s: StrictDelaySeconds = 0.0


class PawlCertificateRecord(StrictModel):
    """Immutable PAWL anytime-valid decision & diagnostic certificate."""

    tenant_id: str | None = None
    certificate_id: str = Field(min_length=1, max_length=128)
    experiment_id: str = Field(min_length=1, max_length=128)
    subject_kind: Literal["RULE", "SKILL"]
    subject_id: str = Field(min_length=1, max_length=256)
    subject_revision_digest: str
    decision: PawlDecision
    diagnostic_code: PawlDiagnostic | None = None
    sample_count: StrictNonNegInt32
    resolved_prefix_seq: StrictNonNegInt64
    pending_count: StrictNonNegInt32
    unresolved_gaps: StrictNonNegInt32
    ineligible_count: StrictNonNegInt32
    critical_regressions: StrictNonNegInt32
    mean_lift: StrictFiniteFloat | None = None
    lcb: StrictFiniteFloat | None = None
    ucb: StrictFiniteFloat | None = None
    alpha: StrictAlphaFloat
    error_scope: Literal["PER_EXPERIMENT"] = "PER_EXPERIMENT"
    method: CSMethod
    retirement_recommended: bool = False
    issued_at: UTCDateTime

    @field_validator("subject_revision_digest")
    @classmethod
    def _check_subject_digest(cls, value: str) -> str:
        return _validate_digest(value, field_name="subject_revision_digest")


# ---------------------------------------------------------------------------
# Reviewed Guard Export, Security Rejection Audit & Fenced Worker Jobs
# ---------------------------------------------------------------------------


class ConstraintPackage(StrictModel):
    """Versioned, digest-verified, strictly tightening constraint export for Epoch."""

    package_version: Literal["1"] = "1"
    tenant_id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    rule_version: StrictPositiveInt
    source_id: str = Field(min_length=1, max_length=128)
    source_revision: StrictPositiveInt
    source_digest: str
    valid_until: UTCDateTime
    tool: str
    currency: str
    operator: Operator
    threshold_minor: ThresholdMinor
    scope_path: str
    tool_schema_digest: str | None = None
    preconditions: list[PreconditionClause] = Field(default_factory=list, max_length=8)
    mode: Literal["TIGHTEN_ONLY"] = "TIGHTEN_ONLY"
    review_id: str = Field(min_length=1, max_length=128)
    reviewer_id: str = Field(min_length=1, max_length=128)
    exported_at: UTCDateTime
    package_digest: str
    signature: dict[str, str] | None = None

    @field_validator("source_digest", "package_digest")
    @classmethod
    def _check_digests(cls, value: str, info: Any) -> str:
        return _validate_digest(value, field_name=info.field_name)

    @field_validator("tool_schema_digest")
    @classmethod
    def _check_tool_schema_digest(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_digest(value, field_name="tool_schema_digest")

    @field_validator("scope_path")
    @classmethod
    def _check_scope_path(cls, value: str) -> str:
        if not SCOPE_PATH_RE.fullmatch(value):
            raise ValueError("Invalid scope_path")
        return value


class SecurityRejectionRecord(StrictModel):
    """Sanitized rollback-surviving security rejection audit record."""

    rejection_id: str = Field(min_length=1, max_length=128)
    auth_tenant_id: str = Field(min_length=1, max_length=128)
    auth_subject: str = Field(min_length=1, max_length=128)
    reason_code: str = Field(min_length=1, max_length=128)
    endpoint: str = Field(min_length=1, max_length=256)
    occurred_at: UTCDateTime
    sanitized_context: dict[str, Any] = Field(default_factory=dict)


class WorkerJobRecord(StrictModel):
    """Tenant-scoped leased background worker job record."""

    job_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    job_type: JobType
    payload: dict[str, Any] = Field(default_factory=dict)
    status: JobStatus
    attempts: StrictNonNegInt32 = 0
    max_attempts: StrictPositiveInt32 = 10
    lease_token: str | None = None
    lease_expires_at: UTCDateTime | None = None
    available_at: UTCDateTime
    last_error: str | None = None
    result: dict[str, Any] | None = None
    created_at: UTCDateTime
    updated_at: UTCDateTime


__all__ = [
    "CURRENCY_RE",
    "INT32_MAX",
    "INT32_MIN",
    "INT64_MAX",
    "INT64_MIN",
    "MAX_OUTCOME_DELAY_SECONDS",
    "PRECONDITION_FIELD_RE",
    "SCOPE_PATH_RE",
    "SHA256_DIGEST_RE",
    "TOOL_NAME_RE",
    "AmountMinor",
    "ApplicabilityHeader",
    "BranchOrder",
    "CSMethod",
    "CohortCreateRequest",
    "CohortStatus",
    "ConstraintPackage",
    "EvaluationDecision",
    "EvaluationReason",
    "EvaluationRequest",
    "EvaluationResponse",
    "EventEnvelope",
    "JobStatus",
    "JobType",
    "Operator",
    "OracleType",
    "PairRecordInput",
    "PairSplit",
    "PawlCertificateRecord",
    "PawlDecision",
    "PawlDiagnostic",
    "PawlExperimentCreateRequest",
    "PawlExperimentRecord",
    "PawlTrialInput",
    "PreconditionClause",
    "PreconditionOperator",
    "PrimitiveValue",
    "RawTraceRecord",
    "RetrievalMode",
    "RuleAction",
    "RuleInput",
    "RuleState",
    "RuleVersionRecord",
    "SecurityRejectionRecord",
    "SourceMetadata",
    "SourcePublishRequest",
    "SourceRevisionRecord",
    "StrictBool",
    "StrictDelaySeconds",
    "StrictInt32",
    "StrictModel",
    "StrictNonNegInt32",
    "StrictNonNegInt64",
    "StrictPositiveInt",
    "StrictPositiveInt32",
    "ThresholdMinor",
    "TransitionRecord",
    "TransitionRequest",
    "TrialMode",
    "UTCDateTime",
    "WorkerJobRecord",
]
