"""Complete 19-route FastAPI surface (17 /v1 versioned operations + /healthz + /metrics)."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, Path, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BeforeValidator, Field, field_validator

from memvm.auth.principal import AuthVerifier, Principal, require_role
from memvm.core.compiler import RuleCompiler
from memvm.core.errors import NotFoundError, UnauthorizedError
from memvm.core.evaluator import RuleEvaluator
from memvm.core.events import EventService
from memvm.core.guard_export import export_constraint_package
from memvm.core.lifecycle import LifecycleService
from memvm.core.models import (
    IDENTIFIER_RE,
    INT64_MAX,
    CohortCreateRequest,
    CohortStatus,
    ConstraintPackage,
    EvaluationRequest,
    EvaluationResponse,
    EventEnvelope,
    JobType,
    PairRecordInput,
    PairSplit,
    PawlCertificateRecord,
    PawlExperimentCreateRequest,
    PawlExperimentRecord,
    PawlTrialInput,
    RuleInput,
    RuleState,
    RuleVersionRecord,
    SecurityRejectionRecord,
    SourcePublishRequest,
    SourceRevisionRecord,
    StrictLiftThresholdFloat,
    StrictModel,
    StrictNonNegFloat,
    StrictNonNegInt64,
    StrictPositiveInt,
    StrictUnitFloat,
    TransitionRecord,
    TransitionRequest,
    UTCDateTime,
)
from memvm.evaluation.pawl import PawlWatchdog
from memvm.observability.metrics import MetricsRegistry
from memvm.storage.protocol import Clock, StorageRepository

_STRICT_POS_INT_RE = re.compile(r"^[1-9][0-9]*\Z")


def _parse_strict_positive_int_param(value: Any) -> int:
    """Validate path/query positive integer parameters without coercing floats or booleans."""
    if isinstance(value, str):
        if not _STRICT_POS_INT_RE.fullmatch(value):
            raise ValueError("Must be a strict positive base-10 integer")
        parsed = int(value)
    elif type(value) is int:
        parsed = value
    else:
        raise ValueError("Must be a strict positive integer")
    if parsed < 1 or parsed > INT64_MAX:
        raise ValueError("Integer out of signed 64-bit positive range")
    return parsed


_StrictPositiveParamInt = Annotated[
    int,
    Field(ge=1, le=INT64_MAX),
    BeforeValidator(_parse_strict_positive_int_param),
]

PathVersion = Annotated[
    _StrictPositiveParamInt,
    Path(description="Strict positive 64-bit rule version"),
]

_StrictLimitParamInt = Annotated[
    int,
    Field(ge=1, le=1000),
    BeforeValidator(_parse_strict_positive_int_param),
]

QueryLimit = Annotated[
    _StrictLimitParamInt,
    Query(description="Maximum number of records to return"),
]


class _PrometheusResponse(PlainTextResponse):
    """PlainTextResponse exposing canonical Prometheus 0.0.4 media type in OpenAPI and HTTP."""

    media_type = "text/plain; version=0.0.4; charset=utf-8"


# ---------------------------------------------------------------------------
# API Request / Response Schemas (OpenAPI 3.1.1 Contract Models)
# ---------------------------------------------------------------------------


class ErrorDetail(StrictModel):
    """Structured error detail inside MemVM's uniform error envelope."""

    code: str
    message: str


class ErrorEnvelope(StrictModel):
    """Uniform HTTP error envelope returned for all 4xx/422/5xx error responses."""

    error: ErrorDetail


class HealthResponse(StrictModel):
    """Liveness probe response."""

    status: Literal["ok"] = "ok"


class QuarantinedRuleSummary(StrictModel):
    """Summary of a rule version quarantined during an atomic drift cascade."""

    rule_id: str
    version: StrictPositiveInt
    from_state: RuleState
    to_state: RuleState
    reason: str
    transition_id: str


class SourcePublishResponse(StrictModel):
    """Response for PUT /v1/sources/{source_id}."""

    created: bool
    source_id: str
    current_revision: StrictPositiveInt
    revision: SourceRevisionRecord
    quarantined_rules: list[QuarantinedRuleSummary] = Field(default_factory=list)


class SourceGetResponse(StrictModel):
    """Response for GET /v1/sources/{source_id}."""

    source_id: str
    current_revision: StrictPositiveInt
    revision: SourceRevisionRecord


class RuleDetailResponse(RuleVersionRecord):
    """Response for GET /v1/rules/{rule_id}/versions/{version} including transition history."""

    transitions: list[TransitionRecord] = Field(default_factory=list)


class TransitionResponse(StrictModel):
    """Response for PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id}."""

    rule: RuleVersionRecord
    transition: TransitionRecord
    created: bool


class EventIngestResponse(StrictModel):
    """Response for POST /v1/events."""

    status: Literal["ACCEPTED", "DUPLICATE"]
    event_id: str


class CohortRecord(StrictModel):
    """Stored fixed-cohort evaluation definition and optional scored summary."""

    tenant_id: str
    cohort_id: str
    rule_id: str
    candidate_version: StrictPositiveInt
    use_case: str
    model_revision: str
    tool_set: list[str]
    source_id: str
    source_revision: StrictPositiveInt
    target_population: str
    sample_count: StrictPositiveInt
    decision_threshold: StrictLiftThresholdFloat
    min_pairs: StrictPositiveInt
    status: CohortStatus
    summary: dict[str, Any] | None = None
    created_by: str
    created_at: UTCDateTime
    updated_at: UTCDateTime


class CohortPairsRequest(StrictModel):
    """Request body for POST /v1/cohorts/{cohort_id}/pairs."""

    pairs: list[PairRecordInput] = Field(min_length=1)


class CohortPairsResponse(StrictModel):
    """Response for POST /v1/cohorts/{cohort_id}/pairs."""

    cohort_id: str
    added: StrictNonNegInt64


class CohortFinalizeResponse(StrictModel):
    """Response for POST /v1/cohorts/{cohort_id}/finalize."""

    job_id: str
    cohort_id: str
    status: Literal["SEALED"] = "SEALED"


class PawlTrialResponse(StrictModel):
    """Response for POST /v1/pawl/experiments/{experiment_id}/trials."""

    tenant_id: str
    experiment_id: str
    assignment_seq: StrictPositiveInt
    trial_id: str
    eligible: bool
    withholding_prob: StrictUnitFloat
    withheld: bool
    baseline_score: StrictUnitFloat
    assigned_at: UTCDateTime
    outcome_recorded: bool
    reward: StrictUnitFloat | None = None
    critical_regression: bool
    outcome_delay_s: StrictNonNegFloat
    recorded_at: UTCDateTime | None = None
    outcome_matured_at: UTCDateTime | None = None
    check_job_id: str | None = None


class PawlCertificateListResponse(StrictModel):
    """Response for GET /v1/pawl/certificates/{subject_kind}/{subject_id}."""

    items: list[PawlCertificateRecord]


class DriftProbeRequest(StrictModel):
    """Optional request body for POST /v1/jobs/drift-probe."""

    source_id: str | None = None

    @field_validator("source_id")
    @classmethod
    def _check_source_id(cls, value: str | None) -> str | None:
        if value is None or value == "*":
            return value
        if not IDENTIFIER_RE.fullmatch(value):
            raise ValueError("source_id must be '*' or a valid safe identifier")
        return value


class DriftProbeEnqueueResponse(StrictModel):
    """Response for POST /v1/jobs/drift-probe."""

    job_id: str
    job_type: Literal["DRIFT_PROBE"] = "DRIFT_PROBE"
    status: Literal["PENDING"] = "PENDING"


class SecurityRejectionListResponse(StrictModel):
    """Response for GET /v1/security/rejections."""

    items: list[SecurityRejectionRecord]


# ---------------------------------------------------------------------------
# Shared Service Context & Auth Dependencies
# ---------------------------------------------------------------------------


@dataclass
class ApiContext:
    """Wired domain services and configuration bound to a FastAPI application."""

    repo: StorageRepository
    auth_verifier: AuthVerifier
    clock: Clock
    metrics: MetricsRegistry
    compiler: RuleCompiler
    lifecycle: LifecycleService
    evaluator: RuleEvaluator
    event_service: EventService
    pawl_watchdog: PawlWatchdog
    guard_signing_key: str | None = None
    guard_key_id: str = "default"


def _get_principal(request: Request) -> Principal:
    principal: Principal | None = getattr(request.state, "principal", None)
    if principal is None:
        raise UnauthorizedError("UNAUTHENTICATED", "Request is not authenticated")
    return principal


_AuthenticatedPrincipal = Annotated[Principal, Depends(_get_principal)]


def _require_roles(*allowed_roles: str) -> Callable[[_AuthenticatedPrincipal], Principal]:
    allowed = frozenset(allowed_roles)

    def _dependency(principal: _AuthenticatedPrincipal) -> Principal:
        require_role(principal, allowed)
        return principal

    return _dependency


_PublisherPrincipal = Annotated[Principal, Depends(_require_roles("publisher"))]
_ReviewerPrincipal = Annotated[Principal, Depends(_require_roles("reviewer"))]
_HostPrincipal = Annotated[Principal, Depends(_require_roles("host"))]
_AuditorPrincipal = Annotated[Principal, Depends(_require_roles("auditor"))]
_EventProducerPrincipal = Annotated[Principal, Depends(_require_roles("event_producer"))]
_ReadAllPrincipal = Annotated[
    Principal, Depends(_require_roles("publisher", "reviewer", "host", "auditor"))
]
_HostReviewerAuditorPrincipal = Annotated[
    Principal, Depends(_require_roles("host", "reviewer", "auditor"))
]
_ReviewerAuditorPrincipal = Annotated[
    Principal, Depends(_require_roles("reviewer", "auditor"))
]
_EnqueueCheckQuery = Annotated[
    bool,
    Query(
        description="When true, enqueue a PAWL_CHECK background worker job after recording the trial"
    ),
]
_OptionalDriftProbeBody = Annotated[DriftProbeRequest | None, Body()]

_AUTH_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorEnvelope, "description": "Unauthorized"},
    403: {"model": ErrorEnvelope, "description": "Forbidden"},
    422: {"model": ErrorEnvelope, "description": "Validation Error"},
}


def build_v1_router(ctx: ApiContext) -> APIRouter:
    """Build the 17-operation authenticated /v1 router matching Spec §6.1 verbatim."""
    router = APIRouter(prefix="/v1", responses=_AUTH_RESPONSES)

    # 1. PUT /v1/sources/{source_id} [publisher]
    @router.put(
        "/sources/{source_id}",
        operation_id="put_source",
        tags=["sources"],
        status_code=201,
        response_model=SourcePublishResponse,
        responses={
            200: {"model": SourcePublishResponse, "description": "Idempotent replay"},
            201: {"model": SourcePublishResponse, "description": "Source revision created"},
            409: {"model": ErrorEnvelope, "description": "Revision or payload conflict"},
        },
    )
    def put_source(
        source_id: str,
        req: SourcePublishRequest,
        response: Response,
        principal: _PublisherPrincipal,
    ) -> SourcePublishResponse:
        result = ctx.lifecycle.publish_source(
            tenant_id=principal.tenant_id,
            source_id=source_id,
            req=req,
            actor=principal.subject,
        )
        current_revision = result.revision.revision
        if not result.created:
            pointer = ctx.repo.get_source(principal.tenant_id, source_id)
            if pointer is not None:
                current_revision = pointer[0]
        response.status_code = 201 if result.created else 200
        return SourcePublishResponse(
            created=result.created,
            source_id=source_id,
            current_revision=current_revision,
            revision=result.revision,
            quarantined_rules=[
                QuarantinedRuleSummary.model_validate(item) for item in result.quarantined_rules
            ],
        )

    # 2. GET /v1/sources/{source_id} [publisher, reviewer, host, auditor]
    @router.get(
        "/sources/{source_id}",
        operation_id="get_source",
        tags=["sources"],
        status_code=200,
        response_model=SourceGetResponse,
        responses={
            404: {"model": ErrorEnvelope, "description": "Source not found"},
        },
    )
    def get_source(
        source_id: str,
        principal: _ReadAllPrincipal,
    ) -> SourceGetResponse:
        found = ctx.repo.get_source(principal.tenant_id, source_id)
        if found is None:
            raise NotFoundError("SOURCE_NOT_FOUND", f"Source {source_id!r} not found")
        current_revision, revision = found
        return SourceGetResponse(
            source_id=source_id,
            current_revision=current_revision,
            revision=revision,
        )

    # 3. PUT /v1/rules/{rule_id}/versions/{version} [publisher]
    @router.put(
        "/rules/{rule_id}/versions/{version}",
        operation_id="compile_rule_version",
        tags=["rules"],
        status_code=201,
        response_model=RuleVersionRecord,
        responses={
            200: {"model": RuleVersionRecord, "description": "Idempotent replay"},
            201: {"model": RuleVersionRecord, "description": "SHADOW rule version created"},
            404: {"model": ErrorEnvelope, "description": "Source or parent rule not found"},
            409: {"model": ErrorEnvelope, "description": "Stale source or version conflict"},
        },
    )
    def put_rule_version(
        rule_id: str,
        version: PathVersion,
        req: RuleInput,
        response: Response,
        principal: _PublisherPrincipal,
    ) -> RuleVersionRecord:
        record, created = ctx.compiler.compile_rule(
            tenant_id=principal.tenant_id,
            rule_id=rule_id,
            version=version,
            rule_input=req,
            actor=principal.subject,
        )
        response.status_code = 201 if created else 200
        return record

    # 4. GET /v1/rules/{rule_id}/versions/{version} [publisher, reviewer, host, auditor]
    @router.get(
        "/rules/{rule_id}/versions/{version}",
        operation_id="get_rule_version",
        tags=["rules"],
        status_code=200,
        response_model=RuleDetailResponse,
        responses={
            404: {"model": ErrorEnvelope, "description": "Rule version not found"},
        },
    )
    def get_rule_version(
        rule_id: str,
        version: PathVersion,
        principal: _ReadAllPrincipal,
    ) -> RuleDetailResponse:
        rule = ctx.repo.get_rule_version(principal.tenant_id, rule_id, version)
        if rule is None:
            raise NotFoundError(
                "RULE_NOT_FOUND", f"Rule {rule_id!r} version {version} not found"
            )
        transitions = ctx.repo.list_rule_transitions(principal.tenant_id, rule_id, version)
        return RuleDetailResponse(**rule.model_dump(mode="python"), transitions=transitions)

    # 5. PUT /v1/rules/{rule_id}/versions/{version}/transitions/{transition_id} [reviewer]
    @router.put(
        "/rules/{rule_id}/versions/{version}/transitions/{transition_id}",
        operation_id="transition_rule_version",
        tags=["rules"],
        status_code=200,
        response_model=TransitionResponse,
        responses={
            404: {"model": ErrorEnvelope, "description": "Rule version not found"},
            409: {"model": ErrorEnvelope, "description": "Transition or gate conflict"},
        },
    )
    def put_rule_transition(
        rule_id: str,
        version: PathVersion,
        transition_id: str,
        req: TransitionRequest,
        principal: _ReviewerPrincipal,
    ) -> TransitionResponse:
        rule, transition, created = ctx.lifecycle.transition_rule(
            tenant_id=principal.tenant_id,
            rule_id=rule_id,
            version=version,
            transition_id=transition_id,
            req=req,
            reviewer_id=principal.subject,
        )
        return TransitionResponse(rule=rule, transition=transition, created=created)

    # 6. POST /v1/evaluations [host]
    @router.post(
        "/evaluations",
        operation_id="evaluate_rule",
        tags=["evaluations"],
        status_code=200,
        response_model=EvaluationResponse,
    )
    def post_evaluations(
        req: EvaluationRequest,
        principal: _HostPrincipal,
    ) -> EvaluationResponse:
        t0 = time.perf_counter()
        result = ctx.evaluator.evaluate(principal.tenant_id, req)
        duration_ms = (time.perf_counter() - t0) * 1000.0

        ctx.metrics.inc_evaluation(result.decision.value, result.reason.value)
        ctx.metrics.observe_evaluation_ms(duration_ms)
        if result.source_id is not None and result.source_revision is not None:
            src_rev = ctx.repo.get_source_revision(
                principal.tenant_id, result.source_id, result.source_revision
            )
            if src_rev is not None:
                age_s = max(0.0, (result.evaluated_at - src_rev.created_at).total_seconds())
                ctx.metrics.observe_source_age_seconds(age_s)
        return result

    # 7. POST /v1/events [event_producer]
    @router.post(
        "/events",
        operation_id="ingest_event",
        tags=["events"],
        status_code=202,
        response_model=EventIngestResponse,
        responses={
            200: {"model": EventIngestResponse, "description": "Duplicate event acknowledged"},
            202: {"model": EventIngestResponse, "description": "Event accepted and persisted"},
            409: {"model": ErrorEnvelope, "description": "Event key collision or sequence conflict"},
        },
    )
    def post_events(
        req: EventEnvelope,
        response: Response,
        principal: _EventProducerPrincipal,
    ) -> EventIngestResponse:
        result = ctx.event_service.ingest_event(
            event=req,
            principal_tenant_id=principal.tenant_id,
            principal_subject=principal.subject,
            principal_producer=principal.producer,
            endpoint="/v1/events",
        )
        response.status_code = 202 if result.status == "ACCEPTED" else 200
        return EventIngestResponse(status=result.status, event_id=result.event_id)

    # 8. GET /v1/rules/{rule_id}/versions/{version}/constraint-package [host, reviewer, auditor]
    @router.get(
        "/rules/{rule_id}/versions/{version}/constraint-package",
        operation_id="export_constraint_package",
        tags=["rules"],
        status_code=200,
        response_model=ConstraintPackage,
        responses={
            404: {"model": ErrorEnvelope, "description": "Rule version not found"},
            409: {"model": ErrorEnvelope, "description": "Rule not ACTIVE or source stale"},
        },
    )
    def get_constraint_package(
        rule_id: str,
        version: PathVersion,
        principal: _HostReviewerAuditorPrincipal,
    ) -> ConstraintPackage:
        return export_constraint_package(
            repo=ctx.repo,
            clock=ctx.clock,
            tenant_id=principal.tenant_id,
            rule_id=rule_id,
            version=version,
            signing_key=ctx.guard_signing_key,
            key_id=ctx.guard_key_id,
        )

    # 9. POST /v1/cohorts [reviewer]
    @router.post(
        "/cohorts",
        operation_id="create_cohort",
        tags=["cohorts"],
        status_code=201,
        response_model=CohortRecord,
        responses={
            409: {"model": ErrorEnvelope, "description": "Cohort already exists"},
        },
    )
    def post_cohorts(
        req: CohortCreateRequest,
        principal: _ReviewerPrincipal,
    ) -> CohortRecord:
        now = ctx.clock.now()
        cohort_dict = req.model_dump(mode="python")
        cohort_dict["status"] = CohortStatus.FROZEN.value
        cohort_dict["summary"] = None
        cohort_dict["created_by"] = principal.subject
        cohort_dict["created_at"] = now
        cohort_dict["updated_at"] = now
        created = ctx.repo.create_cohort(principal.tenant_id, cohort_dict)
        return CohortRecord.model_validate(created)

    # 10. POST /v1/cohorts/{cohort_id}/pairs [reviewer]
    @router.post(
        "/cohorts/{cohort_id}/pairs",
        operation_id="add_cohort_pairs",
        tags=["cohorts"],
        status_code=200,
        response_model=CohortPairsResponse,
        responses={
            404: {"model": ErrorEnvelope, "description": "Cohort not found"},
            409: {"model": ErrorEnvelope, "description": "Cohort sealed or duplicate pair"},
        },
    )
    def post_cohort_pairs(
        cohort_id: str,
        req: CohortPairsRequest,
        principal: _ReviewerPrincipal,
    ) -> CohortPairsResponse:
        added = ctx.repo.add_pairs(
            tenant_id=principal.tenant_id,
            cohort_id=cohort_id,
            pairs=req.pairs,
            now=ctx.clock.now(),
        )
        critical_scored = sum(
            1
            for pair in req.pairs
            if pair.critical_regression and pair.split in (PairSplit.EVAL, PairSplit.HOLDOUT)
        )
        if critical_scored > 0:
            cohort = ctx.repo.get_cohort(principal.tenant_id, cohort_id)
            if cohort is not None:
                rule = ctx.repo.get_rule_version(
                    principal.tenant_id,
                    str(cohort["rule_id"]),
                    int(cohort["candidate_version"]),
                )
                if rule is not None and rule.state == RuleState.ACTIVE:
                    ctx.metrics.inc_shadow_regression(amount=critical_scored)
        return CohortPairsResponse(cohort_id=cohort_id, added=added)

    # 11. POST /v1/cohorts/{cohort_id}/finalize [reviewer]
    @router.post(
        "/cohorts/{cohort_id}/finalize",
        operation_id="finalize_cohort",
        tags=["cohorts"],
        status_code=202,
        response_model=CohortFinalizeResponse,
        responses={
            404: {"model": ErrorEnvelope, "description": "Cohort not found"},
            409: {"model": ErrorEnvelope, "description": "Cohort already sealed"},
        },
    )
    def post_cohort_finalize(
        cohort_id: str,
        principal: _ReviewerPrincipal,
    ) -> CohortFinalizeResponse:
        job = ctx.repo.finalize_cohort_atomic(
            tenant_id=principal.tenant_id,
            cohort_id=cohort_id,
            now=ctx.clock.now(),
        )
        return CohortFinalizeResponse(job_id=job.job_id, cohort_id=cohort_id, status="SEALED")

    # 12. GET /v1/cohorts/{cohort_id} [reviewer, auditor]
    @router.get(
        "/cohorts/{cohort_id}",
        operation_id="get_cohort",
        tags=["cohorts"],
        status_code=200,
        response_model=CohortRecord,
        responses={
            404: {"model": ErrorEnvelope, "description": "Cohort not found"},
        },
    )
    def get_cohort(
        cohort_id: str,
        principal: _ReviewerAuditorPrincipal,
    ) -> CohortRecord:
        cohort = ctx.repo.get_cohort(principal.tenant_id, cohort_id)
        if cohort is None:
            raise NotFoundError("COHORT_NOT_FOUND", f"Cohort {cohort_id!r} not found")
        return CohortRecord.model_validate(cohort)

    # 13. POST /v1/pawl/experiments [reviewer]
    @router.post(
        "/pawl/experiments",
        operation_id="create_pawl_experiment",
        tags=["pawl"],
        status_code=201,
        response_model=PawlExperimentRecord,
        responses={
            409: {"model": ErrorEnvelope, "description": "Experiment already exists"},
        },
    )
    def post_pawl_experiments(
        req: PawlExperimentCreateRequest,
        principal: _ReviewerPrincipal,
    ) -> PawlExperimentRecord:
        return ctx.pawl_watchdog.register_experiment(
            tenant_id=principal.tenant_id,
            req=req,
            actor=principal.subject,
        )

    # 14. POST /v1/pawl/experiments/{experiment_id}/trials [reviewer]
    @router.post(
        "/pawl/experiments/{experiment_id}/trials",
        operation_id="record_pawl_trial",
        tags=["pawl"],
        status_code=201,
        response_model=PawlTrialResponse,
        responses={
            200: {"model": PawlTrialResponse, "description": "Outcome recorded on existing assignment"},
            201: {"model": PawlTrialResponse, "description": "New trial assignment recorded"},
            404: {"model": ErrorEnvelope, "description": "Experiment not found"},
            409: {"model": ErrorEnvelope, "description": "Trial or assignment conflict"},
        },
    )
    def post_pawl_trials(
        experiment_id: str,
        req: PawlTrialInput,
        response: Response,
        principal: _ReviewerPrincipal,
        enqueue_check: _EnqueueCheckQuery = False,
    ) -> PawlTrialResponse:
        existed = False
        if req.reward is not None:
            existed = any(
                int(row["assignment_seq"]) == req.assignment_seq
                for row in ctx.repo.list_pawl_trials(principal.tenant_id, experiment_id)
            )
        trial_row = ctx.pawl_watchdog.record_trial(
            tenant_id=principal.tenant_id,
            experiment_id=experiment_id,
            trial=req,
            actor=principal.subject,
        )
        check_job_id: str | None = None
        if enqueue_check:
            job = ctx.repo.enqueue_job(
                tenant_id=principal.tenant_id,
                job_type=JobType.PAWL_CHECK.value,
                payload={"experiment_id": experiment_id},
                now=ctx.clock.now(),
            )
            check_job_id = job.job_id

        response.status_code = 200 if existed else 201
        return PawlTrialResponse(**trial_row, check_job_id=check_job_id)

    # 15. GET /v1/pawl/certificates/{subject_kind}/{subject_id} [host, reviewer, auditor]
    @router.get(
        "/pawl/certificates/{subject_kind}/{subject_id}",
        operation_id="list_pawl_certificates",
        tags=["pawl"],
        status_code=200,
        response_model=PawlCertificateListResponse,
    )
    def get_pawl_certificates(
        subject_kind: Literal["RULE", "SKILL"],
        subject_id: str,
        principal: _HostReviewerAuditorPrincipal,
    ) -> PawlCertificateListResponse:
        certs = ctx.repo.list_pawl_certificates(principal.tenant_id, subject_kind, subject_id)
        return PawlCertificateListResponse(items=certs)

    # 16. POST /v1/jobs/drift-probe [reviewer]
    @router.post(
        "/jobs/drift-probe",
        operation_id="enqueue_drift_probe",
        tags=["jobs"],
        status_code=202,
        response_model=DriftProbeEnqueueResponse,
    )
    def post_drift_probe(
        principal: _ReviewerPrincipal,
        req: _OptionalDriftProbeBody = None,
    ) -> DriftProbeEnqueueResponse:
        source_id = "*" if req is None or req.source_id is None else req.source_id
        job = ctx.repo.enqueue_job(
            tenant_id=principal.tenant_id,
            job_type=JobType.DRIFT_PROBE.value,
            payload={"source_id": source_id},
            now=ctx.clock.now(),
        )
        return DriftProbeEnqueueResponse(
            job_id=job.job_id,
            job_type="DRIFT_PROBE",
            status="PENDING",
        )

    # 17. GET /v1/security/rejections [auditor]
    @router.get(
        "/security/rejections",
        operation_id="list_security_rejections",
        tags=["security"],
        status_code=200,
        response_model=SecurityRejectionListResponse,
    )
    def get_security_rejections(
        principal: _AuditorPrincipal,
        limit: QueryLimit = 100,
    ) -> SecurityRejectionListResponse:
        items = ctx.repo.list_security_rejections(principal.tenant_id, limit=limit)
        return SecurityRejectionListResponse(items=items)

    return router


def build_operational_router(ctx: ApiContext) -> APIRouter:
    """Build unauthenticated operational routes (/healthz and /metrics)."""
    router = APIRouter(tags=["operational"])

    # 18. GET /healthz [unauthenticated]
    @router.get(
        "/healthz",
        operation_id="healthz",
        status_code=200,
        response_model=HealthResponse,
    )
    def get_healthz() -> HealthResponse:
        return HealthResponse(status="ok")

    # 19. GET /metrics [unauthenticated]
    @router.get(
        "/metrics",
        operation_id="metrics",
        status_code=200,
        response_class=_PrometheusResponse,
        responses={
            200: {
                "description": "Prometheus metrics exposition",
            }
        },
    )
    def get_metrics() -> _PrometheusResponse:
        return _PrometheusResponse(content=ctx.metrics.render_prometheus())

    return router


__all__ = [
    "ApiContext",
    "CohortFinalizeResponse",
    "CohortPairsRequest",
    "CohortPairsResponse",
    "CohortRecord",
    "DriftProbeEnqueueResponse",
    "DriftProbeRequest",
    "ErrorDetail",
    "ErrorEnvelope",
    "EventIngestResponse",
    "HealthResponse",
    "PawlCertificateListResponse",
    "PawlTrialResponse",
    "QuarantinedRuleSummary",
    "RuleDetailResponse",
    "SecurityRejectionListResponse",
    "SourceGetResponse",
    "SourcePublishResponse",
    "TransitionResponse",
    "build_operational_router",
    "build_v1_router",
]
