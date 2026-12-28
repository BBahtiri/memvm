"""Fenced leased background evaluation worker (EVAL_COHORT, PAWL_CHECK, DRIFT_PROBE)."""

from __future__ import annotations

import math
import random
import threading
import time
from collections.abc import Callable
from typing import Any

from memvm.core.canonical import format_utc
from memvm.core.errors import MemVMError, NotFoundError, ValidationError
from memvm.core.models import (
    IDENTIFIER_RE,
    INT64_MAX,
    CohortStatus,
    CSMethod,
    JobStatus,
    JobType,
    PawlDecision,
    RuleState,
    WorkerJobRecord,
)
from memvm.evaluation.pairs import score_cohort
from memvm.evaluation.pawl import PawlWatchdog
from memvm.observability.metrics import MetricsRegistry, emit_structured_log, start_span
from memvm.storage.protocol import (
    Clock,
    JobEffectBatch,
    StorageRepository,
    SystemClock,
    bound_identifier,
)

JobHandler = Callable[[WorkerJobRecord], tuple[dict[str, Any], JobEffectBatch]]

_PERMANENT_REJECT_ERRORS: tuple[type[Exception], ...] = (
    KeyError,
    ValueError,
    TypeError,
    ValidationError,
    NotFoundError,
)
_PAWL_SYSTEM_REVIEWER_ID = "system:pawl-watchdog"
_PAWL_SYSTEM_QUARANTINE_REASON = "PAWL_CERTIFIED_RETIREMENT"
_MAX_BACKOFF_BASE_SECONDS = 300.0
_MAX_BACKOFF_JITTER_SECONDS = 5.0
_MAX_ERROR_LENGTH = 1024


def _parse_rule_subject_id(subject_id: str) -> tuple[str, int] | None:
    """Parse canonical rule subject identifier ``f"{rule_id}:v{version}"``."""
    if ":v" not in subject_id:
        return None
    rule_id, version_str = subject_id.rsplit(":v", 1)
    if not rule_id or not version_str.isascii() or not version_str.isdigit():
        return None
    if len(version_str) > 1 and version_str.startswith("0"):
        return None
    version = int(version_str)
    if version < 1 or version > INT64_MAX:
        return None
    return rule_id, version


def _format_error(exc: Exception) -> str:
    """Format a bounded single-string error message for ``worker_jobs.last_error``."""
    if isinstance(exc, MemVMError):
        raw = f"{exc.code}: {exc.message}"
    else:
        raw = f"{type(exc).__name__}: {exc}"
    if len(raw) > _MAX_ERROR_LENGTH:
        return raw[: _MAX_ERROR_LENGTH - 3] + "..."
    return raw


class EvaluationWorker:
    """Atomically fenced leased background job worker.

    Claims jobs via ``repo.lease_next_job_privileged``, computes cohort summaries, PAWL
    certificates, and drift-probe plans outside database locks, and commits ALL side effects
    atomically via ``repo.commit_job_result_atomic`` guarded by ``lease_token`` and
    ``lease_expires_at > now``.
    """

    def __init__(
        self,
        repo: StorageRepository,
        clock: Clock | None = None,
        metrics: MetricsRegistry | None = None,
        lease_seconds: int = 30,
        auto_retire_active: bool = False,
        rng_seed: int | None = None,
    ) -> None:
        if type(lease_seconds) is not int or lease_seconds < 1:
            raise ValueError("lease_seconds must be a positive integer")
        self.repo = repo
        self.clock: Clock = SystemClock() if clock is None else clock
        self.metrics = metrics
        self.lease_seconds = lease_seconds
        self.auto_retire_active = bool(auto_retire_active)
        self._rng = random.Random(rng_seed)
        self._pawl = PawlWatchdog(repo=self.repo, clock=self.clock)
        self._handlers: dict[str, JobHandler] = {
            JobType.EVAL_COHORT.value: self._handle_eval_cohort,
            JobType.PAWL_CHECK.value: self._handle_pawl_check,
            JobType.DRIFT_PROBE.value: self._handle_drift_probe,
        }

    def register_handler(
        self,
        job_type: str | JobType,
        handler: JobHandler,
    ) -> None:
        """Register or override the computation handler for ``job_type``."""
        key = job_type.value if isinstance(job_type, JobType) else job_type
        if type(key) is not str or not key.strip():
            raise ValueError("job_type must be a non-empty string")
        if not callable(handler):
            raise TypeError("handler must be callable")
        self._handlers[key] = handler

    def renew_lease(self, job: WorkerJobRecord) -> bool:
        """Extend the active lease for a leased job using its fencing token."""
        if job.lease_token is None:
            return False
        return self.repo.renew_job_lease(
            tenant_id=job.tenant_id,
            job_id=job.job_id,
            lease_token=job.lease_token,
            now=self.clock.now(),
            lease_seconds=self.lease_seconds,
        )

    def run_once(self) -> bool:
        """Claim at most one due job, compute outside DB locks, and commit fenced effects."""
        job = self.repo.lease_next_job_privileged(
            now=self.clock.now(),
            lease_seconds=self.lease_seconds,
        )
        if job is None:
            return False
        self._process_job(job)
        return True

    def run_job(self, tenant_id: str, job_id: str) -> bool:
        """Claim and execute ONLY the specified tenant-scoped job if currently due."""
        job = self.repo.lease_job_for_tenant(
            tenant_id=tenant_id,
            job_id=job_id,
            now=self.clock.now(),
            lease_seconds=self.lease_seconds,
        )
        if job is None:
            return False
        self._process_job(job)
        return True

    def run_until_idle(self, max_jobs: int = 100) -> int:
        """Drain due jobs sequentially until the queue is idle or ``max_jobs`` are processed."""
        if type(max_jobs) is not int or max_jobs < 0:
            raise ValueError("max_jobs must be a non-negative integer")
        processed = 0
        while processed < max_jobs:
            if not self.run_once():
                break
            processed += 1
        return processed

    def run_forever(
        self,
        poll_interval_s: float = 1.0,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Poll and execute due jobs until ``stop_event`` is set."""
        if type(poll_interval_s) is bool or not isinstance(poll_interval_s, (int, float)):
            raise ValueError("poll_interval_s must be a non-negative finite number")
        interval = float(poll_interval_s)
        if not math.isfinite(interval) or interval < 0.0:
            raise ValueError("poll_interval_s must be a non-negative finite number")

        while stop_event is None or not stop_event.is_set():
            try:
                if self.run_once():
                    continue
            except Exception as exc:  # noqa: BLE001 - keep daemon alive across transient poll/DB faults
                emit_structured_log(
                    "worker.loop.error",
                    error_type=type(exc).__name__,
                )
            if stop_event is not None:
                if stop_event.wait(timeout=interval):
                    break
            else:
                time.sleep(interval)

    # ------------------------------------------------------------------
    # Internal Job Dispatch, Backoff & Built-in Handlers
    # ------------------------------------------------------------------

    def _compute_backoff_seconds(self, attempts: int) -> float:
        """Compute capped exponential backoff with jitter: ``min(300, 2**attempts) + jitter``."""
        exp = min(max(int(attempts), 0), 10)
        base = min(_MAX_BACKOFF_BASE_SECONDS, float(2**exp))
        jitter = self._rng.uniform(0.0, min(_MAX_BACKOFF_JITTER_SECONDS, base * 0.25))
        return base + jitter

    def _process_job(self, job: WorkerJobRecord) -> None:
        job_type_key = job.job_type.value if isinstance(job.job_type, JobType) else str(job.job_type)
        if job.lease_token is None:
            emit_structured_log(
                "worker.job.missing_lease_token",
                job_id=job.job_id,
                job_type=job_type_key,
                attempts=job.attempts,
            )
            return

        with start_span(
            "memvm.worker.job",
            attributes={
                "job_id": job.job_id,
                "job_type": job_type_key,
                "attempts": job.attempts,
            },
        ):
            handler = self._handlers.get(job_type_key)
            if handler is None:
                self._record_failure(
                    job=job,
                    job_type_key=job_type_key,
                    error=f"UNKNOWN_JOB_TYPE: No handler registered for job_type {job_type_key!r}",
                    retry_after_s=None,
                    permanent_reject=True,
                    error_type="KeyError",
                )
                return

            try:
                handler_out = handler(job)
                if not isinstance(handler_out, tuple) or len(handler_out) != 2:
                    raise TypeError(
                        "Worker handler must return a (result_dict, JobEffectBatch) 2-tuple"
                    )
                result, effects = handler_out
                if not isinstance(result, dict):
                    raise TypeError("Worker handler result must be a dict")
                if not isinstance(effects, JobEffectBatch):
                    raise TypeError("Worker handler effects must be a JobEffectBatch")

                committed = self.repo.commit_job_result_atomic(
                    tenant_id=job.tenant_id,
                    job_id=job.job_id,
                    lease_token=job.lease_token,
                    result=result,
                    effects=effects,
                    now=self.clock.now(),
                )
            except _PERMANENT_REJECT_ERRORS as exc:
                self._record_failure(
                    job=job,
                    job_type_key=job_type_key,
                    error=_format_error(exc),
                    retry_after_s=None,
                    permanent_reject=True,
                    error_type=type(exc).__name__,
                )
                return
            except Exception as exc:  # noqa: BLE001 - transient handler boundary for backoff/parking
                retry_after_s = self._compute_backoff_seconds(job.attempts)
                self._record_failure(
                    job=job,
                    job_type_key=job_type_key,
                    error=_format_error(exc),
                    retry_after_s=retry_after_s,
                    permanent_reject=False,
                    error_type=type(exc).__name__,
                )
                return

            if committed:
                if self.metrics is not None:
                    self.metrics.inc_worker_job(job_type_key, JobStatus.COMPLETED.value)
                emit_structured_log(
                    "worker.job.completed",
                    job_id=job.job_id,
                    job_type=job_type_key,
                    attempts=job.attempts,
                )
            else:
                if self.metrics is not None:
                    self.metrics.inc_worker_job(job_type_key, "LEASE_LOST")
                emit_structured_log(
                    "worker.job.lease_lost",
                    job_id=job.job_id,
                    job_type=job_type_key,
                    attempts=job.attempts,
                )

    def _record_failure(
        self,
        *,
        job: WorkerJobRecord,
        job_type_key: str,
        error: str,
        retry_after_s: float | None,
        permanent_reject: bool,
        error_type: str,
    ) -> None:
        assert job.lease_token is not None
        final_status = self.repo.fail_job(
            tenant_id=job.tenant_id,
            job_id=job.job_id,
            lease_token=job.lease_token,
            error=error,
            retry_after_s=retry_after_s,
            permanent_reject=permanent_reject,
            now=self.clock.now(),
        )
        if final_status is not None:
            if self.metrics is not None:
                self.metrics.inc_worker_job(job_type_key, final_status)
            emit_structured_log(
                "worker.job.failed",
                job_id=job.job_id,
                job_type=job_type_key,
                status=final_status,
                attempts=job.attempts,
                error_type=error_type,
            )
        else:
            if self.metrics is not None:
                self.metrics.inc_worker_job(job_type_key, "LEASE_LOST")
            emit_structured_log(
                "worker.job.lease_lost",
                job_id=job.job_id,
                job_type=job_type_key,
                attempts=job.attempts,
                error_type=error_type,
            )

    def _handle_eval_cohort(
        self, job: WorkerJobRecord
    ) -> tuple[dict[str, Any], JobEffectBatch]:
        if "cohort_id" not in job.payload:
            raise KeyError("Missing required payload key 'cohort_id'")
        cohort_id = job.payload["cohort_id"]
        if type(cohort_id) is not str or not cohort_id.strip():
            raise ValueError("Payload 'cohort_id' must be a non-empty string")

        cohort = self.repo.get_cohort(job.tenant_id, cohort_id)
        if cohort is None:
            raise NotFoundError("COHORT_NOT_FOUND", f"Cohort {cohort_id!r} not found")
        if cohort.get("status") != CohortStatus.SEALED.value:
            raise ValidationError(
                "COHORT_NOT_SEALED",
                f"Cohort {cohort_id!r} must be SEALED before evaluation",
            )

        rule_id = str(cohort["rule_id"])
        candidate_version = int(cohort["candidate_version"])
        cohort_pairs = self.repo.list_pairs(job.tenant_id, cohort_id)
        all_rule_pairs = self.repo.list_pairs_for_rule(job.tenant_id, rule_id, candidate_version)
        extra_pairs = [p for p in all_rule_pairs if p.get("cohort_id") != cohort_id]

        summary = score_cohort(
            cohort_pairs,
            decision_threshold=float(cohort["decision_threshold"]),
            min_pairs=int(cohort["min_pairs"]),
            extra_pairs_for_leakage=extra_pairs,
            expected_sample_count=int(cohort["sample_count"]),
        )
        result: dict[str, Any] = {
            "cohort_id": cohort_id,
            "rule_id": rule_id,
            "candidate_version": candidate_version,
            "summary": summary,
        }
        effects = JobEffectBatch(
            cohort_update={
                "cohort_id": cohort_id,
                "status": CohortStatus.COMPLETED.value,
                "summary": summary,
            }
        )
        return result, effects

    def _handle_pawl_check(
        self, job: WorkerJobRecord
    ) -> tuple[dict[str, Any], JobEffectBatch]:
        if "experiment_id" not in job.payload:
            raise KeyError("Missing required payload key 'experiment_id'")
        experiment_id = job.payload["experiment_id"]
        if type(experiment_id) is not str or not experiment_id.strip():
            raise ValueError("Payload 'experiment_id' must be a non-empty string")

        retire_threshold = job.payload.get("retire_threshold", 0.0)
        promote_threshold = job.payload.get("promote_threshold", 0.0)
        method = job.payload.get("method", CSMethod.WSR_EB.value)

        cert = self._pawl.evaluate_experiment(
            tenant_id=job.tenant_id,
            experiment_id=experiment_id,
            retire_threshold=retire_threshold,
            promote_threshold=promote_threshold,
            method=method,
            save_certificate=False,
        )

        system_quarantine_rule: dict[str, Any] | None = None
        if (
            self.auto_retire_active
            and cert.decision == PawlDecision.CERTIFIED_RETIRE
            and cert.subject_kind == "RULE"
        ):
            parsed = _parse_rule_subject_id(cert.subject_id)
            if parsed is not None:
                rule_id, version = parsed
                rule = self.repo.get_rule_version(job.tenant_id, rule_id, version)
                if rule is not None and rule.state == RuleState.ACTIVE:
                    system_quarantine_rule = {
                        "rule_id": rule_id,
                        "version": version,
                        "reviewer_id": _PAWL_SYSTEM_REVIEWER_ID,
                        "reason": _PAWL_SYSTEM_QUARANTINE_REASON,
                        "review_id": bound_identifier(f"system:pawl:{cert.certificate_id}", 128),
                    }

        result: dict[str, Any] = {
            "experiment_id": experiment_id,
            "certificate_id": cert.certificate_id,
            "subject_kind": cert.subject_kind,
            "subject_id": cert.subject_id,
            "decision": cert.decision.value,
            "diagnostic_code": (
                None if cert.diagnostic_code is None else cert.diagnostic_code.value
            ),
            "sample_count": cert.sample_count,
            "resolved_prefix_seq": cert.resolved_prefix_seq,
            "retirement_recommended": cert.retirement_recommended,
            "auto_quarantine_requested": system_quarantine_rule is not None,
        }
        effects = JobEffectBatch(
            pawl_certificate=cert,
            system_quarantine_rule=system_quarantine_rule,
        )
        return result, effects

    def _handle_drift_probe(
        self, job: WorkerJobRecord
    ) -> tuple[dict[str, Any], JobEffectBatch]:
        raw_source_id = job.payload.get("source_id")
        if raw_source_id is None or raw_source_id == "*":
            return (
                {
                    "source_id": "*",
                    "sweep_all": True,
                    "probed_at": format_utc(self.clock.now()),
                },
                JobEffectBatch(quarantine_expired_all=True),
            )

        if type(raw_source_id) is not str or not IDENTIFIER_RE.fullmatch(raw_source_id):
            raise ValueError(
                "Payload 'source_id' must be None, '*', or a valid safe identifier"
            )

        return (
            {
                "source_id": raw_source_id,
                "sweep_all": False,
                "probed_at": format_utc(self.clock.now()),
            },
            JobEffectBatch(quarantine_expired_source_id=raw_source_id),
        )


__all__ = ["EvaluationWorker", "JobHandler"]
