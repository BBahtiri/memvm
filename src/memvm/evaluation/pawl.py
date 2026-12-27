"""PAWL anytime-valid watchdog: server-registered experiments, contiguous prefix & sidecars."""

from __future__ import annotations

import json
import math
import os
import re
import uuid
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from memvm.core.canonical import format_utc, normalize_utc, sha256_digest
from memvm.core.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ValidationError,
)
from memvm.core.models import (
    MAX_OUTCOME_DELAY_SECONDS,
    CSMethod,
    PawlCertificateRecord,
    PawlDecision,
    PawlDiagnostic,
    PawlExperimentCreateRequest,
    PawlExperimentRecord,
    PawlTrialInput,
    SecurityRejectionRecord,
    TrialMode,
)
from memvm.evaluation.confidence import (
    CSResult,
    howard_empirical_bernstein_cs,
    wsr_empirical_bernstein_cs,
)
from memvm.storage.protocol import (
    Clock,
    StorageRepository,
    SystemClock,
    bound_identifier,
)

_SAFE_SKILL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")
_NORM_TOLERANCE = 1e-12


def _compute_matured_at(now: datetime, outcome_delay_s: float) -> datetime:
    """Compute outcome maturation timestamp while guarding against range/timedelta OverflowError."""
    if (
        type(outcome_delay_s) is bool
        or not isinstance(outcome_delay_s, (int, float))
        or not math.isfinite(outcome_delay_s)
        or outcome_delay_s < 0.0
        or outcome_delay_s > MAX_OUTCOME_DELAY_SECONDS
    ):
        raise ValidationError(
            "INVALID_OUTCOME_DELAY",
            f"outcome_delay_s must be between 0 and {MAX_OUTCOME_DELAY_SECONDS:g} seconds",
        )
    try:
        return now + timedelta(seconds=float(outcome_delay_s))
    except OverflowError as exc:
        raise ValidationError(
            "INVALID_OUTCOME_DELAY",
            "outcome_delay_s overflows representable UTC timestamp range",
        ) from exc


def _prob_within_q_bounds(withholding_prob: float, q_min: float) -> bool:
    """Exact decimal check for ``q_min <= withholding_prob <= 1 - q_min``."""
    q_dec = Decimal(str(withholding_prob))
    q_min_dec = Decimal(str(q_min))
    return q_min_dec <= q_dec <= (Decimal(1) - q_min_dec)


def _validate_safe_skill_id(skill_id: str) -> str:
    """Reject path traversal, path separators, control characters, and hidden segments."""
    if (
        not isinstance(skill_id, str)
        or not skill_id
        or "/" in skill_id
        or "\\" in skill_id
        or ".." in skill_id
        or "\x00" in skill_id
        or not _SAFE_SKILL_ID_RE.fullmatch(skill_id)
    ):
        raise ValidationError(
            "INVALID_SKILL_ID",
            f"skill_id {skill_id!r} must be a single safe identifier without path traversal",
        )
    return skill_id


def _ensure_within_dir(base_dir: Path, target: Path) -> Path:
    base_resolved = base_dir.resolve()
    target_resolved = target.resolve()
    if not target_resolved.is_relative_to(base_resolved):
        raise ValidationError(
            "INVALID_SKILL_ID",
            "Resolved skill artifact path escapes skills_dir",
        )
    return target_resolved


def compute_skill_revision_digest(skills_dir: Path, skill_id: str) -> str:
    """Compute the SHA-256 revision digest of ``<skills_dir>/<skill_id>/SKILL.md``."""
    safe_id = _validate_safe_skill_id(skill_id)
    base_dir = Path(skills_dir)
    skill_md = base_dir / safe_id / "SKILL.md"
    _ensure_within_dir(base_dir, skill_md)
    if not skill_md.is_file():
        raise NotFoundError(
            "SKILL_FILE_NOT_FOUND",
            f"Skill definition not found at {skill_md}",
        )
    return sha256_digest(skill_md.read_bytes())


class PawlWatchdog:
    """Anytime-valid PAWL watchdog operating over server-registered experiments and contiguous prefixes."""

    def __init__(self, repo: StorageRepository, clock: Clock | None = None) -> None:
        self.repo = repo
        self.clock: Clock = SystemClock() if clock is None else clock

    def register_experiment(
        self,
        tenant_id: str,
        req: PawlExperimentCreateRequest,
        actor: str,
    ) -> PawlExperimentRecord:
        """Register an immutable PAWL experiment contract pinning mode, bounds, and auth."""
        if req.mode == TrialMode.PAIRED:
            scale_bound = 1.0
        elif req.mode == TrialMode.IPW_WITHHOLDING:
            scale_bound = 1.0 / req.q_min
        else:
            raise ValidationError("INVALID_TRIAL_MODE", f"Unsupported PAWL mode: {req.mode!r}")

        record = PawlExperimentRecord(
            tenant_id=tenant_id,
            experiment_id=req.experiment_id,
            subject_kind=req.subject_kind,
            subject_id=req.subject_id,
            subject_revision_digest=req.subject_revision_digest,
            mode=req.mode,
            evaluator_version=req.evaluator_version,
            assignment_policy=req.assignment_policy,
            q_min=req.q_min,
            scale_bound=scale_bound,
            alpha=req.alpha,
            error_scope="PER_EXPERIMENT",
            min_samples=req.min_samples,
            authorized=req.authorized,
            created_by=actor,
            created_at=self.clock.now(),
        )
        return self.repo.register_pawl_experiment(tenant_id, record)

    def _find_existing_trial(
        self, tenant_id: str, experiment_id: str, assignment_seq: int
    ) -> dict[str, Any] | None:
        for row in self.repo.list_pawl_trials(tenant_id, experiment_id):
            if int(row["assignment_seq"]) == assignment_seq:
                return row
        return None

    @staticmethod
    def _verify_frozen_assignment(existing: dict[str, Any], trial: PawlTrialInput) -> None:
        if (
            existing["trial_id"] != trial.trial_id
            or bool(existing["eligible"]) != trial.eligible
            or bool(existing["withheld"]) != trial.withheld
            or abs(float(existing["withholding_prob"]) - trial.withholding_prob) > _NORM_TOLERANCE
            or abs(float(existing["baseline_score"]) - trial.baseline_score) > _NORM_TOLERANCE
        ):
            raise ConflictError(
                "ASSIGNMENT_IMMUTABLE",
                (
                    f"Pre-action assignment fields for assignment_seq={trial.assignment_seq} "
                    "are immutable and cannot be modified when recording outcome"
                ),
            )

    def record_trial(
        self,
        tenant_id: str,
        experiment_id: str,
        trial: PawlTrialInput,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Record a PAWL pre-action assignment and/or outcome bound to a registered experiment.

        Enforces Spec §7.2:
        - Unknown experiment -> 404 ``EXPERIMENT_NOT_FOUND``.
        - Unauthorized ``IPW_WITHHOLDING`` rejects BOTH ``withheld=True`` and ``withheld=False``
          with one persisted sanitized ``SecurityRejectionRecord`` and 403
          ``UNAUTHORIZED_WITHHOLDING`` (``security_event=False`` per Ruling 5).
        - ``IPW_WITHHOLDING`` requires ``q_min <= withholding_prob <= 1 - q_min`` and strictly
          two-step immutable pre-action assignment before outcome.
        - ``PAIRED`` rejects ``withheld=True`` or ``withholding_prob != 0.0`` and supports either
          single-step complete submission or two-step assignment-then-outcome.
        """
        exp = self.repo.get_pawl_experiment(tenant_id, experiment_id)
        if exp is None:
            raise NotFoundError(
                "EXPERIMENT_NOT_FOUND",
                f"PAWL experiment {experiment_id!r} not found",
            )

        now = self.clock.now()
        safe_actor = actor.strip() if isinstance(actor, str) and actor.strip() else "system"

        if exp.mode == TrialMode.IPW_WITHHOLDING:
            if not exp.authorized:
                self.repo.record_security_rejection(
                    SecurityRejectionRecord(
                        rejection_id=f"rej-{uuid.uuid4().hex}",
                        auth_tenant_id=tenant_id,
                        auth_subject=bound_identifier(safe_actor, 128),
                        reason_code="UNAUTHORIZED_WITHHOLDING",
                        endpoint=bound_identifier(
                            f"/v1/pawl/experiments/{experiment_id}/trials", 256
                        ),
                        occurred_at=now,
                        sanitized_context={
                            "experiment_id": experiment_id,
                            "mode": exp.mode.value,
                            "withheld": trial.withheld,
                            "assignment_seq": trial.assignment_seq,
                        },
                    )
                )
                raise ForbiddenError(
                    "UNAUTHORIZED_WITHHOLDING",
                    f"IPW withholding experiment {experiment_id!r} is not authorized",
                    security_event=False,
                )

            if not _prob_within_q_bounds(trial.withholding_prob, exp.q_min):
                raise ValidationError(
                    "INVALID_WITHHOLDING_PROB",
                    (
                        f"withholding_prob {trial.withholding_prob} must satisfy "
                        f"{exp.q_min} <= q <= {1.0 - exp.q_min}"
                    ),
                )

            if trial.reward is None:
                return self.repo.record_pawl_assignment(
                    tenant_id,
                    experiment_id,
                    {
                        "assignment_seq": trial.assignment_seq,
                        "trial_id": trial.trial_id,
                        "eligible": trial.eligible,
                        "withholding_prob": trial.withholding_prob,
                        "withheld": trial.withheld,
                        "baseline_score": trial.baseline_score,
                        "assigned_at": now,
                        "outcome_recorded": False,
                        "reward": None,
                        "critical_regression": False,
                        "outcome_delay_s": 0.0,
                        "recorded_at": None,
                        "outcome_matured_at": None,
                    },
                )

            existing = self._find_existing_trial(tenant_id, experiment_id, trial.assignment_seq)
            if existing is None:
                raise ConflictError(
                    "ASSIGNMENT_REQUIRED",
                    (
                        f"IPW_WITHHOLDING assignment_seq={trial.assignment_seq} requires "
                        "pre-action assignment before recording outcome"
                    ),
                )
            self._verify_frozen_assignment(existing, trial)
            matured_at = _compute_matured_at(now, trial.outcome_delay_s)
            return self.repo.record_pawl_outcome(
                tenant_id=tenant_id,
                experiment_id=experiment_id,
                assignment_seq=trial.assignment_seq,
                reward=trial.reward,
                critical_regression=trial.critical_regression,
                outcome_delay_s=trial.outcome_delay_s,
                recorded_at=now,
                outcome_matured_at=matured_at,
            )

        # PAIRED mode
        if trial.withheld or trial.withholding_prob != 0.0:
            raise ValidationError(
                "INVALID_PAIRED_TRIAL",
                "PAIRED experiment trials must have withheld=False and withholding_prob=0.0",
            )

        if trial.reward is None:
            return self.repo.record_pawl_assignment(
                tenant_id,
                experiment_id,
                {
                    "assignment_seq": trial.assignment_seq,
                    "trial_id": trial.trial_id,
                    "eligible": trial.eligible,
                    "withholding_prob": 0.0,
                    "withheld": False,
                    "baseline_score": trial.baseline_score,
                    "assigned_at": now,
                    "outcome_recorded": False,
                    "reward": None,
                    "critical_regression": False,
                    "outcome_delay_s": 0.0,
                    "recorded_at": None,
                    "outcome_matured_at": None,
                },
            )

        matured_at = _compute_matured_at(now, trial.outcome_delay_s)
        existing = self._find_existing_trial(tenant_id, experiment_id, trial.assignment_seq)
        if existing is not None:
            self._verify_frozen_assignment(existing, trial)
            return self.repo.record_pawl_outcome(
                tenant_id=tenant_id,
                experiment_id=experiment_id,
                assignment_seq=trial.assignment_seq,
                reward=trial.reward,
                critical_regression=trial.critical_regression,
                outcome_delay_s=trial.outcome_delay_s,
                recorded_at=now,
                outcome_matured_at=matured_at,
            )

        return self.repo.record_pawl_assignment(
            tenant_id,
            experiment_id,
            {
                "assignment_seq": trial.assignment_seq,
                "trial_id": trial.trial_id,
                "eligible": trial.eligible,
                "withholding_prob": 0.0,
                "withheld": False,
                "baseline_score": trial.baseline_score,
                "assigned_at": now,
                "outcome_recorded": True,
                "reward": trial.reward,
                "critical_regression": trial.critical_regression,
                "outcome_delay_s": trial.outcome_delay_s,
                "recorded_at": now,
                "outcome_matured_at": matured_at,
            },
        )

    @staticmethod
    def _normalize_prefix_observations(
        exp: PawlExperimentRecord, prefix_trials: list[dict[str, Any]]
    ) -> list[float] | None:
        """Validate evidence contract and map prefix trials to normalized X_i in [0, 1].

        Returns ``None`` if any contract invariant is violated so callers emit
        ``PROBATION / EVIDENCE_CONTRACT_ERROR`` rather than certifying from corrupt data.
        """
        if exp.mode == TrialMode.PAIRED:
            if abs(exp.scale_bound - 1.0) > 1e-9:
                return None
        elif exp.mode == TrialMode.IPW_WITHHOLDING:
            if abs(exp.scale_bound - (1.0 / exp.q_min)) > 1e-9:
                return None
            if prefix_trials and not exp.authorized:
                return None
        else:
            return None

        scale_bound = exp.scale_bound
        x_values: list[float] = []

        for trial in prefix_trials:
            reward_raw = trial["reward"]
            baseline_raw = trial["baseline_score"]
            if reward_raw is None or baseline_raw is None:
                return None
            reward = float(reward_raw)
            baseline = float(baseline_raw)
            if (
                not math.isfinite(reward)
                or not math.isfinite(baseline)
                or reward < 0.0
                or reward > 1.0
                or baseline < 0.0
                or baseline > 1.0
            ):
                return None

            if exp.mode == TrialMode.PAIRED:
                if bool(trial["withheld"]) or abs(float(trial["withholding_prob"])) > _NORM_TOLERANCE:
                    return None
                lift = reward - baseline
                x_val = (lift + 1.0) / 2.0
            else:
                q_val = float(trial["withholding_prob"])
                if not math.isfinite(q_val) or not _prob_within_q_bounds(q_val, exp.q_min):
                    return None
                w_val = 1.0 if bool(trial["withheld"]) else 0.0
                lift_hat = ((1.0 - w_val) / (1.0 - q_val) - w_val / q_val) * (reward - baseline)
                x_val = (lift_hat + scale_bound) / (2.0 * scale_bound)

            if not math.isfinite(x_val) or x_val < -_NORM_TOLERANCE or x_val > 1.0 + _NORM_TOLERANCE:
                return None
            x_values.append(min(1.0, max(0.0, x_val)))

        return x_values

    def evaluate_experiment(
        self,
        tenant_id: str,
        experiment_id: str,
        retire_threshold: float = 0.0,
        promote_threshold: float = 0.0,
        method: str | CSMethod = CSMethod.WSR_EB,
        *,
        save_certificate: bool = True,
    ) -> PawlCertificateRecord:
        """Evaluate an experiment over its contiguous assignment-ordered resolved prefix.

        Advances sequentially from ``assignment_seq = 1`` through the longest contiguous prefix
        of resolved matured (or ineligible) trials, stopping immediately at the first missing
        ``assignment_seq``, unrecorded outcome, or unmatured outcome (``outcome_matured_at > now``).
        Set ``save_certificate=False`` when computing inside a fenced background worker that will
        persist the certificate atomically via ``commit_job_result_atomic``.
        """
        try:
            cs_method = CSMethod(str(method))
        except ValueError as exc:
            raise ValidationError("INVALID_CS_METHOD", f"Unsupported CS method: {method!r}") from exc

        for threshold_name, threshold_val in (
            ("retire_threshold", retire_threshold),
            ("promote_threshold", promote_threshold),
        ):
            if (
                isinstance(threshold_val, bool)
                or not isinstance(threshold_val, (int, float))
                or not math.isfinite(float(threshold_val))
            ):
                raise ValidationError(
                    "INVALID_THRESHOLD", f"{threshold_name} must be a finite float"
                )

        exp = self.repo.get_pawl_experiment(tenant_id, experiment_id)
        if exp is None:
            raise NotFoundError(
                "EXPERIMENT_NOT_FOUND",
                f"PAWL experiment {experiment_id!r} not found",
            )

        now = normalize_utc(self.clock.now())
        trials = sorted(
            self.repo.list_pawl_trials(tenant_id, experiment_id),
            key=lambda row: int(row["assignment_seq"]),
        )

        resolved_prefix_seq = 0
        ineligible_count = 0
        pending_count = 0
        unresolved_gaps = 0
        prefix_trials: list[dict[str, Any]] = []
        prefix_broken = False
        expected_seq = 1

        for trial in trials:
            seq = int(trial["assignment_seq"])
            if seq > expected_seq:
                prefix_broken = True
                # Count each missing-sequence discontinuity once so unresolved_gaps stays
                # bounded by 2 * len(trials) and fits PostgreSQL 32-bit INT even for 64-bit seqs.
                unresolved_gaps += 1
            expected_seq = seq + 1

            if not bool(trial["eligible"]):
                ineligible_count += 1
                if not prefix_broken:
                    resolved_prefix_seq = seq
                continue

            matured_raw = trial["outcome_matured_at"]
            is_resolved = (
                bool(trial["outcome_recorded"])
                and trial["reward"] is not None
                and matured_raw is not None
                and normalize_utc(matured_raw) <= now
            )

            if not prefix_broken:
                if is_resolved:
                    prefix_trials.append(trial)
                    resolved_prefix_seq = seq
                else:
                    prefix_broken = True
                    pending_count += 1
            else:
                if is_resolved:
                    unresolved_gaps += 1
                else:
                    pending_count += 1

        # Count critical regressions across all recorded eligible trials so a known critical
        # failure can never be hidden behind an unresolved gap or allow CERTIFIED_PROMOTE.
        critical_regressions = sum(
            1
            for t in trials
            if bool(t["eligible"]) and bool(t["outcome_recorded"]) and bool(t["critical_regression"])
        )

        sample_count = len(prefix_trials)
        x_values = self._normalize_prefix_observations(exp, prefix_trials)

        decision: PawlDecision
        diagnostic_code: PawlDiagnostic | None = None
        mean_lift: float | None = None
        lcb: float | None = None
        ucb: float | None = None
        retirement_recommended = False

        if x_values is None:
            decision = PawlDecision.PROBATION
            diagnostic_code = PawlDiagnostic.EVIDENCE_CONTRACT_ERROR
        elif sample_count == 0:
            decision = PawlDecision.PROBATION
            diagnostic_code = (
                PawlDiagnostic.UNRESOLVED_PREFIX_GAP
                if unresolved_gaps > 0
                else PawlDiagnostic.UNDERPOWERED
            )
        else:
            cs: CSResult
            if cs_method == CSMethod.WSR_EB:
                cs = wsr_empirical_bernstein_cs(
                    x_values, alpha=exp.alpha, scale_bound=exp.scale_bound
                )
            else:
                cs = howard_empirical_bernstein_cs(
                    x_values, alpha=exp.alpha, scale_bound=exp.scale_bound
                )

            mean_lift = cs.mean_lift
            lcb = cs.lcb
            ucb = cs.ucb

            if cs.empty_intersection:
                decision = PawlDecision.PROBATION
                diagnostic_code = PawlDiagnostic.EMPTY_INTERSECTION
                lcb = None
                ucb = None
            elif sample_count < exp.min_samples:
                decision = PawlDecision.PROBATION
                diagnostic_code = (
                    PawlDiagnostic.UNRESOLVED_PREFIX_GAP
                    if unresolved_gaps > 0
                    else PawlDiagnostic.UNDERPOWERED
                )
            elif ucb is not None and ucb < float(retire_threshold):
                decision = PawlDecision.CERTIFIED_RETIRE
                diagnostic_code = None
                retirement_recommended = True
            elif (
                lcb is not None
                and lcb > float(promote_threshold)
                and critical_regressions == 0
            ):
                decision = PawlDecision.CERTIFIED_PROMOTE
                diagnostic_code = None
            else:
                decision = PawlDecision.PROBATION
                diagnostic_code = (
                    PawlDiagnostic.UNRESOLVED_PREFIX_GAP if unresolved_gaps > 0 else None
                )

        cert = PawlCertificateRecord(
            tenant_id=tenant_id,
            certificate_id=f"pawl-{uuid.uuid4().hex}",
            experiment_id=exp.experiment_id,
            subject_kind=exp.subject_kind,
            subject_id=exp.subject_id,
            subject_revision_digest=exp.subject_revision_digest,
            decision=decision,
            diagnostic_code=diagnostic_code,
            sample_count=sample_count,
            resolved_prefix_seq=resolved_prefix_seq,
            pending_count=pending_count,
            unresolved_gaps=unresolved_gaps,
            ineligible_count=ineligible_count,
            critical_regressions=critical_regressions,
            mean_lift=mean_lift,
            lcb=lcb,
            ucb=ucb,
            alpha=exp.alpha,
            error_scope=exp.error_scope,
            method=cs_method,
            retirement_recommended=retirement_recommended,
            issued_at=now,
        )
        if save_certificate:
            self.repo.save_pawl_certificate(tenant_id, cert)
        return cert


def _serialize_certificate(cert: PawlCertificateRecord) -> dict[str, Any]:
    return {
        "certificate_id": cert.certificate_id,
        "experiment_id": cert.experiment_id,
        "subject_kind": cert.subject_kind,
        "subject_id": cert.subject_id,
        "subject_revision_digest": cert.subject_revision_digest,
        "decision": cert.decision.value,
        "diagnostic_code": None if cert.diagnostic_code is None else cert.diagnostic_code.value,
        "sample_count": cert.sample_count,
        "resolved_prefix_seq": cert.resolved_prefix_seq,
        "pending_count": cert.pending_count,
        "unresolved_gaps": cert.unresolved_gaps,
        "ineligible_count": cert.ineligible_count,
        "critical_regressions": cert.critical_regressions,
        "mean_lift": cert.mean_lift,
        "lcb": cert.lcb,
        "ucb": cert.ucb,
        "alpha": cert.alpha,
        "error_scope": cert.error_scope,
        "method": cert.method.value,
        "retirement_recommended": cert.retirement_recommended,
        "issued_at": format_utc(cert.issued_at),
    }


def _atomic_write_text(target: Path, content: str) -> None:
    tmp_path = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, target)


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(
        target,
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n",
    )


def _inject_retirement_frontmatter(text: str, certificate_id: str) -> str:
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        end_idx: int | None = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                end_idx = idx
                break
        if end_idx is not None:
            fm_lines = [
                line
                for line in lines[1:end_idx]
                if not re.match(r"^\s*(?:memvm_status|memvm_certificate_id)\s*:", line)
            ]
            fm_lines.append("memvm_status: retired")
            fm_lines.append(f"memvm_certificate_id: {certificate_id}")
            new_lines = ["---", *fm_lines, "---", *lines[end_idx + 1 :]]
            trailing = newline if text.endswith(("\n", "\r\n")) else ""
            return newline.join(new_lines) + trailing

    header = (
        f"---{newline}"
        f"memvm_status: retired{newline}"
        f"memvm_certificate_id: {certificate_id}{newline}"
        f"---{newline}{newline}"
    )
    return header + text


def write_skill_watchdog_artifacts(
    skills_dir: Path,
    cert: PawlCertificateRecord,
    apply_frontmatter: bool = False,
) -> Path:
    """Write non-destructive PAWL watchdog sidecar files under ``<skills_dir>/.memvm/``.

    - Always updates ``<skills_dir>/.memvm/status.json`` with the skill's latest certificate.
    - On ``CERTIFIED_RETIRE``, writes ``<skills_dir>/.memvm/retirements/<skill_id>.retirement.json``
      and returns its path (otherwise returns the ``status.json`` path).
    - Leaves ``<skills_dir>/<skill_id>/SKILL.md`` strictly untouched unless
      ``apply_frontmatter=True`` AND ``cert.decision == PawlDecision.CERTIFIED_RETIRE``,
      in which case an original ``SKILL.md.bak`` backup is preserved (created atomically only
      if absent) before atomically updating ``SKILL.md`` with YAML frontmatter.
    """
    safe_skill_id = _validate_safe_skill_id(cert.subject_id)
    base_dir = Path(skills_dir)
    memvm_dir = base_dir / ".memvm"
    _ensure_within_dir(base_dir, memvm_dir)
    memvm_dir.mkdir(parents=True, exist_ok=True)
    _ensure_within_dir(base_dir, memvm_dir)

    cert_payload = _serialize_certificate(cert)

    # Update .memvm/status.json preserving other skills
    status_path = memvm_dir / "status.json"
    _ensure_within_dir(base_dir, status_path)
    existing_status: dict[str, Any] = {"skills": {}}
    if status_path.is_file():
        loaded = json.loads(status_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and isinstance(loaded.get("skills"), dict):
            existing_status = loaded
    existing_status.setdefault("skills", {})[safe_skill_id] = cert_payload
    existing_status["updated_at"] = format_utc(cert.issued_at)
    _atomic_write_json(status_path, existing_status)

    if cert.decision != PawlDecision.CERTIFIED_RETIRE:
        return status_path

    retirements_dir = memvm_dir / "retirements"
    _ensure_within_dir(base_dir, retirements_dir)
    retirements_dir.mkdir(parents=True, exist_ok=True)
    _ensure_within_dir(base_dir, retirements_dir)
    retirement_path = retirements_dir / f"{safe_skill_id}.retirement.json"
    _ensure_within_dir(base_dir, retirement_path)
    _atomic_write_json(retirement_path, cert_payload)

    if apply_frontmatter:
        skill_md = base_dir / safe_skill_id / "SKILL.md"
        _ensure_within_dir(base_dir, skill_md)
        if skill_md.is_file():
            original_text = skill_md.read_text(encoding="utf-8")
            backup_path = skill_md.with_name("SKILL.md.bak")
            _ensure_within_dir(base_dir, backup_path)
            if not backup_path.exists():
                _atomic_write_text(backup_path, original_text)
            updated_text = _inject_retirement_frontmatter(original_text, cert.certificate_id)
            _atomic_write_text(skill_md, updated_text)

    return retirement_path


__all__ = [
    "PawlWatchdog",
    "compute_skill_revision_digest",
    "write_skill_watchdog_artifacts",
]
