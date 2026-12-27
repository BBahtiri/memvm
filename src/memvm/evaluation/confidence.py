"""Anytime-valid confidence sequences: WSR Theorem 2 (authoritative) & Howard stitched CS."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from memvm.core.errors import ValidationError
from memvm.core.models import CSMethod


@dataclass(frozen=True)
class CSResult:
    """Result of evaluating an anytime-valid confidence sequence on normalized [0, 1] observations."""

    sample_count: int
    mean_lift: float | None
    lcb: float | None
    ucb: float | None
    alpha: float
    method: CSMethod
    empty_intersection: bool = False


def _validate_finite_float(value: float, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError("INVALID_CS_PARAMETERS", f"{name} must be a finite float")
    out = float(value)
    if not math.isfinite(out):
        raise ValidationError("INVALID_CS_PARAMETERS", f"{name} must be a finite float")
    return out


def _validate_observations(x_values: Sequence[float]) -> list[float]:
    validated: list[float] = []
    for idx, raw in enumerate(x_values):
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValidationError(
                "INVALID_OBSERVATION",
                f"Observation at index {idx} must be a finite float in [0, 1]",
            )
        val = float(raw)
        if not math.isfinite(val) or val < 0.0 or val > 1.0:
            raise ValidationError(
                "INVALID_OBSERVATION",
                f"Observation at index {idx} ({val}) is outside [0, 1]",
            )
        validated.append(val)
    return validated


def riemann_zeta(s: float) -> float:
    """Evaluate the Riemann zeta function zeta(s) for real s > 1 via Euler-Maclaurin summation.

    With cutoff N = 100 and four Bernoulli correction terms (B_2..B_8), relative error is
    below 1e-15 across all real s > 1 (e.g., zeta(1.4) = 3.1055472779775806).
    """
    s_val = _validate_finite_float(s, name="s")
    if s_val <= 1.0:
        raise ValidationError("INVALID_CS_PARAMETERS", "s must be strictly greater than 1.0")

    cutoff = 100
    total = sum(n ** (-s_val) for n in range(1, cutoff))
    total += (cutoff ** (1.0 - s_val)) / (s_val - 1.0)
    total += 0.5 * (cutoff ** (-s_val))

    # B_{2k} / (2k)! for k = 1, 2, 3, 4
    bernoulli_over_fact = (
        (1, 1.0 / 12.0),
        (2, -1.0 / 720.0),
        (3, 1.0 / 30240.0),
        (4, -1.0 / 1209600.0),
    )
    for k, coeff in bernoulli_over_fact:
        rising = 1.0
        for j in range(2 * k - 1):
            rising *= s_val + j
        total += coeff * rising * (cutoff ** (-(s_val + 2 * k - 1)))
    return total


def wsr_empirical_bernstein_cs(
    x_values: Sequence[float],
    alpha: float = 0.05,
    scale_bound: float = 1.0,
    c: float = 0.5,
) -> CSResult:
    """Waudby-Smith & Ramdas (2024) §3.2 Theorem 2 predictable plug-in Empirical-Bernstein CS.

    Accepts normalized observations ``x_values`` in ``[0, 1]`` where ``0`` represents lift
    ``-scale_bound``, ``0.5`` represents lift ``0``, and ``1`` represents lift ``+scale_bound``.
    Detects non-stationary empty intersections (``L_t > U_t``) and suppresses bounds with
    ``empty_intersection=True, lcb=None, ucb=None``.
    """
    alpha_val = _validate_finite_float(alpha, name="alpha")
    if not (0.0 < alpha_val < 1.0):
        raise ValidationError("INVALID_CS_PARAMETERS", "alpha must be in (0, 1)")

    bound_val = _validate_finite_float(scale_bound, name="scale_bound")
    if bound_val <= 0.0:
        raise ValidationError("INVALID_CS_PARAMETERS", "scale_bound must be > 0")

    c_val = _validate_finite_float(c, name="c")
    if not (0.0 < c_val < 1.0):
        raise ValidationError("INVALID_CS_PARAMETERS", "c must be in (0, 1)")

    xs = _validate_observations(x_values)
    n = len(xs)
    if n == 0:
        return CSResult(
            sample_count=0,
            mean_lift=None,
            lcb=None,
            ucb=None,
            alpha=alpha_val,
            method=CSMethod.WSR_EB,
            empty_intersection=False,
        )

    log_two_over_alpha = math.log(2.0 / alpha_val)
    lower = 0.0
    upper = 1.0
    sum_x = 0.0
    sum_sq_sigma = 0.0
    sum_lam = 0.0
    sum_lam_x = 0.0
    sum_v_psi = 0.0

    for idx, x in enumerate(xs):
        t = idx + 1
        mu_prev = (0.5 + sum_x) / t
        sigma_sq_prev = (0.25 + sum_sq_sigma) / t
        lam = min(
            c_val,
            math.sqrt((2.0 * log_two_over_alpha) / (sigma_sq_prev * t * math.log(1.0 + t))),
        )
        psi_e = -math.log(1.0 - lam) - lam
        v_t = (x - mu_prev) ** 2

        sum_lam += lam
        sum_lam_x += lam * x
        sum_v_psi += v_t * psi_e

        mu_w = sum_lam_x / sum_lam
        margin = (log_two_over_alpha + sum_v_psi) / sum_lam

        lower = max(lower, max(0.0, mu_w - margin))
        upper = min(upper, min(1.0, mu_w + margin))

        sum_x += x
        mu_cur = (0.5 + sum_x) / (t + 1)
        sum_sq_sigma += (x - mu_cur) ** 2

    mean_lift = 2.0 * bound_val * (sum_x / n) - bound_val
    if lower > upper:
        return CSResult(
            sample_count=n,
            mean_lift=mean_lift,
            lcb=None,
            ucb=None,
            alpha=alpha_val,
            method=CSMethod.WSR_EB,
            empty_intersection=True,
        )

    return CSResult(
        sample_count=n,
        mean_lift=mean_lift,
        lcb=2.0 * bound_val * lower - bound_val,
        ucb=2.0 * bound_val * upper - bound_val,
        alpha=alpha_val,
        method=CSMethod.WSR_EB,
        empty_intersection=False,
    )


def howard_empirical_bernstein_cs(
    x_values: Sequence[float],
    alpha: float = 0.05,
    scale_bound: float = 1.0,
    eta: float = 2.0,
    s: float = 1.4,
    m_start: float = 1.0,
) -> CSResult:
    """Howard et al. (2021) Theorem 1 polynomial-stitched Empirical-Bernstein CS (cross-check).

    Explicit defaults from Spec §7.2: ``eta=2.0``, ``s=1.4``, ``m_start=1.0``, equal two-sided
    ``alpha/2`` allocation, and scale factor ``c_sub=1.0`` on ``[0, 1]``-bounded observations.
    """
    alpha_val = _validate_finite_float(alpha, name="alpha")
    if not (0.0 < alpha_val < 1.0):
        raise ValidationError("INVALID_CS_PARAMETERS", "alpha must be in (0, 1)")

    bound_val = _validate_finite_float(scale_bound, name="scale_bound")
    if bound_val <= 0.0:
        raise ValidationError("INVALID_CS_PARAMETERS", "scale_bound must be > 0")

    eta_val = _validate_finite_float(eta, name="eta")
    if eta_val <= 1.0:
        raise ValidationError("INVALID_CS_PARAMETERS", "eta must be > 1.0")

    s_val = _validate_finite_float(s, name="s")
    if s_val <= 1.0:
        raise ValidationError("INVALID_CS_PARAMETERS", "s must be > 1.0")

    m_start_val = _validate_finite_float(m_start, name="m_start")
    if m_start_val <= 0.0:
        raise ValidationError("INVALID_CS_PARAMETERS", "m_start must be > 0")

    xs = _validate_observations(x_values)
    n = len(xs)
    if n == 0:
        return CSResult(
            sample_count=0,
            mean_lift=None,
            lcb=None,
            ucb=None,
            alpha=alpha_val,
            method=CSMethod.HOWARD_EB,
            empty_intersection=False,
        )

    zeta_s = riemann_zeta(s_val)
    log_eta = math.log(eta_val)
    base_h = math.log((2.0 * zeta_s) / alpha_val)
    c_sub = 1.0

    lower = 0.0
    upper = 1.0
    sum_x = 0.0
    v_sum = 0.0

    for idx, x in enumerate(xs):
        t = idx + 1
        mu_prev = (0.5 + sum_x) / t
        v_sum += (x - mu_prev) ** 2
        sum_x += x
        x_bar = sum_x / t

        v_eff = max(v_sum, m_start_val)
        log_eta_term = math.log((eta_val * v_eff) / m_start_val) / log_eta
        h_v = base_h + s_val * math.log(log_eta_term + 1.0)
        radius = (math.sqrt(2.0 * eta_val * v_eff * h_v) + (c_sub * eta_val * h_v) / 3.0) / t

        lower = max(lower, max(0.0, x_bar - radius))
        upper = min(upper, min(1.0, x_bar + radius))

    mean_lift = 2.0 * bound_val * (sum_x / n) - bound_val
    if lower > upper:
        return CSResult(
            sample_count=n,
            mean_lift=mean_lift,
            lcb=None,
            ucb=None,
            alpha=alpha_val,
            method=CSMethod.HOWARD_EB,
            empty_intersection=True,
        )

    return CSResult(
        sample_count=n,
        mean_lift=mean_lift,
        lcb=2.0 * bound_val * lower - bound_val,
        ucb=2.0 * bound_val * upper - bound_val,
        alpha=alpha_val,
        method=CSMethod.HOWARD_EB,
        empty_intersection=False,
    )


__all__ = [
    "CSResult",
    "howard_empirical_bernstein_cs",
    "riemann_zeta",
    "wsr_empirical_bernstein_cs",
]
