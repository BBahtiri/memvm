"""Deterministic Monte Carlo PAWL sensitivity study and exact binomial null falsification alarm."""

from __future__ import annotations

import math
import random
from typing import Any

from memvm.core.errors import ValidationError
from memvm.evaluation.confidence import wsr_empirical_bernstein_cs


def _binomial_pmf(n: int, k: int, p: float) -> float:
    """Compute exact P(Binomial(n, p) == k) stably in log space without integer/float overflow."""
    log_coeff = math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
    return math.exp(log_coeff + k * math.log(p) + (n - k) * math.log(1.0 - p))


def exact_binomial_upper_alarm(
    runs: int, alpha: float, alarm_tail: float = 0.01
) -> tuple[int, float]:
    """Compute one-sided exact binomial falsification threshold ``(max_misses, tail_prob)``.

    Returns the smallest integer ``max_misses`` in ``0..runs`` such that
    ``P(Binomial(runs, alpha) > max_misses) < alarm_tail`` (i.e., flagging ``>= max_misses + 1``
    miscoverage events under a valid ``alpha``-level procedure has false-alarm probability
    strictly below ``alarm_tail``).

    For ``runs=120, alpha=0.05, alarm_tail=0.01``, returns ``(12, 0.00719267...)``, flagging
    ``>= 13`` misses. This is a statistical falsification alarm, NOT a mathematical coverage proof.
    """
    if type(runs) is not int or runs < 1:
        raise ValidationError("INVALID_SIMULATION_PARAMS", "runs must be a positive integer")
    if isinstance(alpha, bool) or not isinstance(alpha, (int, float)):
        raise ValidationError("INVALID_SIMULATION_PARAMS", "alpha must be a float in (0, 1)")
    alpha_val = float(alpha)
    if not math.isfinite(alpha_val) or not (0.0 < alpha_val < 1.0):
        raise ValidationError("INVALID_SIMULATION_PARAMS", "alpha must be a float in (0, 1)")
    if isinstance(alarm_tail, bool) or not isinstance(alarm_tail, (int, float)):
        raise ValidationError("INVALID_SIMULATION_PARAMS", "alarm_tail must be a float in (0, 1)")
    tail_limit = float(alarm_tail)
    if not math.isfinite(tail_limit) or not (0.0 < tail_limit < 1.0):
        raise ValidationError("INVALID_SIMULATION_PARAMS", "alarm_tail must be a float in (0, 1)")

    # Accumulate upper tail P(X > k) from k = runs down to 0 so summation is numerically stable.
    # For each k, upper_tail[k] = sum_{j = k + 1}^{runs} P(X = j).
    upper_tails = [0.0] * (runs + 1)
    running_tail = 0.0
    for k in range(runs - 1, -1, -1):
        running_tail += _binomial_pmf(runs, k + 1, alpha_val)
        upper_tails[k] = running_tail

    for k in range(runs + 1):
        if upper_tails[k] < tail_limit:
            return k, upper_tails[k]
    return runs, 0.0


def wilson_interval(
    successes: int, total: int, z: float = 1.959963984540054
) -> tuple[float, float]:
    """Compute a two-sided Wilson score confidence interval ``(low, high)`` bounded in ``[0, 1]``."""
    if type(total) is not int or total < 1:
        raise ValidationError("INVALID_SIMULATION_PARAMS", "total must be a positive integer")
    if type(successes) is not int or successes < 0 or successes > total:
        raise ValidationError(
            "INVALID_SIMULATION_PARAMS", "successes must be an integer in [0, total]"
        )
    if isinstance(z, bool) or not isinstance(z, (int, float)):
        raise ValidationError("INVALID_SIMULATION_PARAMS", "z must be a positive finite float")
    z_val = float(z)
    if not math.isfinite(z_val) or z_val <= 0.0:
        raise ValidationError("INVALID_SIMULATION_PARAMS", "z must be a positive finite float")

    p_hat = successes / total
    z_sq = z_val * z_val
    denom = 1.0 + z_sq / total
    center = (p_hat + z_sq / (2.0 * total)) / denom
    half = (
        z_val * math.sqrt((p_hat * (1.0 - p_hat)) / total + z_sq / (4.0 * total * total))
    ) / denom
    low = max(0.0, center - half)
    high = min(1.0, center + half)
    return low, high


def run_coverage_simulation(
    runs: int = 120,
    trials_per_run: int = 150,
    alpha: float = 0.05,
    seed: int = 7,
    p_with: float = 0.20,
    p_without: float = 0.80,
    alarm_tail: float = 0.01,
) -> dict[str, Any]:
    """Run deterministic WSR Empirical-Bernstein null falsification alarm & generous-grader study.

    Explicit DGP (Spec Section 7.2):
    - Null calibration alarm: paired Bernoulli(0.50) vs Bernoulli(0.50) (true lift = 0.0);
      counts runs where the anytime-valid running intersection ever excludes 0.0 and checks
      against the one-sided exact binomial upper alarm.
    - Harmful skill sensitivity study: true success probabilities ``p_with`` (default 0.20) vs
      ``p_without`` (default 0.80), true lift ``p_with - p_without = -0.60``, evaluated under
      independent generous graders with 45% and 70% false-pass rates and 0% false negatives.
    """
    if type(runs) is not int or runs < 1:
        raise ValidationError("INVALID_SIMULATION_PARAMS", "runs must be a positive integer")
    if type(trials_per_run) is not int or trials_per_run < 1:
        raise ValidationError(
            "INVALID_SIMULATION_PARAMS", "trials_per_run must be a positive integer"
        )
    if type(seed) is not int:
        raise ValidationError("INVALID_SIMULATION_PARAMS", "seed must be an integer")

    for name, val in (("p_with", p_with), ("p_without", p_without)):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValidationError("INVALID_SIMULATION_PARAMS", f"{name} must be in [0, 1]")
        fval = float(val)
        if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
            raise ValidationError("INVALID_SIMULATION_PARAMS", f"{name} must be in [0, 1]")

    p_with_val = float(p_with)
    p_without_val = float(p_without)
    max_misses, tail_prob = exact_binomial_upper_alarm(runs, alpha, alarm_tail)

    rng = random.Random(seed)

    # 1. Null runs (true lift = 0.0)
    null_p = 0.50
    null_misses = 0
    for _ in range(runs):
        xs = [
            ((1.0 if rng.random() < null_p else 0.0) - (1.0 if rng.random() < null_p else 0.0) + 1.0)
            / 2.0
            for _ in range(trials_per_run)
        ]
        cs = wsr_empirical_bernstein_cs(xs, alpha=alpha, scale_bound=1.0)
        if cs.empty_intersection or cs.lcb is None or cs.ucb is None or cs.lcb > 0.0 or cs.ucb < 0.0:
            null_misses += 1

    # 2. Harmful skill under generous graders (45% and 70% false-pass rates, 0% false negatives)
    def _run_harmful_grader(false_pass_rate: float) -> tuple[int, int]:
        retired = 0
        naive_retained = 0
        for _ in range(runs):
            xs: list[float] = []
            obs_with_sum = 0.0
            for _ in range(trials_per_run):
                true_with = rng.random() < p_with_val
                true_without = rng.random() < p_without_val
                obs_with = 1.0 if (true_with or rng.random() < false_pass_rate) else 0.0
                obs_without = 1.0 if (true_without or rng.random() < false_pass_rate) else 0.0
                obs_with_sum += obs_with
                xs.append((obs_with - obs_without + 1.0) / 2.0)
            cs = wsr_empirical_bernstein_cs(xs, alpha=alpha, scale_bound=1.0)
            if not cs.empty_intersection and cs.ucb is not None and cs.ucb < 0.0:
                retired += 1
            if (obs_with_sum / trials_per_run) >= 0.50:
                naive_retained += 1
        return retired, naive_retained

    retire_count_45, naive_count_45 = _run_harmful_grader(0.45)
    retire_count_70, naive_count_70 = _run_harmful_grader(0.70)

    return {
        "runs": runs,
        "trials_per_run": trials_per_run,
        "alpha": float(alpha),
        "seed": seed,
        "method": "WSR_EB",
        "null_misses": null_misses,
        "null_empirical_miscoverage_rate": null_misses / runs,
        "null_empirical_miscoverage_ci95": list(wilson_interval(null_misses, runs)),
        "binomial_alarm_max_misses": max_misses,
        "binomial_alarm_tail_prob": tail_prob,
        "binomial_alarm_triggered": null_misses > max_misses,
        "alarm_interpretation": (
            "One-sided exact binomial falsification alarm (NOT a mathematical coverage proof)"
        ),
        "harmful_retire_rate_45_fp": retire_count_45 / runs,
        "harmful_retire_rate_45_fp_ci95": list(wilson_interval(retire_count_45, runs)),
        "harmful_retire_rate_70_fp": retire_count_70 / runs,
        "harmful_retire_rate_70_fp_ci95": list(wilson_interval(retire_count_70, runs)),
        "naive_retention_rate_45_fp": naive_count_45 / runs,
        "naive_retention_rate_70_fp": naive_count_70 / runs,
        "dgp": {
            "null_p_with": null_p,
            "null_p_without": null_p,
            "null_true_lift": 0.0,
            "harmful_p_with": p_with_val,
            "harmful_p_without": p_without_val,
            "harmful_true_lift": round(p_with_val - p_without_val, 12),
            "grader_false_pass_rates": [0.45, 0.70],
            "grader_false_negative_rate": 0.0,
            "trials_per_run": trials_per_run,
            "runs": runs,
            "alpha": float(alpha),
            "alarm_tail": float(alarm_tail),
            "seed": seed,
        },
    }


__all__ = ["exact_binomial_upper_alarm", "run_coverage_simulation", "wilson_interval"]
