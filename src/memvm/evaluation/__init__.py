"""Fixed-cohort paired evaluation, WSR/Howard confidence sequences, PAWL watchdog, and simulation."""

from memvm.evaluation.confidence import (
    CSResult,
    howard_empirical_bernstein_cs,
    riemann_zeta,
    wsr_empirical_bernstein_cs,
)
from memvm.evaluation.pairs import check_split_leakage, score_cohort
from memvm.evaluation.pawl import (
    PawlWatchdog,
    compute_skill_revision_digest,
    write_skill_watchdog_artifacts,
)
from memvm.evaluation.simulation import (
    exact_binomial_upper_alarm,
    run_coverage_simulation,
    wilson_interval,
)

__all__ = [
    "CSResult",
    "PawlWatchdog",
    "check_split_leakage",
    "compute_skill_revision_digest",
    "exact_binomial_upper_alarm",
    "howard_empirical_bernstein_cs",
    "riemann_zeta",
    "run_coverage_simulation",
    "score_cohort",
    "wilson_interval",
    "write_skill_watchdog_artifacts",
    "wsr_empirical_bernstein_cs",
]
