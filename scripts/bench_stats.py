"""Shared paired statistics and balanced orders for benchmark harnesses.

The comparison unit is one order-balanced round. Ratios are combined in log
space so swapping two arms produces the exact reciprocal. A comparison's
estimate is the geometric mean of its paired ratios, with a Student-t
interval on their logs: valid at the small round counts harnesses use, where
a bootstrap of the median undercovers. A verdict also needs the interval to
clear a practical margin (`PRACTICAL_MARGIN`): smaller differences are within
what binary layout alone moves, and are reported as parity.

Harnesses that may stop a comparison early spend their error budget across
the looks (`interim_level`), and suite-wide claims adjust for the number of
comparisons (`holm`).

The Rust bald-bench runner owns fixed-count replica confidence bounds.
"""

from __future__ import annotations

import hashlib
import math
import random
import statistics
from collections.abc import Sequence


DEFAULT_BOOTSTRAPS = 4000
ESTIMAND = "exp(mean(log(B_wall/A_wall)))"
# Measured binary-layout noise is 0.15-0.4%: smaller differences are not the
# linker's.
PRACTICAL_MARGIN = 0.01


def _beta_fraction(a: float, b: float, x: float) -> float:
    """Continued fraction for the regularized incomplete beta (Lentz)."""
    tiny = 1e-300
    c, d = 1.0, 1.0 - (a + b) * x / (a + 1.0)
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 300):
        for numerator in (
            m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m)),
            -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1)),
        ):
            d = 1.0 + numerator * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + numerator / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1.0) < 1e-15:
            break
    return h


def _regularized_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
        + a * math.log(x) + b * math.log1p(-x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _beta_fraction(a, b, x) / a
    return 1.0 - front * _beta_fraction(b, a, 1.0 - x) / b


def t_cdf(t: float, df: float) -> float:
    """Student-t cumulative distribution."""
    tail = 0.5 * _regularized_beta(df / 2.0, 0.5, df / (df + t * t))
    return 1.0 - tail if t > 0 else tail


def t_quantile(probability: float, df: float) -> float:
    """Inverse Student-t, by bisection (probability in (0.5, 1))."""
    if not 0.5 < probability < 1.0:
        raise ValueError("t quantile wants a probability in (0.5, 1)")
    low, high = 0.0, 1.0
    while t_cdf(high, df) < probability:
        high *= 2.0
    for _ in range(100):
        middle = (low + high) / 2.0
        if t_cdf(middle, df) < probability:
            low = middle
        else:
            high = middle
    return (low + high) / 2.0


def interim_level(alpha: float) -> float:
    """Two-sided confidence level for a look that spends `alpha`."""
    return 1.0 - alpha


def _seed(key: str) -> int:
    return int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "little")


def balanced_pair_orders(rounds: int, key: str) -> list[str]:
    """Return a seeded, recorded AB/BA schedule balanced to within one pair."""
    if rounds < 1:
        raise ValueError("pair schedule requires at least one round")
    rng = random.Random(_seed(f"order:{key}"))
    extra = "AB" if rng.randrange(2) == 0 else "BA"
    orders = ["AB", "BA"] * (rounds // 2)
    if rounds % 2:
        orders.append(extra)
    rng.shuffle(orders)
    return orders


def balanced_arm_orders(
    arms: Sequence[str], rounds: int, key: str
) -> list[tuple[str, ...]]:
    """Return seeded position, precedence and predecessor-balanced orders.

    Complete blocks use a Williams design and its reverse: every arm occupies
    each position twice and immediately precedes every other arm twice within
    rounds. Random label assignments prevent boundary carryover from attaching
    to fixed roles. Two- and three-arm schedules retain their original orders.
    Partial blocks consume consecutive rows from one direction
    before the other; a complete ``len(arms)``-round half-block still places
    every arm in every position exactly once.
    """
    if rounds < 1:
        raise ValueError("arm schedule requires at least one round")
    if len(arms) < 2 or len(set(arms)) != len(arms):
        raise ValueError("arm schedule requires at least two distinct arms")

    rng = random.Random(_seed(f"arm-order:{key}"))
    names = list(arms)
    if len(names) > 3:
        rng.shuffle(names)
    n = len(names)
    first_row = [0] + [i // 2 + 1 if i % 2 == 0 else n - 1 - i // 2
                       for i in range(n - 1)]
    forward = [tuple(names[(index + offset) % n] for index in first_row)
               for offset in range(n)]
    reverse = [tuple(reversed(forward[-offset % n])) for offset in range(n)]
    block = forward + reverse
    orders = block * (rounds // len(block))
    remainder = rounds % len(block)
    if remainder:
        halves = (forward, reverse)
        first = rng.randrange(2)
        start = rng.randrange(len(names))
        for half_index in (first, 1 - first):
            take = min(remainder, len(names))
            orders.extend(
                halves[half_index][(start + offset) % len(names)]
                for offset in range(take)
            )
            remainder -= take
            if not remainder:
                break
    rng.shuffle(orders)
    return orders


def percentile(sorted_values: Sequence[float], probability: float) -> float:
    """Linearly interpolated percentile over an already sorted sample."""
    if not sorted_values:
        raise ValueError("cannot take a percentile of an empty sample")
    position = (len(sorted_values) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return sorted_values[lower]
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def paired_log_ratios(a: Sequence[float], b: Sequence[float]) -> list[float]:
    if not a or len(a) != len(b):
        raise ValueError("paired samples must be nonempty and equal length")
    if any(x <= 0 for x in a) or any(x <= 0 for x in b):
        raise ValueError("paired timing samples must be positive")
    return [math.log(y / x) for x, y in zip(a, b)]


def paired_ratio(
    a: Sequence[float],
    b: Sequence[float],
    key: str = "",
    bootstraps: int = DEFAULT_BOOTSTRAPS,
    *,
    level: float = 0.95,
) -> tuple[float, float, float]:
    """Return the geometric mean of the paired B/A ratios and a Student-t
    interval at `level`. (`key` and `bootstraps` remain for callers of the
    earlier bootstrap interval.)"""
    del key, bootstraps
    logs = paired_log_ratios(a, b)
    mean = statistics.fmean(logs)
    point = math.exp(mean)
    if len(logs) < 2:
        return point, 0.0, math.inf
    spread = statistics.stdev(logs)
    if spread == 0.0:
        return point, point, point
    half = t_quantile(1.0 - (1.0 - level) / 2.0, len(logs) - 1)
    half *= spread / math.sqrt(len(logs))
    return point, math.exp(mean - half), math.exp(mean + half)


def verdict(interval: tuple[float, float, float], margin: float = PRACTICAL_MARGIN) -> str:
    """Classify a competitor/Bald interval: a win needs the whole interval
    above 1 + margin, a loss below 1 - margin; inside both, parity."""
    _, low, high = interval
    if low > 1.0 + margin:
        return "win"
    if high < 1.0 - margin:
        return "loss"
    if low >= 1.0 - margin and high <= 1.0 + margin:
        return "parity"
    return "inconclusive"


def one_sided_p(a: Sequence[float], b: Sequence[float], margin: float = PRACTICAL_MARGIN) -> dict:
    """One-sided p-values that B/A exceeds 1 + margin (a win) and that it
    falls below 1 - margin (a loss), from the paired log ratios' t statistic."""
    logs = paired_log_ratios(a, b)
    n = len(logs)
    mean = statistics.fmean(logs)
    spread = statistics.stdev(logs) if n > 1 else 0.0

    def p_greater(threshold: float) -> float:
        """p-value against "the mean log ratio is at most `threshold`"."""
        if spread == 0.0:
            return 0.0 if mean > threshold else 1.0
        return 1.0 - t_cdf((mean - threshold) / (spread / math.sqrt(n)), n - 1)

    def p_less(threshold: float) -> float:
        if spread == 0.0:
            return 0.0 if mean < threshold else 1.0
        return t_cdf((mean - threshold) / (spread / math.sqrt(n)), n - 1)

    return {"win": p_greater(math.log1p(margin)), "loss": p_less(math.log1p(-margin))}


def holm(pvalues: Sequence[float], alpha: float = 0.05) -> list[bool]:
    """Holm's step-down: which hypotheses are rejected with family-wise
    error rate `alpha` across all of them."""
    order = sorted(range(len(pvalues)), key=lambda index: pvalues[index])
    rejected = [False] * len(pvalues)
    for rank, index in enumerate(order):
        if pvalues[index] > alpha / (len(pvalues) - rank):
            break
        rejected[index] = True
    return rejected


def aggregate_paired_ratio(
    rows: Sequence[tuple[Sequence[float], Sequence[float]]],
    key: str,
    bootstraps: int = DEFAULT_BOOTSTRAPS,
    *,
    joint_rounds: bool = False,
) -> tuple[float, float, float]:
    """Return the equal-row geomean and a within-row paired bootstrap CI.

    The workload set is fixed.  The interval therefore quantifies measurement
    noise in these rows, not uncertainty over a larger workload population.
    ``joint_rounds`` retains cross-row covariance when every workload was
    measured in the same outer rounds.
    """
    if not rows:
        raise ValueError("aggregate requires at least one benchmark row")
    logs_by_row = [paired_log_ratios(a, b) for a, b in rows]
    row_points = [statistics.fmean(logs) for logs in logs_by_row]
    point = math.exp(statistics.mean(row_points))
    rng = random.Random(_seed(key))
    boots = []
    if joint_rounds and len({len(logs) for logs in logs_by_row}) != 1:
        raise ValueError("joint-round aggregate requires equal row lengths")
    for _ in range(bootstraps):
        joint_indices = None
        if joint_rounds:
            n = len(logs_by_row[0])
            joint_indices = [rng.randrange(n) for _ in range(n)]
        row_estimates = []
        for logs in logs_by_row:
            n = len(logs)
            indices = (
                joint_indices
                if joint_indices is not None
                else [rng.randrange(n) for _ in range(n)]
            )
            row_estimates.append(
                statistics.fmean(logs[index] for index in indices)
            )
        boots.append(math.exp(statistics.mean(row_estimates)))
    boots.sort()
    return point, percentile(boots, 0.025), percentile(boots, 0.975)
