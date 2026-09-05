"""Shared paired statistics and balanced orders for benchmark harnesses.

The comparison unit is one order-balanced round. Ratios are combined in log
space so swapping two arms produces the exact reciprocal. Bootstrap intervals
resample whole rounds and therefore retain the covariance created by host
drift or interference within a round.

The replica harness instead uses ``median_ratio_bounds`` with one observation
per fresh-copy block, preserving variation shared by that block's rounds.
"""

from __future__ import annotations

import hashlib
import math
import random
import statistics
from collections.abc import Sequence


DEFAULT_BOOTSTRAPS = 4000
ESTIMAND = "exp(median(log(B_wall/A_wall)))"


def median_ratio_bounds(
    log_ratios: Sequence[float], tail_probability: float
) -> tuple[float, float, float]:
    """Exact order-statistic bounds for independent log-ratio observations.

    Each tail has at most ``tail_probability`` error under independent,
    identically distributed observations. Ties are conservative. Pass one
    statistic per independent replica block, not its correlated inner rounds.
    Too few observations yield unbounded endpoints, never a passing bound.
    """
    if not log_ratios or any(not math.isfinite(x) for x in log_ratios):
        raise ValueError("log ratios must be nonempty and finite")
    if not 0 < tail_probability < 0.5:
        raise ValueError("tail probability must be between zero and one half")
    values = sorted(log_ratios)
    n = len(values)
    tail, rank = 0.0, n + 1
    normalization = math.lgamma(n + 1) - n * math.log(2)
    for i in range(n, -1, -1):
        tail += math.exp(normalization - math.lgamma(i + 1) - math.lgamma(n - i + 1))
        if tail > tail_probability:
            break
        rank = i
    point = math.exp(statistics.median(values))
    if rank > n:
        return point, 0.0, math.inf
    return point, math.exp(values[n - rank]), math.exp(values[rank - 1])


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
    """Return seeded cyclic/reverse orders for a multi-arm comparison.

    Each complete block contains every cyclic rotation in both directions.
    That balances position and pairwise before/after order without factorial
    growth. Partial blocks consume consecutive rotations from one direction
    before the other; a complete ``len(arms)``-round half-block still places
    every arm in every position exactly once.
    """
    if rounds < 1:
        raise ValueError("arm schedule requires at least one round")
    if len(arms) < 2 or len(set(arms)) != len(arms):
        raise ValueError("arm schedule requires at least two distinct arms")

    names = tuple(arms)
    forward = [names[offset:] + names[:offset] for offset in range(len(names))]
    reverse_names = tuple(reversed(names))
    reverse = [
        reverse_names[offset:] + reverse_names[:offset]
        for offset in range(len(reverse_names))
    ]
    block = forward + reverse
    rng = random.Random(_seed(f"arm-order:{key}"))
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


def _percentile(sorted_values: Sequence[float], probability: float) -> float:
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
    key: str,
    bootstraps: int = DEFAULT_BOOTSTRAPS,
) -> tuple[float, float, float]:
    """Return geometric paired-median B/A and a paired bootstrap interval."""
    logs = paired_log_ratios(a, b)
    point = math.exp(statistics.median(logs))
    rng = random.Random(_seed(key))
    n = len(logs)
    boots = sorted(
        math.exp(statistics.median(logs[rng.randrange(n)] for _ in range(n)))
        for _ in range(bootstraps)
    )
    return point, _percentile(boots, 0.025), _percentile(boots, 0.975)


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
    row_points = [statistics.median(logs) for logs in logs_by_row]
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
                statistics.median(logs[index] for index in indices)
            )
        boots.append(math.exp(statistics.mean(row_estimates)))
    boots.sort()
    return point, _percentile(boots, 0.025), _percentile(boots, 0.975)
