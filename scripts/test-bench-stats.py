#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Checks of the shared benchmark statistics."""
from __future__ import annotations

import math
import random

from script_support import load_script

bench_stats = load_script("bench_stats.py")


def main() -> None:
    # Textbook Student-t quantiles.
    for probability, df, expected in [
        (0.975, 1, 12.706), (0.975, 3, 3.182), (0.995, 7, 3.499),
        (0.9975, 3, 7.453), (0.975, 11, 2.201), (0.975, 30, 2.042),
    ]:
        assert math.isclose(bench_stats.t_quantile(probability, df), expected, abs_tol=5e-4)

    # Exact ratios, reciprocity, and the verdict categories.
    assert bench_stats.paired_ratio([10.0, 20.0], [20.0, 40.0]) == (2.0, 2.0, 2.0)
    fast, slow = [100.0, 101.0, 99.0, 100.5], [130.0, 131.0, 129.5, 130.2]
    ratio, reverse = bench_stats.paired_ratio(fast, slow), bench_stats.paired_ratio(slow, fast)
    assert math.isclose(ratio[0] * reverse[0], 1.0)
    assert math.isclose(ratio[1] * reverse[2], 1.0)
    assert bench_stats.verdict(ratio) == "win"
    assert bench_stats.verdict(reverse) == "loss"
    assert bench_stats.verdict((1.002, 0.995, 1.008)) == "parity"
    assert bench_stats.verdict((1.02, 1.005, 1.04)) == "inconclusive"
    p = bench_stats.one_sided_p(fast, slow)
    assert p["win"] < 1e-5 and p["loss"] > 0.99

    # Holm keeps the family-wise error rate across comparisons.
    assert bench_stats.holm([0.001, 0.04, 0.03, 0.2]) == [True, False, False, False]
    assert bench_stats.holm([0.001, 0.01, 0.02]) == [True, True, True]

    # Coverage: with noisy rounds the interval holds the true ratio at about
    # its nominal rate, even at 4 rounds (where a bootstrap of the median
    # covers far less).
    rng = random.Random(1)
    for rounds in (4, 8, 12):
        hits = 0
        trials = 4000
        for _ in range(trials):
            a = [100.0 * math.exp(rng.gauss(0, 0.03)) for _ in range(rounds)]
            b = [x * 1.2 * math.exp(rng.gauss(0, 0.02)) for x in a]
            _, low, high = bench_stats.paired_ratio(a, b)
            hits += low <= 1.2 <= high
        coverage = hits / trials
        assert 0.93 <= coverage <= 0.97, (rounds, coverage)
    print("bench-stats: OK")


if __name__ == "__main__":
    main()
