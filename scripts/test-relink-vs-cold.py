#!/usr/bin/env python3
"""Check that the crossover diagnostic separates modes and binary identities."""
from pathlib import Path
import runpy
import unittest

summarize = runpy.run_path(str(Path(__file__).with_name("bench-relink-vs-cold.py")))["summarize"]


class CrossoverTests(unittest.TestCase):
    def test_existing_slow_path_cannot_hide_behind_baseline_parity(self):
        rows = [dict(case="edit", binary=binary, pair=pair, mode=mode,
                     wall_ms=milliseconds, cpu_ms=milliseconds)
                for binary in ("baseline", "candidate") for pair in range(16)
                for mode, milliseconds in (("cold", 10), ("incremental", 12))]
        for result in summarize(rows):
            self.assertEqual(result["verdict"], "slower")
            self.assertEqual(result["confidence_95"], [1.2, 1.2])

    def test_each_binary_and_metric_is_compared_independently(self):
        rows = [dict(case="edit", binary=binary, pair=pair, mode=mode,
                     wall_ms=milliseconds,
                     cpu_ms=10 if mode == "cold" else 15)
                for binary, warm in (("baseline", 12), ("candidate", 5))
                for pair in range(16)
                for mode, milliseconds in (("cold", 10), ("incremental", warm))]
        results = {(r["binary"], r["metric"]): r for r in summarize(rows)}
        self.assertEqual(results["candidate", "wall_ms"]["verdict"], "faster")
        self.assertEqual(results["baseline", "wall_ms"]["verdict"], "slower")
        self.assertEqual(results["candidate", "cpu_ms"]["verdict"], "slower")

    def test_cache_producing_cold_reference_cannot_hide_disabled_cold_loss(self):
        rows = [dict(case="edit", binary="candidate", pair=pair, mode=mode,
                     wall_ms=milliseconds, cpu_ms=milliseconds)
                for pair in range(16)
                for mode, milliseconds in (("cold", 10), ("cold-cache", 15), ("incremental", 12))]
        results = {(r["reference"], r["metric"]): r for r in summarize(rows)}
        self.assertEqual(results["cold", "wall_ms"]["verdict"], "slower")
        self.assertEqual(results["cold-cache", "wall_ms"]["verdict"], "faster")

    def test_exact_parity_is_inconclusive(self):
        rows = [dict(case="null", binary="candidate", pair=pair, mode=mode,
                     wall_ms=1, cpu_ms=1)
                for pair in range(16) for mode in ("cold", "incremental")]
        self.assertTrue(all(r["verdict"] == "inconclusive" for r in summarize(rows)))


if __name__ == "__main__":
    unittest.main()
