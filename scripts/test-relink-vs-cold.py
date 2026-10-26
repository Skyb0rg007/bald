#!/usr/bin/env python3
"""Check that the crossover diagnostic separates modes and binary identities."""
from pathlib import Path
import runpy
import unittest
import random
import tempfile
from collections import Counter

module = runpy.run_path(str(Path(__file__).with_name("bench-relink-vs-cold.py")))

summarize = module["summarize"]
round_orders = module["round_orders"]


class CrossoverTests(unittest.TestCase):
    def test_resource_context_keeps_steal_throttling_and_disk_headroom(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stat, cgroup = root / "stat", root / "cpu.stat"
            stat.write_text("cpu 100 0 10 500 0 0 0 30\ncpu2 10 0 2 50 0 0 1 25 0 0\ncpu3 20 0 4 60 0 0 0 5 0 0\n")
            cgroup.write_text("usage_usec 1234\nnr_throttled 5\nthrottled_usec 600\n")
            result = module["host_resources"](root, [2], proc_stat=stat, cgroup_cpu=cgroup)
            self.assertEqual(set(result["cpu_ticks"]), {"cpu2"})
            self.assertEqual(result["cpu_ticks"]["cpu2"]["steal"], 25)
            self.assertEqual(result["cgroup_cpu_stat"]["throttled_usec"], 600)
            self.assertGreater(result["disk"]["total_bytes"], 0)

    def test_unavailable_or_malformed_counters_remain_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing, malformed = root / "missing", root / "malformed"
            malformed.write_text("cpu2 invalid\n")
            for source in [missing, malformed]:
                result = module["host_resources"](missing, [2], proc_stat=source, cgroup_cpu=source)
                self.assertIsNone(result["cpu_ticks"])
                self.assertIsNone(result["cgroup_cpu_stat"])
                self.assertIsNone(result["disk"])

    def test_complete_blocks_balance_positions_and_predecessors(self):
        for count in [2, 3, 4, 6]:
            rounds = count if count % 2 == 0 else count * 2
            orders = round_orders(list(range(count)), rounds, random.Random(1749))
            expected = rounds // count
            positions = Counter((i, role) for order in orders for i, role in enumerate(order))
            self.assertEqual(set(positions.values()), {expected})
            predecessors = Counter((a, b) for order in orders for a, b in zip(order, order[1:]))
            self.assertEqual(len(predecessors), count * (count - 1))
            self.assertEqual(set(predecessors.values()), {expected})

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
