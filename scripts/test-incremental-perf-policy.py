#!/usr/bin/env python3
"""Protect strict existing paths and the narrow cold coverage review exception."""
import math
import unittest

from incremental_perf_policy import MODES, assess, review


class PolicyTests(unittest.TestCase):
    def test_existing_paths_stay_strict_even_with_coverage_annotation(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                result = assess(dict(mode=mode, ratio=1.02, coverage="new R64 patch"))
                expected = ("review_cold_setup_cost" if mode == "cold-cache"
                            else "hold_regression")
                self.assertEqual(result["policy_decision"], expected)

    def test_cold_review_requires_new_coverage(self):
        for coverage in ("", "  "):
            self.assertEqual(assess(dict(mode="cold-cache", ratio=1.02,
                                        coverage=coverage))["policy_decision"], "hold_regression")

    def test_limit_and_improvement(self):
        for mode in MODES:
            for ratio in (0.5, 1.0, 1.015):
                self.assertEqual(assess(dict(mode=mode, ratio=ratio))["policy_decision"], "pass")
            self.assertEqual(assess(dict(mode=mode, ratio=1.015001))["policy_decision"],
                             "hold_regression")

    def test_invalid_measurements_do_not_pass(self):
        for value in (0, -1, math.nan, math.inf, -math.inf, True, "1.01", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                assess(dict(mode="cold-cache", ratio=value, coverage="new case"))
        with self.assertRaises(ValueError):
            assess(dict(mode="unknown", ratio=1))
        with self.assertRaises(ValueError):
            assess(dict(mode="cold-cache", ratio=1, coverage=True))
        with self.assertRaises(ValueError):
            review(dict(rows=[]))

    def test_raw_measurements_and_evidence_are_preserved(self):
        row = dict(mode="cold-cache", ratio=1.025, coverage="new R64 patch",
                   milliseconds=4.1, baseline_milliseconds=4.0, evidence="raw.json", decision="old_cold_hold")
        original = row.copy()
        result = review(dict(rows=[row], source="commit", decision="old_report_hold"))
        self.assertEqual(row, original)
        for key, value in original.items():
            self.assertEqual(result["rows"][0][key], value)
        self.assertEqual(result["decision"], "old_report_hold")
        self.assertEqual(result["policy_decision"], "review_cold_setup_cost")

    def test_cold_review_cannot_hide_warm_regression(self):
        cold = dict(mode="cold-cache", ratio=1.03, coverage="new patch")
        warm = dict(mode="edited", ratio=1.02)
        self.assertEqual(review(dict(rows=[cold, warm]))["policy_decision"], "hold_regression")
        self.assertEqual(review(dict(rows=[cold]))["policy_decision"], "review_cold_setup_cost")


if __name__ == "__main__":
    unittest.main()
