#!/usr/bin/env python3
"""Negative policy fixtures; never run a linker or a performance measurement."""
import copy
import importlib.util
from pathlib import Path
import unittest

from correctness_perf_protocol_v2 import apply_policy, policy_record, validate_policy

SPEC = importlib.util.spec_from_file_location('strict_v2', Path(__file__).with_name('verify-correctness-performance-grid-v2.py'))
V2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V2)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.expected = policy_record({})

    def test_missing_policy_rejected(self):
        with self.assertRaises(ValueError):
            V2.validate_report_policy({'cases': []}, self.expected)

    def test_missing_or_different_allocator_environment_rejected(self):
        for value in [None, {}, {'MIMALLOC_PURGE_DELAY': '-1'}, {'MIMALLOC_PURGE_DELAY': '10'},
                      {'MIMALLOC_PURGE_DELAY': 0}, {'MIMALLOC_PURGE_DELAY': '0', 'MIMALLOC_VERBOSE': '1'}]:
            record = copy.deepcopy(self.expected)
            if value is None:
                del record['allocator_environment']
            else:
                record['allocator_environment'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_policy(record, self.expected)

    def test_v1_or_different_runner_rejected(self):
        for key, value in [('id', 'default-v1'), ('wrapper_sha256', '0' * 64),
                           ('frozen_v1_measurer_sha256', '0' * 64)]:
            record = copy.deepcopy(self.expected)
            record[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_policy(record, self.expected)

    def test_extra_inherited_options_and_legacy_alias_rejected(self):
        for extra in [{'MIMALLOC_VERBOSE': '1'}, {'mimalloc_purge_delay': '0'}, {'MIMALLOC_RESET_DELAY': '0'}]:
            environment = dict(extra)
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                apply_policy(environment)

    def test_forces_work_policy_and_records_previous_setting(self):
        environment = {'MIMALLOC_PURGE_DELAY': '-1', 'UNRELATED': 'unchanged'}
        self.assertEqual(apply_policy(environment), {'MIMALLOC_PURGE_DELAY': '-1'})
        self.assertEqual(environment, {'MIMALLOC_PURGE_DELAY': '0', 'UNRELATED': 'unchanged'})
        validate_policy(self.expected, self.expected)

    def test_dimensions_and_budgets_unchanged(self):
        plan = V2.make_plan()
        base = plan['v1_plan']
        self.assertEqual((base['expected_cells'], base['expected_compressed_profiles'], base['pairs']), (348, 2320, 3))
        self.assertEqual(base['instruction_budget_percent'], 0.1)
        self.assertEqual(base['within_arm_budget_percent'], 0.1)
        self.assertFalse(plan['measurement_protocol']['workload_rng_thresholds_changed'])


if __name__ == '__main__':
    unittest.main()
