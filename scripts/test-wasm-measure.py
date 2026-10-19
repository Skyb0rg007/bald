#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Exercise benchmark gates without requiring performance counters."""
import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch
import wasm_measure
from wasm_measure import regressions

class Gates(unittest.TestCase):
    def test_total_work_guards_preserve_user_counter_and_reject_mixed_events(self):
        old = {'counter_running_percent': [100.0], 'median_instructions': 100,
               'total_counter_running_percent': [100.0], 'median_total_instructions': 1000,
               'output_bytes': 50}
        # Moving kernel work into a user scan is permitted only when total work
        # meets the same bound. Both counters remain independently observable.
        shifted = {**old, 'median_instructions': 500, 'median_total_instructions': 300}
        self.assertFalse(regressions({'x': old}, {'x': shifted}))
        self.assertTrue(regressions({'x': old}, {'x': {**shifted, 'median_total_instructions': 1031}}))
        for counters in ([], [98.0], [float('nan')]):
            self.assertTrue(regressions({'x': old}, {'x': {**shifted, 'total_counter_running_percent': counters}}))
        incomplete = {k: v for k, v in old.items() if 'total' not in k}
        self.assertTrue(regressions({'x': incomplete}, {'x': old}))
        self.assertTrue(regressions({'x': old}, {'x': incomplete}))

    def test_failure_modes(self):
        old = {'counter_running_percent': [100.0], 'median_instructions': 100,
               'total_counter_running_percent': [100.0], 'median_total_instructions': 150, 'output_bytes': 50}
        self.assertFalse(regressions({'x': old}, {'x': old}))
        self.assertTrue(regressions({'x': old}, {}))
        self.assertTrue(regressions({'x': old}, {'x': {**old, 'median_total_instructions': 155}}))
        self.assertTrue(regressions({'x': old}, {'x': {**old, 'output_bytes': 51}}))
        self.assertTrue(regressions({'x': old}, {'x': {**old, 'counter_running_percent': [98.0]}}))
        self.assertFalse(regressions({'x': old}, {'x': {**old, 'elapsed_seconds': [9999]}}))
        for counters in ([], [float('nan')]):
            self.assertTrue(regressions({'x': old}, {'x': {**old, 'counter_running_percent': counters}}))

class Measurement(unittest.TestCase):
    def test_balanced_three_arm_orders_and_direct_exec_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)/'out.wasm'
            seen = []
            def run(command, **kwargs):
                self.assertFalse(output.exists())
                counters = Path(command[command.index('-o')+1])
                counters.write_text('100,,instructions:u,1,100\n150,,instructions,1,100\n' if command[0] == 'perf' else '20 0.01 0.02\n')
                output.write_bytes(b'constant')
            def direct(command, **kwargs):
                self.assertFalse(output.exists())
                if command[0] in ('perf', '/usr/bin/time'):
                    run(command)
                else:
                    seen.append(command[0])
                output.write_bytes(b'constant')
                return 2.0, 0, True, ''
            with patch.object(wasm_measure.bench_exec, 'run', side_effect=direct):
                rows = wasm_measure.measure({k: [k] for k in ['A','B','C']}, output, 6, {},
                                            rss_samples=6, order_key='fixture')
            orders = rows['A']['sample_orders']['elapsed_seconds']
            for arm in rows:
                for position in range(3):
                    self.assertEqual(sum(order[position] == arm for order in orders), 2)
                self.assertEqual(rows[arm]['median_elapsed_seconds'], .002)
                self.assertAlmostEqual(rows[arm]['median_cpu_seconds'], .03)
                self.assertEqual(rows[arm]['median_instructions'], 100)
                self.assertEqual(rows[arm]['median_total_instructions'], 150)
                self.assertEqual(rows[arm]['total_counter_running_percent'], [100.] * 6)
            self.assertEqual(seen, [arm for order in orders for arm in order])

    def test_single_arm_uses_direct_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'out.wasm'
            def direct(command, **kwargs):
                if command[0] == 'perf':
                    Path(command[command.index('-o') + 1]).write_text(
                        '100,,instructions:u,1,100\n150,,instructions,1,100\n')
                output.write_bytes(b'constant')
                return 2.0, 0, True, ''
            with patch.object(wasm_measure.bench_exec, 'run', side_effect=direct):
                rows = wasm_measure.measure({'bald': ['bald']}, output, 2, {})
            self.assertEqual(rows['bald']['sample_orders']['elapsed_seconds'], [['bald'], ['bald']])
            self.assertEqual(rows['bald']['median_elapsed_seconds'], .002)

    def test_undrained_descendants_fail_even_with_successful_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)/'out.wasm'
            with patch.object(wasm_measure.bench_exec, 'run', return_value=(1, 0, False, 'orphan')):
                with self.assertRaisesRegex(RuntimeError, 'did not drain'):
                    wasm_measure.measure({'A':['A'],'B':['B']}, output, 2, {})

if __name__ == '__main__': unittest.main()
