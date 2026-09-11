#!/usr/bin/env python3
"""Exercise benchmark gates without requiring performance counters."""
import unittest
from wasm_measure import regressions

class Gates(unittest.TestCase):
    def test_failure_modes(self):
        old = {'counter_running_percent': [100.0], 'median_instructions': 100, 'output_bytes': 50}
        self.assertFalse(regressions({'x': old}, {'x': old}))
        self.assertTrue(regressions({'x': old}, {}))
        self.assertTrue(regressions({'x': old}, {'x': {**old, 'median_instructions': 104}}))
        self.assertTrue(regressions({'x': old}, {'x': {**old, 'output_bytes': 51}}))
        self.assertTrue(regressions({'x': old}, {'x': {**old, 'counter_running_percent': [98.0]}}))
        self.assertFalse(regressions({'x': old}, {'x': {**old, 'elapsed_seconds': [9999]}}))
        for counters in ([], [float('nan')]):
            self.assertTrue(regressions({'x': old}, {'x': {**old, 'counter_running_percent': counters}}))

if __name__ == '__main__': unittest.main()
