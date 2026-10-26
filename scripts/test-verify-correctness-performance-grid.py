#!/usr/bin/env python3
"""Small synthetic verifier tests; never execute a linker or a measurement."""
from fractions import Fraction
import gzip
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('grid', Path(__file__).with_name('verify-correctness-performance-grid.py'))
GRID = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GRID)


def row(candidate=1001000, retained=False):
    return dict(symbols=1, native_exit=23, retained=retained,
                instructions={'baseline': [1000000] * 3, 'candidate': [candidate] * 3},
                diagnostic_milliseconds={arm: [1.0] * 5 for arm in GRID.ARMS},
                null_links={arm: 3 if retained else 0 for arm in GRID.ARMS},
                instruction_within_arm_range_percent={arm: 0.0 for arm in GRID.ARMS},
                instruction_change_percent=100 * (candidate - 1000000) / 1000000,
                passes_instruction_budget=candidate <= 1001000, passes_stability_budget=True)


class VerifierTests(unittest.TestCase):
    def test_exact_coverage(self):
        keys = GRID.expected_keys()
        self.assertEqual(len(keys), 348)
        for binary in GRID.BINARY_NAMES:
            self.assertEqual(sum(key[0] == binary and key[1] == GRID.SEEDS[0] for key in keys), 116)
            self.assertEqual(sum(key[0] == binary and key[1] != GRID.SEEDS[0] for key in keys), 58)
        self.assertEqual(sum(key[-1] for key in keys), 116)

    def test_exact_budget_boundary_and_positive_delta(self):
        self.assertEqual(GRID.recompute(row())[0], Fraction(1, 10))
        self.assertGreater(GRID.recompute(row(1001001))[0], GRID.BUDGET)
        self.assertGreater(GRID.recompute(row(1000001))[0], 0)

    def test_semantic_and_count_failures(self):
        mutations = [lambda r: r.update(native_exit=0),
                     lambda r: r['instructions']['baseline'].pop(),
                     lambda r: r['null_links'].update(candidate=2),
                     lambda r: r.update(instruction_change_percent=0),
                     lambda r: r.update(passes_instruction_budget=False)]
        for mutate in mutations:
            item = row(retained=True)
            mutate(item)
            with self.subTest(item=item), self.assertRaises(ValueError):
                GRID.recompute(item)

    def test_stability_recomputed_from_counts(self):
        item = row(1000000)
        item['instructions']['candidate'] = [1000000, 1000000, 1001001]
        item['instruction_within_arm_range_percent']['candidate'] = 0.1001
        item['passes_stability_budget'] = False
        self.assertGreater(GRID.recompute(item)[1]['candidate'], GRID.BUDGET)

    def test_profile_counts_commands_and_complete_gzip(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'profile.gz'
            source = b'cmd: /image/ld --threads=1\nevents: Ir\nsummary: 123\nbody\n'
            path.write_bytes(gzip.compress(source, mtime=0))
            command = ['/image/ld', '--threads=1']
            self.assertEqual(GRID.profile(path, command, 123)['instructions'], 123)
            with self.assertRaises(ValueError):
                GRID.profile(path, command, 124)
            with self.assertRaises(ValueError):
                GRID.profile(path, ['/different/ld'], 123)
            path.write_bytes(path.read_bytes()[:-5])
            with self.assertRaises((EOFError, OSError)):
                GRID.profile(path, command, 123)


if __name__ == '__main__':
    unittest.main()
