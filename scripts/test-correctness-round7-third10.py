#!/usr/bin/env python3
"""Regressions for correctness round 7, F1354--F1363."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Round7(Audit):
    def test_f1354_double_dash_ends_gnu_arguments(self):
        f = self.obj('f', '.globl f\nf: ret\n')
        g = self.obj('g', '.globl g\ng: ret\n')
        for tail in [[g], ['-s', g], ['--start-group', g]]:
            for reference in [True, False]:
                result = self.tool(['ld' if reference else self.root / 'bald', '-shared', '-o', 'out', f, '--', *tail])
                self.assertEqual(result.returncode, 0, result.stderr)
                names = Elf(self.root / 'out').symbols()
                self.assertIn('f', names)
                self.assertNotIn('g', names)
        result = self.tool([self.root / 'bald', '-shared', '-o', 'out', '--', f, g])
        self.assertNotEqual(result.returncode, 0)
        result, _ = self.link('ld.lld', [f], ['--'])
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
