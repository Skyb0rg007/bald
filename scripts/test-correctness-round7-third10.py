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

    def test_f1355_multilib_target_from_emulation_or_archive(self):
        x64 = self.obj('x64', '.globl foo\nfoo: ret\n')
        x32 = self.obj('x32', '.globl foo\nfoo: ret\n', 'i386-linux-gnu')
        bar = self.obj('bar', '.globl bar\nbar: call foo\nret\n', 'i386-linux-gnu')
        for directory, obj in [('d64', x64), ('d32', x32)]:
            (self.root / directory).mkdir()
            self.checked(['ar', 'rc', directory + '/libfoo.a', obj])
        self.checked(['ar', 'rc', 'libbar.a', bar])
        for prefix in [['-m', 'elf_i386'], ['--whole-archive', 'libbar.a', '--no-whole-archive'],
                       ['-m', 'elf_i386', '--whole-archive', 'libbar.a', '--no-whole-archive']]:
            flags = ['-shared', *prefix, '-Ld64', '-Ld32', '--whole-archive', '-lfoo']
            for reference in ([True, False] if '-m' in prefix else [False]):
                result, path = self.link('bald', [], flags, reference=reference)
                self.assertEqual(result.returncode, 0, (prefix, reference, result.stderr))
                self.assertEqual(path.read_bytes()[4], 1)
                self.assertIn('foo', Elf(path).symbols())


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
