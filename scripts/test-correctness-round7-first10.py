#!/usr/bin/env python3
"""Regression coverage for correctness round 7, F1334--F1343."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Round7(Audit):
    def test_f1334_absolute_exact_library_stays_under_search_directory(self):
        entry = self.obj('entry', '.globl _start\n_start: call foo\n')
        a = self.obj('a', '.globl foo\nfoo: mov $3,%eax; ret\n')
        b = self.obj('b', '.globl foo\nfoo: mov $5,%eax; ret\n')
        archive = self.root / 'x.a'
        self.checked(['ar', 'rc', archive, a])
        nested = self.root / ('sub' + str(archive))
        nested.parent.mkdir(parents=True)
        self.checked(['ar', 'rc', nested, b])
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, [entry, '-Lsub', '-l:' + str(archive)])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'\xb8\x05\x00\x00\x00\xc3', Elf(image).section_bytes(Elf(image).sections['.text']))
        nested.unlink()
        for flavor in ['bald', 'ld.lld']:
            result, _ = self.link(flavor, [entry, '-Lsub', '-l:' + str(archive)])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'cannot find', result.stderr)


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
