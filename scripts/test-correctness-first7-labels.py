#!/usr/bin/env python3
"""Personality-aware temporary labels in final/partial links (F1519/F1520)."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()

class Labels(Audit):
    def check_discard_rules(self, partial):
        source = self.root/'labels.s'
        source.write_text('.globl _start\n_start: nop\n..dd: nop\n_.L_x: nop\n.Lfoo: nop\n')
        obj = self.root/'labels.o'
        self.checked(['as', '-L', source, '-o', obj])
        for flavor in ('bald', 'ld.lld'):
            for discard in ([], ['-X'], ['--discard-none']):
                flags = (['-r'] if partial else []) + discard
                names = []
                for reference in (True, False):
                    result, image = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    names.append({row.split()[-1] for row in self.checked(['nm', image]).decode().splitlines()})
                self.assertEqual(names[0], names[1], (flavor, flags))
                self.assertIn('_start', names[1])
                self.compare(flavor, [obj], flags)
                self.compare(flavor, [obj], flags)

    def test_final_discard_rules(self):
        self.check_discard_rules(False)

    def test_partial_discard_rules(self):
        self.check_discard_rules(True)

    def test_merge_temporaries_follow_personality(self):
        source = self.root/'merge.s'
        source.write_text('.globl _start\n.text\n_start: ret\n'
                          '.section .rodata.str1.1,"aMS",@progbits,1\n'
                          '.Lstr: .asciz "temporary"\n..str: .asciz "ordinary"\n')
        obj = self.root/'merge.o'
        self.checked(['as', '-L', source, '-o', obj])
        for flavor in ('bald', 'ld.lld'):
            for flags in ([], ['-X'], ['--discard-none']):
                names = []
                for reference in (True, False):
                    result, image = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    names.append({row.split()[-1] for row in self.checked(['nm', image]).decode().splitlines()})
                self.assertEqual(names[0], names[1], (flavor, flags))
                self.compare(flavor, [obj], flags)

    def test_riscv_keeps_nonmerge_labels_by_default(self):
        obj = self.obj('riscv', '.globl _start\n_start: nop\n.Luser: nop\nret\n',
                       target='riscv64-linux-gnu', flags=('-Wa,-L',))
        for discard in (False, True):
            flags = ['-X'] if discard else []
            for reference in (True, False):
                result, image = self.link('ld.lld', [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                names = self.checked(['readelf', '-sW', image]).decode()
                self.assertEqual('.Luser' in names, not discard)

if __name__ == '__main__':
    unittest.main()
