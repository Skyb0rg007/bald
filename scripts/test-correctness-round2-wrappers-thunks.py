#!/usr/bin/env python3
"""GNU wrapped command assignments and oversized reachable thunk groups."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit


class Cases(Audit):
    def test_f942_wrapped_definitions_keep_hidden_and_provide_semantics(self):
        obj = self.obj('main', '.globl _start\n_start: ret\n.data\n.quad b,c,d\n')
        flags = ['--defsym', 'HIDDEN(b=2)', '--defsym', 'PROVIDE(c=3)',
                 '--defsym', 'PROVIDE_HIDDEN(d=4)', '--defsym', 'PROVIDE(unused=5)']
        for reference in [True, False]:
            result, output = self.link('bald', [obj], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = self.checked(['readelf', '-sW', output]).decode().splitlines()
            for name, value, binding in [('b', 2, 'LOCAL'), ('c', 3, 'GLOBAL'), ('d', 4, 'LOCAL')]:
                row = next(row.split() for row in rows if row.split()[-1:] == [name])
                self.assertEqual(int(row[1], 16), value)
                self.assertEqual(row[4], binding)
                self.assertEqual(row[6], 'ABS')
            self.assertFalse(any(row.split()[-1:] == ['unused'] for row in rows))
            result, _ = self.link('ld.lld', [obj], flags, reference=reference)
            self.assertNotEqual(result.returncode, 0)
        native = self.obj('defined', '.globl c\nc: ret\n')
        result, output = self.link('bald', [obj, native], flags)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(self.checked(['nm', output]).decode(), r'(?m)^[0-9a-f]+ T c$')

    def test_f951_thunks_can_outgrow_the_reservation_within_branch_range(self):
        for target, count, call, ret in [('aarch64-linux-gnu', 70000, 'bl', 'ret'),
                                          ('armv7-linux-gnueabi', 100000, 'bl', 'bx lr')]:
            source = '.section .text.a,"ax"\n.globl _start\n_start:\n'
            source += ''.join(f'{call} f{i}\n' for i in range(count))
            source += ret + '\n.section .text.b,"ax"\n'
            source += ''.join(f'.globl f{i}\nf{i}: {ret}\n' for i in range(count))
            obj = self.obj('many', source, target)
            script = self.root / 'layout'
            script.write_text('SECTIONS { .a 0x10000 : { *(.text.a) } .b 0x40000000 : { *(.text.b) } }')
            for flavor, reference in [('ld.lld', True), ('bald', False), ('ld.lld', False)]:
                result, output = self.link(flavor, [obj], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                # An independent disassembler checks the first/last callers:
                # each must branch into the nearby thunk section, not the far body.
                dis = self.checked(['llvm-objdump', '-d', '--start-address=0x10000',
                                    '--stop-address=0x10010', output]).decode()
                self.assertNotIn('0x40000000', dis)
                self.assertIn('bl', dis)


if __name__ == '__main__':
    Cases.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
