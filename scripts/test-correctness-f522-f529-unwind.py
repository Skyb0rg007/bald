#!/usr/bin/env python3
"""Resolved FDE liveness, neutralized partial inputs and stable header tables."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols
from correctness_unwind import frames, check_header


def cie(word=8, encoding=0x1b):
    return ('.section .eh_frame,"a",@progbits\n.Lcie:\n.long .Lcie_end-.Lcie_body\n'
            '.Lcie_body: .long 0\n.byte 1\n.asciz "zR"\n.uleb128 1\n'
            f'.sleb128 -{word}\n.byte {16 if word == 8 else 8}\n.uleb128 1\n.byte {encoding}\n'
            f'.byte 0x0c,{7 if word == 8 else 4},{word},0x90,1\n.balign {word}\n.Lcie_end:\n')


def fde(name, target, word=4):
    return (f'.L{name}: .long .L{name}_end-.L{name}_body\n.L{name}_body: .long .-.Lcie\n'
            f'{".quad" if word == 8 else ".long"} {target}\n'
            f'{".quad" if word == 8 else ".long"} 1\n.uleb128 0\n.balign 8\n.L{name}_end:\n')


class Unwind(Audit):
    def header(self, path):
        parsed = elf(path)
        row, data = parsed['sections']['.eh_frame_hdr']
        self.assertEqual(data[0], 1)
        return row, data

    def test_f528_resolves_global_targets_and_distinguishes_absolute_and_raw(self):
        code = self.obj('code', '.section .text.foo,"ax"\n.globl foo\nfoo: ret\n')
        for form in ['global', 'absolute', 'raw']:
            obj = self.obj('frames', '.globl _start\n_start: ret\n' + cie() +
                           fde('start', '_start-.') + fde('other',
                           'foo-.' if form == 'global' else 'absy-.' if form == 'absolute' else '0x1234') +
                           ('.globl absy\n.set absy,0x500000\n' if form == 'absolute' else ''))
            for flavor in ['ld.lld', 'bald']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj, code], ['--gc-sections', '--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode, 0, (form, flavor, reference, result.stderr))
                    parsed, cies, records = frames(path)
                    if flavor == 'ld.lld':
                        self.assertEqual(len(records), 1, (form, reference, records))
                        check_header(parsed, records)
                    else:
                        self.assertEqual(len(records), 1 if form == 'absolute' else 2, (form, reference, records))
                        row, data = self.header(path)
                        if form == 'global':
                            self.assertIn('foo', parsed.symbols())
                        if form == 'absolute':
                            check_header(parsed, records)
                        else:
                            self.assertEqual(data[:4], b'\x01\x1b\xff\xff')
                            self.assertEqual(row[5], 8)

    def test_f528_nonzero_relocation_against_null_is_dead(self):
        for target, instructions in [('riscv64-linux-gnu', 'ret'), ('loongarch64-linux-gnu', 'ret')]:
            provider = self.obj('provider', '.section .text.foo,"axG",@progbits,foo,comdat\n'
                                '.globl foo\n.type foo,@function\nfoo: .cfi_startproc\n'
                                + instructions + '\n.cfi_endproc\n', target)
            duplicate = self.root / 'duplicate.o'
            duplicate.write_bytes(provider.read_bytes())
            result, partial = self.link('ld.lld', [provider, duplicate], ['-r'], output='partial.o', reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            start = self.obj('start', '.text\n.globl _start\n_start: .cfi_startproc\n'
                             'bl foo\nret\n.cfi_endproc\n' if target.startswith('loong') else
                             '.text\n.globl _start\n_start: .cfi_startproc\ncall foo\nret\n.cfi_endproc\n', target)
            for flavor in ['ld.lld', 'bald']:
                for reference in [False, True] if flavor == 'ld.lld' else [False]:
                    result, path = self.link(flavor, [partial, start], ['--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode, 0, (target, flavor, reference, result.stderr))
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 2, (target, flavor, records))
                    check_header(parsed, records)

    def test_f528_comdat_global_pc_uses_winning_definition(self):
        first = self.obj('winner', '.text\n.globl _start\n_start: lea foo(%rip),%rax\nret\n'
                         '.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo: ret\n' +
                         cie() + fde('start', '_start-.') + fde('foo', 'foo-.'))
        second = self.obj('loser', '.section .text.foo,"axG",@progbits,foo,comdat\n'
                          '.globl foo\nfoo: nop\nret\n' + cie() + fde('foo', 'foo-.'))
        for reference in [True, False]:
            result, path = self.link('ld.lld', [first, second], ['--gc-sections', '--eh-frame-hdr'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            parsed, _, records = frames(path)
            self.assertEqual(len(records), 3)
            self.assertEqual(sum(record['pc'] == parsed.symbols()['foo'][0] for record in records), 2)
            unique = list({record['pc']: record for record in reversed(records)}.values())
            check_header(parsed, unique)

    def test_f529_duplicate_starts_keep_first_only_in_lld_header(self):
        for order in ['sorted', 'reversed']:
            obj = self.obj('duplicate', '.globl _start\n_start: ret\n.globl f\nf: ret\n' + cie() +
                           (fde('start', '_start-.') if order == 'sorted' else '') +
                           fde('one', 'f-.') + fde('two', 'f-.') +
                           (fde('start', '_start-.') if order != 'sorted' else ''))
            for flavor in ['ld.lld', 'bald']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj], ['--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode == 0, flavor == 'ld.lld', (flavor, reference, result.stderr))
                    if flavor == 'bald':
                        self.assertIn(b'overlapping FDEs', result.stderr)
                        continue
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 3)
                    row, data = self.header(path)
                    self.assertEqual(struct.unpack_from('<I', data, 8)[0], 2)
                    self.assertEqual(row[5], 28)
                    unique = list({record['pc']: record for record in reversed(records)}.values())
                    check_header(parsed, unique)
                    f = parsed.symbols()['f'][0]
                    first = next(record for record in records if record['pc'] == f)
                    entries = [struct.unpack_from('<ii', data, at) for at in range(12, len(data), 8)]
                    self.assertEqual(next(fde + row[3] for pc, fde in entries if pc + row[3] == f), first['address'])
            # No search table is requested: retain both original FDE programs.
            for flavor in ['ld.lld', 'bald']:
                result, path = self.link(flavor, [obj])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(frames(path)[2]), 3)


if __name__ == '__main__':
    Unwind.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
