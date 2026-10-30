#!/usr/bin/env python3
"""Fixed RISC-V calls, synthetic orphans and x86 immediate GOT rewrites."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf


class Cases(Audit):
    def test_f940_fixed_calls_relax_and_fit_tight_regions(self):
        for target in ['riscv64-linux-gnu', 'riscv32-linux-gnu']:
            for definition, flags in [('', ['--defsym=far=0x10100']), ('.globl far\n.set far,0x10100\n', [])]:
                obj = self.obj('fixed', '.text\n.globl _start\n_start: call far\nret\n' + (definition if target.startswith('riscv64') else ''), target)
                objects = [obj]
                if definition and target.startswith('riscv32'):
                    objects.append(self.obj('absolute', definition, target))
                for flavor, reference in [('ld.lld', True), ('ld.lld', False), ('bald', False)]:
                    result, output = self.link(flavor, objects, ['--relax', '-Ttext=0x10000', *flags], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    insn = struct.unpack_from('<I', elf(output)['sections']['.text'][1])[0]
                    self.assertTrue(insn & 0x7f == 0x6f or insn & 0xe003 in [0x2001, 0xa001], (target, definition, flavor, reference))
            obj = self.obj('reset', '.section .entry,"ax"\n.align 5\n.globl _reset\n_reset: tail far\n', target)
            script = self.root / 'region'
            script.write_text('MEMORY { reset : ORIGIN = 0, LENGTH = 32 } SECTIONS { .entry : { *(.entry) } >reset far = 0x100; }')
            for flavor, reference in [('ld.lld', True), ('ld.lld', False), ('bald', False)]:
                result, output = self.link(flavor, [obj], ['--relax', '-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertLessEqual(len(elf(output)['sections']['.entry'][1]), 32)

            script.write_text(script.read_text().replace('LENGTH = 32', 'LENGTH = 1'))
            for flavor in ['bald', 'ld.lld']:
                result, _ = self.link(flavor, [obj], ['--relax', '-T', script])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'overflowed', result.stderr)

    def test_f956_synthetic_orphans_and_claiming_patterns(self):
        obj = self.obj('orphan', '.globl _start\n.text\n_start: ret\n.data\n.quad _start\n')
        script = self.root / 'script'
        script.write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }')
        for flavor, names in [('bald', ['.got', '.got.plt', '.iplt', '.rela.got', '.rela.iplt', '.igot.plt']), ('ld.lld', ['.comment', '.symtab', '.strtab', '.shstrtab'])]:
            for reference in [True, False]:
                result, _ = self.link(flavor, [obj], ['-T', script, '--orphan-handling=warn'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in names:self.assertIn(name.encode(), result.stderr)
                result, _ = self.link(flavor, [obj], ['-T', script, '--orphan-handling=error'], reference=reference)
                self.assertNotEqual(result.returncode, 0)
        # LLD requires the section-name table; describe it rather than discard it.
        script.write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } .shstrtab 0 : { *(.shstrtab) } /DISCARD/ : { *(.comment) *(.got*) *(.igot*) *(.iplt) *(.rel*) *(.symtab) *(.strtab) } }')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, _ = self.link(flavor, [obj], ['-T', script, '--orphan-handling=error'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_f957_alu_and_test_drop_slots_and_keep_absolute_relocations(self):
        ops = ['addq', 'orq', 'adcq', 'sbbq', 'andq', 'subq', 'xorq', 'cmpq']
        source = '.text\n.globl _start\n_start:\n'
        for reg in ['%rax', '%r9']:
            source += ''.join(f'{op} foo@GOTPCREL(%rip),{reg}\n' for op in ops)
            source += f'testq {reg},foo@GOTPCREL(%rip)\n'
        source += 'ret\n.data\n.globl foo\nfoo: .quad 7\n'
        obj = self.obj('alu', source)
        payloads = []
        for flavor, reference in [('bald', True), ('ld.lld', True), ('bald', False), ('ld.lld', False)]:
            result, output = self.link(flavor, [obj], ['-Ttext=0x400000', '-Tdata=0x500000', '--emit-relocs'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            sections = elf(output)['sections']
            self.assertTrue('.got' not in sections or not sections['.got'][1])
            payloads.append(sections['.text'][1])
            relocations = self.checked(['readelf', '-rW', output])
            if not reference or flavor == 'bald':
                self.assertEqual(relocations.count(b'R_X86_64_32S'), 18, (flavor, reference, relocations))
        self.assertTrue(all(p == payloads[0] for p in payloads))
        for flavor in ['bald', 'ld.lld']:
            result, output = self.link(flavor, [obj], ['-pie', '--no-dynamic-linker'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(elf(output)['sections']['.got'][1]), 8)

    def test_f957_apx_register_extensions_match_lld(self):
        source = '.text\n.globl _start\n_start:\n'
        for payload in [8, 12, 72, 76]:
            for opcode in [3, 11, 19, 27, 35, 43, 51, 59, 133]:
                source += f'.byte 0xd5,{payload},{opcode},5\n.long 0\n.reloc .-4,R_X86_64_PC32,foo-4\n'
        source += 'ret\n.data\n.globl foo\nfoo: .quad 7\n'
        obj = self.obj('apx', source)
        data = bytearray(obj.read_bytes())
        header, relocs = elf(obj)['sections']['.rela.text']
        for offset in range(header[4], header[4] + len(relocs), 24):
            info = struct.unpack_from('<Q', data, offset + 8)[0]
            struct.pack_into('<Q', data, offset + 8, (info & ~0xffffffff) | 43)
        obj.write_bytes(data)
        payloads = []
        for reference in [True, False]:
            result, output = self.link('ld.lld', [obj], ['-Ttext=0x400000', '-Tdata=0x500000'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            sections = elf(output)['sections']
            self.assertTrue('.got' not in sections or not sections['.got'][1])
            payloads.append(sections['.text'][1])
        self.assertEqual(*payloads)

    def test_f957_plain_movl_relaxes_without_touching_neighbors(self):
        obj = self.obj('movl', '.text\n.globl _start\n_start: nop\nmovl foo@GOTPCREL(%rip),%eax\nret\n.data\n.globl foo\nfoo:.quad 1\n')
        for flavor in ['bald', 'ld.lld']:
            result, output = self.link(flavor, [obj], ['-Ttext=0x400000', '-Tdata=0x500000'])
            self.assertEqual(result.returncode, 0, result.stderr)
            sections = elf(output)['sections']
            self.assertTrue('.got' not in sections or not sections['.got'][1])
            self.assertEqual(sections['.text'][1][0], 0x90)
            self.assertEqual(sections['.text'][1][1], 0x8d)


if __name__ == '__main__':
    Cases.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
