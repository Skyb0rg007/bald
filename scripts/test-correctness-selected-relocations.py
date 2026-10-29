#!/usr/bin/env python3
"""Focused GNU GOT, marker, PPC32, RISC-V and unwind-relocation controls."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Relocations(Audit):
    def test_F1401_literal_script_got_is_relative_but_native_abs_is_fixed(self):
        code = '.globl _start\n_start:mov fixed@GOTPCREL(%rip),%rdi;lea __ehdr_start(%rip),%rax;sub %rax,%rdi;cmp $42,%rdi;mov $3,%edi;jne 1f;mov $42,%edi;1:mov $60,%eax;syscall\n.data\n.globl absword\nabsword:.quad fixed\n'
        use = self.obj('use', code)
        native = self.obj('native', '.globl fixed\n.set fixed,42\n')
        flags = ['-pie', '--no-relax', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2']
        script = self.root / 'literal.ld'
        script.write_text('fixed = 42;')
        for flavor in ['bald', 'ld.lld']:
            for inputs in [[use, '--defsym=fixed=42'], [use, script], [use, native]]:
                expected = 42 if flavor == 'bald' and native not in inputs else 3
                for reference in [True, False]:
                    result, path = self.link(flavor, inputs, flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.tool([path]).returncode, expected, (flavor, inputs, reference))
                    e = Elf(path)
                    self.assertEqual(int.from_bytes(e.bytes_at(e.symbols()['absword'][0], 8), 'little'), 42)
                self.compare(flavor, inputs, flags)
                self.compare(flavor, inputs, flags)

        for binding in ['.weak fixed', '.globl fixed\n.hidden fixed', '.globl fixed\n.protected fixed', '']:
            native = self.obj('native-variant', code + binding + '\n.set fixed,42\n')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [native], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.tool([path]).returncode, 3)

    def test_F1412_live_strong_marker_keeps_its_first_input_section(self):
        first = self.obj('first', '.section myset,"aw"\n.globl entry_a\nentry_a:.quad 1\n.section myset,"awR",@progbits,unique,1\n.globl entry_b\nentry_b:.quad 8\n')
        self.checked(['as', self.root / 'first.s', '-o', first])
        other = self.obj('other', '.section myset,"aw"\n.quad 2\n')
        for binding in ['.globl', '.weak']:
            start = self.obj('start', '.globl _start\n_start:call sum;mov %eax,%edi;mov $60,%eax;syscall\n')
            source = self.root / 'sum.c'
            source.write_text('extern const long __start_myset[], __stop_myset[]' +
                              (' __attribute__((weak))' if binding == '.weak' else '') +
                              ';long sum(void){long s=0;for(const long*p=__start_myset;p<__stop_myset;p++)s+=*p;return s;}')
            main = self.root / 'sum.o'
            self.checked(['gcc', '-O1', '-fno-asynchronous-unwind-tables', '-c', source, '-o', main])
            for flavor in ['bald', 'ld.lld']:
                for mode in ['start-stop-gc', 'nostart-stop-gc']:
                    flags = ['--gc-sections', '-z', mode]
                    result, path = self.link(flavor, [start, main, first, other], flags, reference=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = self.tool([path]).returncode
                    if flavor == 'bald' and mode == 'start-stop-gc' and binding == '.globl':
                        self.assertEqual(expected, 9)
                    result, path = self.link(flavor, [start, main, first, other], flags)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.tool([path]).returncode, expected, (flavor, mode, binding))
                    self.compare(flavor, [start, main, first, other], flags)

    def test_F1425_secure_ppc32_got_has_no_executable_flag(self):
        source = self.root / 'ppc.c'
        source.write_text('extern int value; int read_value(void){return value;}')
        for pic in ['-fpic', '-fPIC']:
            obj = self.root / 'ppc.o'
            self.checked(['powerpc-linux-gnu-gcc', '-O1', pic, '-msecure-plt', '-c', source, '-o', obj])
            for reference in [True, False]:
                path = self.root / 'ppc.so'
                result = self.tool(['powerpc-linux-gnu-ld', '-shared', '--fatal-warnings', obj, '-o', path]) if reference else self.link('bald', [obj], ['-shared', '--fatal-warnings'])[0]
                if not reference:
                    path = self.root / 'out'
                self.assertEqual(result.returncode, 0, result.stderr)
                image = elf(path)
                self.assertEqual(image['sections'].get('.got', ((0, 0, 0), b''))[0][2] & 4, 0)
                self.assertNotIn(7, [p[1] for p in Elf(path).segments if p[0] == 1])
            self.compare('bald', [obj], ['-shared', '--fatal-warnings'])

    def test_F1430_riscv_output_arch_matches_both_elf_classes(self):
        for bits in [32, 64]:
            obj = self.obj('riscv', '.globl _start\n_start:ret\n', f'riscv{bits}-unknown-elf')
            for name in ['riscv', 'riscv:rv32', 'riscv:rv64']:
                for quoted in [False, True]:
                    script = self.root / 'riscv.ld'
                    script.write_text('OUTPUT_ARCH(' + ('"' + name + '"' if quoted else name) + ') SECTIONS { . = 0x10000; .text : { *(.text) } }')
                    path = self.root / 'reference'
                    self.checked(['riscv64-linux-gnu-ld', '-m', f'elf{bits}lriscv', '-T', script, obj, '-o', path])
                    for flavor in ['bald', 'ld.lld']:
                        result, path = self.link(flavor, [obj], ['-T', script])
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.compare(flavor, [obj], ['-T', script])

    def test_F1432_emit_relocs_names_rebuilt_eh_frame(self):
        empty = self.obj('empty', '.section .eh_frame,"a",@progbits\n.p2align 3\nB:\n.text\n.globl _start\n_start:mov $B,%edi;call f;ret\n')
        frame = self.obj('frame', '.globl f\nf:.cfi_startproc\nret\n.cfi_endproc\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, path = self.link(flavor, [empty, frame], ['--emit-relocs'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                image = elf(path)
                off, info, addend = next(row for row in struct.iter_unpack('<QQq', image['sections']['.rela.text'][1]) if row[1] & 0xffffffff == 10)
                self.assertEqual(info >> 32 != 0, flavor == 'bald')
                if flavor == 'bald':
                    report = self.checked(['readelf', '-rW', path])
                    self.assertIn(b'.eh_frame + 0', report)
                    self.assertEqual(addend, 0)
            self.compare(flavor, [empty, frame], ['--emit-relocs'])

        # A nonempty input can lose a duplicate CIE. Describe the final
        # resolved label plus its addend, consistently with the patched word.
        second = self.obj('second', '.section .eh_frame,"a",@progbits\nB:\n.text\n.globl _start\n_start:.cfi_startproc\nret\n.cfi_endproc\n.data\n.quad B+24\n')
        for reference in [True, False]:
            result, path = self.link('bald', [frame, second], ['--emit-relocs'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            image = elf(path)
            _, info, addend = struct.unpack('<QQq', image['sections']['.rela.data'][1])
            self.assertNotEqual(info >> 32, 0)
            self.assertEqual(addend, int.from_bytes(image['sections']['.data'][1], 'little') - image['sections']['.eh_frame'][0][3])
        self.compare('bald', [frame, second], ['--emit-relocs'])


if __name__ == '__main__':
    unittest.main()
