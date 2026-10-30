#!/usr/bin/env python3
"""DSO demand, pinned RISC-V, ARM RWPI and GNU header-map regressions."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()

class Repairs(Audit):
    def test_visibility_and_forced_demand(self):
        libobj = self.obj('lib', '.data\n.globl s\n.type s,@object\n.size s,8\ns:.quad 7\n')
        lib = self.root / 'libtest.so'
        self.checked(['ld', '-shared', libobj, '-soname', 'libtest.so', '-o', lib])
        definition = self.obj('def', '.data\n.globl s\ns:.quad 3\n')
        common = self.obj('common', '.comm s,8,8\n')
        archive = self.root / 'libcommon.a'
        self.checked(['ar', 'rcs', archive, common])
        for visibility in ['hidden', 'protected']:
            main = self.obj('main', '.globl _start\n_start:mov s(%rip),%edi;mov $60,%eax;syscall\n.'+visibility+' s\n')
            for tail in [definition, common, archive]:
                for inputs in [[main, '--as-needed', lib, tail], [main, tail, '--as-needed', lib]]:
                    result, out = self.link('bald', inputs)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn(b'libtest.so', self.checked(['readelf', '-dW', out]))

    def test_forced_demand(self):
        libobj = self.obj('lib', '.data\n.globl s\n.type s,@object\n.size s,8\ns:.quad 7\n')
        lib = self.root / 'libtest.so'
        self.checked(['ld', '-shared', libobj, '-soname', 'libtest.so', '-o', lib])
        main = self.obj('unused', '.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n')
        for flavor in ['bald', 'ld.lld']:
            result, out = self.link(flavor, [main, '--as-needed', lib], ['-u', 's'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b'libtest.so', self.checked(['readelf', '-dW', out]))
        # A real use must continue retaining the library.
        main = self.obj('use', '.globl _start\n_start:mov s(%rip),%edi;mov $60,%eax;syscall\n')
        result, out = self.link('ld.lld', [main, '--as-needed', lib], ['-u', 's'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'libtest.so', self.checked(['readelf', '-dW', out]))

    def test_pinned_riscv(self):
        obj = self.obj('rv', '.globl _start\n_start:call f1\ncall f1\n.p2align 4\ntail f1\nf1:call f2\nnop\nf2:\n.option norvc\n.reloc ., R_RISCV_ALIGN, 4\n.4byte 0x13\ncall f1\nret\n', 'riscv64-linux-gnu', ['-march=rv64gc'])
        # LLVM appends explicit .reloc records; GNU as orders these by site.
        data = bytearray(obj.read_bytes())
        shoff = struct.unpack_from('<Q', data, 40)[0]
        for index in range(struct.unpack_from('<H', data, 60)[0]):
            header = struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * index)
            if header[1] == 4:
                start, size = header[4:6]
                rows = [data[o:o+24] for o in range(start, start+size, 24)]
                rows.sort(key=lambda row: struct.unpack_from('<Q', row)[0])
                data[start:start+size] = b''.join(rows)
        obj.write_bytes(data)
        script = self.root / 'rv.ld'
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } }')
        for flavor in ['bald', 'ld.lld']:
            for flags in [['-T', script], ['-Ttext=0x10000']]:
                result, out = self.link(flavor, [obj], flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                dis = self.checked(['llvm-objdump', '-d', out])
                self.assertIn(b'j\t', dis)

    def test_arm_rwpi(self):
        src = self.root / 'rw.c'
        src.write_text('int counter=5; int arr[4]={1,2,3,4}; static int priv=7; int get(int i){return arr[i]+counter+priv;} void bump(void){counter++;priv++;}')
        script = self.root / 'arm.ld'
        script.write_text('ENTRY(get) SECTIONS { . = 0x10000; .text : { *(.text*) } . = 0x30000; .data : { *(.data*) } .bss : { *(.bss*) } }')
        for mode in [[], ['-mthumb'], ['-mno-movt']]:
            obj = self.root / 'rw.o'
            self.checked(['clang', '--target=armv7a-none-eabi', '-frwpi', '-O2', *mode, '-c', src, '-o', obj])
            result, out = self.link('ld.lld', [obj], ['-T', script])
            self.assertEqual(result.returncode, 0, result.stderr)
            candidate = self.checked(['llvm-objdump', '-d', '--no-addresses', '--no-show-raw-insn', out])
            result, out = self.link('ld.lld', [obj], ['-T', script], reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            reference = self.checked(['llvm-objdump', '-d', '--no-addresses', '--no-show-raw-insn', out])
            normalize = lambda data: re.sub(rb'(?m)^ +[0-9a-f]+:', b'', re.sub(rb'0x[0-9a-f]+ (?=<)', b'', data))
            self.assertEqual(normalize(candidate), normalize(reference))
            self.compare('ld.lld', [obj], ['-T', script])
            if '-mno-movt' in mode:
                result, _ = self.link('bald', [obj], ['-T', script])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'R_ARM_SBREL32', result.stderr)

    def test_arm_gnu_static_base_groups(self):
        # GNU 2.42 uses the output-section base for groups, zero for MOVW/MOVT.
        obj = self.obj('groups', '.syntax unified\n.text\n.globl _start\n_start:\n'
            '.reloc ., R_ARM_MOVW_BREL_NC, data\nmovw r0,#0\n'
            '.reloc ., R_ARM_MOVT_BREL, data\nmovt r0,#0\n'
            '.reloc ., R_ARM_ALU_SB_G0_NC, data\nadd r1,r9,#0\n'
            '.reloc ., R_ARM_ALU_SB_G1_NC, data\nadd r1,r1,#0\n'
            '.reloc ., R_ARM_LDR_SB_G2, data\nldr r1,[r1,#0]\n'
            '.reloc ., R_ARM_LDC_SB_G0, data\nldc p0,c0,[r9,#0]\n'
            '.data\n.word 1\n.section .other,"aw"\n.space 0x34\ndata:.word 5\n', 'armv7a-none-eabi')
        script = self.root / 'groups.ld'
        script.write_text('SECTIONS { .text 0x10000 : { *(.text) } .data 0x30000 : { *(.data) } .other 0x30080 : { *(.other) } }')
        result, out = self.link('bald', [obj], ['-T', script])
        self.assertEqual(result.returncode, 0, result.stderr)
        dis = self.checked(['llvm-objdump', '-d', out])
        for word in [b'e30000b4', b'e3400003', b'e2891034', b'e2811000', b'e5911000', b'ed99000d']:
            self.assertIn(word, dis)

    def test_unaligned_text_segment(self):
        obj = self.obj('headers', '.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .rodata\n.quad 5\n.data\n.quad __ehdr_start\n.quad __executable_start\n')
        for base in ['0x4008ab', '0x400100']:
            result, out = self.link('bald', [obj], ['-Ttext-segment='+base])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.tool([out]).returncode, 0)
            headers = self.checked(['readelf', '-lW', out])
            first = next(line for line in headers.splitlines() if b'LOAD' in line).split()
            self.assertEqual(int(first[2], 16), 0x400000)
            symbols = self.checked(['readelf', '-sW', out])
            ehdr = next(line for line in symbols.splitlines() if b' __ehdr_start' in line)
            self.assertEqual(int(ehdr.split()[1], 16), 0x400000)
            executable = next(line for line in symbols.splitlines() if b' __executable_start' in line)
            self.assertEqual(int(executable.split()[1], 16), int(base, 16))

if __name__ == '__main__':
    unittest.main()
