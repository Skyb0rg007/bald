#!/usr/bin/env python3
"""GNU synthetic INFO placement, COMMON copy sites, version nominations and ARM flags."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
Audit.binary = Path(sys.argv.pop(1)).resolve()

class Repairs(Audit):
    def test_info_relocations(self):
        obj = self.obj('input', '.globl _start\n.text\n_start: ret\n.data\np: .quad _start,p,_start\n.section .hii,"a"\n.byte 1\n')
        for kind in ['INFO', 'COPY']:
            script = self.root / 's.ld'
            script.write_text('SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } .rela (' + kind + ') : { *(.rela .rela.*) } .hii : { KEEP(*(.hii)) } /DISCARD/ : { *(.dynsym) *(.dynstr) *(.dynamic) *(.hash .gnu.hash) *(.interp) } }')
            for reference in [True, False]:
                result, path = self.link('bald', [obj], ['-pie', '-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                sections = Elf(path).sections
                self.assertIn('.rela', sections, (kind, reference, sections))
                self.assertEqual(sections['.rela'][1], 4)
                self.assertEqual(sections['.rela'][9], 24)
                self.assertEqual(Elf(path).headers[sections['.rela'][6]][1], 2)
                self.assertGreaterEqual(sections['.hii'][3], sections['.rela'][3] + sections['.rela'][5])

    def test_common_own_direct_and_got(self):
        libobj = self.obj('lib', '.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1: .quad 6001\n')
        lib = self.root / 'lib.so'
        self.checked(['ld', '-shared', libobj, '-o', lib])
        for direct in [True, False]:
            code = 'mov s1(%rip),%rdi' if direct else 'mov s1@GOTPCREL(%rip),%rax; mov (%rax),%rdi'
            obj = self.obj('main', '.text\n.globl _start\n_start: ' + code + '; mov $60,%eax; syscall\n.comm s1,8,8\n')
            for reference in [True, False]:
                result, path = self.link('bald', [lib, obj], ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.tool([path]).returncode, 6001 % 256 if direct else 0)

    def test_script_default_version_order(self):
        libobj = self.obj('lib', '.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1: .quad 2001\n')
        ver = self.root / 'v'; ver.write_text('V2 { global: s1; };')
        lib = self.root / 'lib.so'
        self.checked(['ld', '-shared', libobj, '--version-script', ver, '-o', lib])
        obj = self.obj('main', '.text\n.globl _start\n_start: ret\n.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1: .quad 3001\n')
        for node in ['', 'VX', 'V2']:
            script = self.root / 'vmain'; script.write_text(node + ' { global: s1; _start; local: *; };')
            for earlier in [True, False]:
                objects = [lib, obj] if earlier else [obj, lib]
                for reference in [True, False]:
                    result, path = self.link('bald', objects, ['--version-script', script], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual('s1' in Elf(path).symbols(dynamic=True), earlier or node == 'V2')
                result, path = self.link('ld.lld', objects, ['--version-script', script])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('s1', Elf(path).symbols(dynamic=True))

    def test_arm_pipeline(self):
        obj = self.obj('arm', '.globl _start\n_start: bx lr\n', target='armv7a-linux-gnueabihf')
        for flag in ['-p', '--no-pipeline-knowledge', '-no-pipeline-knowledge']:
            result, _ = self.link('bald', [obj], ['-m', 'armelf_linux_eabi', flag])
            self.assertEqual(result.returncode, 0, result.stderr)

if __name__ == '__main__':
    unittest.main()
