#!/usr/bin/env python3
"""Frozen ordinals 301–350: ELF weak references, TLS, copies and segments."""
from pathlib import Path
import subprocess
import sys
import unittest

from correctness_completion_support import Audit, elf


class Elf(Audit):
    def test_f917_discarded_weak_definition_keeps_weak_binding(self):
        a = self.obj('group-a', '.globl _start\n_start: jmp foo\n.section .foo,"aG",@progbits,zz,comdat\n')
        b = self.obj('group-b', '.section .foo,"aG",@progbits,zz,comdat\n.weak foo\nfoo:\n')
        for flags in [[], ['-shared']]:
            for reference in [True, False]:
                result, output = self.link('ld.lld', [a, b], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                symbols = self.checked(['readelf', '-Ws', output])
                self.assertRegex(symbols.decode(), r'WEAK\s+DEFAULT\s+UND foo')

    def test_f931_excluded_definitions_do_not_clash_in_final_links(self):
        a = self.obj('regular', '.text\n.globl foo,_start\nfoo:\n_start: ret\n')
        b = self.obj('excluded', '.section .text.exclude,"axe",@progbits\n.globl foo\nfoo: ret\n')
        for flavor in ['bald', 'ld.lld']:
            for objects in [[a, b], [b, a]]:
                for flags in [[], ['-shared']]:
                    result, output = self.link(flavor, objects, flags)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn('.text.exclude', elf(output)['sections'])
            result, output = self.link(flavor, [b], ['-r'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(elf(output)['sections']['.text.exclude'][0][2] & 0x80000000)

    def test_f914_unbound_arm_relative_weak(self):
        cases = [
            '.inst.w 0xf85f0004\n.reloc 0,R_ARM_THM_PC12,t\n',
            '.inst.w 0xf2af0004\n.reloc 0,R_ARM_THM_ALU_PREL_11_0,t\n',
            'movw r0, :lower16:t - .\nmovt r0, :upper16:t - .\n.word t - .\n',
        ]
        for index, code in enumerate(cases):
            obj = self.obj('weak' + str(index), '.syntax unified\n.thumb\n.weak t\n.text\n.globl _start\n_start:\n' + code,
                           'thumbv7a-linux-gnueabi')
            payloads = []
            for reference in [True, False]:
                result, output = self.link('ld.lld', [obj], ['-Ttext=0x10000'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                payloads.append(elf(output)['sections']['.text'][1])
            self.assertEqual(*payloads)

    def test_f918_nondefault_copy_exports_default_version_alias(self):
        lib = self.obj('library', '''.data
.globl foo_v1,foo3
.symver foo_v1,foo@v1,remove
.symver foo3,foo@@@v3
.type foo_v1,@object
.size foo_v1,4
.type foo3,@object
.size foo3,4
foo_v1:
foo3: .long 1
.text
.globl getfoo
.type getfoo,@function
getfoo: movq foo3@GOTPCREL(%rip),%rax; movl (%rax),%eax; ret
.section .note.GNU-stack,"",@progbits
''')
        versions = self.root / 'versions'; versions.write_text('v1 {}; v3 {};')
        self.checked(['ld', '-shared', lib, '--version-script=' + str(versions), '-o', 'libcopy.so'])
        main = self.root / 'main.c'
        main.write_text('extern int foo; __asm__(".symver foo, foo@v1"); int getfoo(void); int main(void){foo=42;return getfoo();}')
        self.checked(['gcc', '-fno-pic', '-fno-pie', '-c', main, '-o', 'main.o'])
        for linker in [self.root / 'ld.lld']:
            self.checked(['gcc', '-no-pie', '-Wl,--no-fork', '-Wl,--threads=1', '-B' + str(self.root) + '/',
                          '-fuse-ld=lld', 'main.o', '-L.', '-lcopy', '-Wl,-rpath,' + str(self.root), '-o', 'copy'])
            self.assertEqual(self.tool([self.root / 'copy']).returncode, 42)
            symbols = self.checked(['readelf', '--dyn-syms', '-W', 'copy'])
            self.assertIn(b'foo@v1', symbols)
            self.assertIn(b'foo@v3', symbols)

    def test_f919_lld_preserves_old_glibc_exit_hooks(self):
        obj = self.obj('atexit', '''.weak __start___libc_atexit
.weak __stop___libc_atexit
.globl _start
_start: lea __start___libc_atexit(%rip),%rax; lea __stop___libc_atexit(%rip),%rdx; ret
.section __libc_atexit,"aw",@progbits
.quad _start
''')
        for reference in [True, False]:
            result, output = self.link('ld.lld', [obj], ['--gc-sections'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(elf(output)['sections']['__libc_atexit'][0][5], 8)

    def test_f932_nonpaged_script_loads_do_not_map_headers(self):
        obj = self.obj('text', '.globl _start\n_start: ret\n')
        script = self.root / 'script'
        for flag in ['-N', '-n']:
            script.write_text('SECTIONS { . = 0x1000; .text : AT(0x200) { *(.text) } }')
            for flavor in ['bald', 'ld.lld']:
                result, output = self.link(flavor, [obj], [flag, '-T', script])
                self.assertEqual(result.returncode, 0, result.stderr)
                loads = [p for p in elf(output)['programs'] if p[0] == 1]
                self.assertEqual(len(loads), 1)
                self.assertEqual((loads[0][3], loads[0][4]), (0x1000, 0x200))

    def test_f946_tbss_does_not_overlap_loaded_data(self):
        obj = self.obj('tbss', '''.globl _start
.text
_start: movzbl dv+0x80(%rip),%edi; movl $60,%eax; syscall
.section .tdata,"awT",@progbits
.p2align 3
.quad 1
.section .tbss,"awT",@nobits
.p2align 6
.zero 12
.data
dv: .fill 0x100,1,0x55
.section .data2,"aw"
.fill 0x100,1,0x66
''')
        script = self.root / 'script'
        script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } . = ALIGN(0x10000); .tdata : { *(.tdata) } .tbss : { *(.tbss) } .data : { *(.data) } .data2 : { *(.data2) } }')
        for reference in [True, False]:
            result, output = self.link('ld.lld', [obj], ['-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.tool([output]).returncode, 85)

    def test_f947_misaligned_variant_one_thread_block(self):
        script = self.root / 'script'
        script.write_text('SECTIONS { . = 0x10000; .text : {*(.text*)} .tdata 0x20008 : {*(.tdata*)} .tbss : {*(.tbss*)} }')
        for target, code in [
            ('aarch64-linux-gnu', 'add x0,x0,#:tprel_lo12_nc:d0\nret'),
            ('armv7a-linux-gnueabihf', '.word d0(tpoff)\nbx lr'),
            ('riscv64-linux-gnu', 'addi a0,tp,%tprel_lo(d0)\nret'),
        ]:
            obj = self.obj('tls', '.text\n.globl _start\n_start:\n' + code + '\n.section .tdata,"awT",%progbits\n.p2align 3\nd0: .quad 11\n.section .tbss,"awT",%nobits\n.p2align 6\n.space 8\n', target)
            contents = []
            for reference in [True, False]:
                result, output = self.link('ld.lld', [obj], ['-static', '-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                contents.append(elf(output)['sections']['.text'][1])
            self.assertEqual(*contents, target)

    def test_f961_partial_stack_policy(self):
        for executable in [False, True]:
            flags = 'x' if executable else ''
            obj = self.obj('stack', '.text\nfoo: ret\n.section .note.GNU-stack,"' + flags + '",@progbits\n')
            for flavor in ['bald', 'ld.lld']:
                for policy in ['execstack', 'noexecstack']:
                    values = []
                    for reference in [True, False]:
                        result, output = self.link(flavor, [obj], ['-r', '-z', policy], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        values.append(elf(output)['sections']['.note.GNU-stack'][0][2])
                    self.assertEqual(*values, (executable, flavor, policy))

    def test_f963_notype_dso_does_not_steal_common_storage(self):
        (self.root / 'ld').symlink_to(self.binary)
        main = self.root / 'main.c'
        main.write_text('long x; int main(void){return x;}')
        self.checked(['gcc', '-fcommon', '-fno-pic', '-fno-pie', '-c', main, '-o', 'main.o'])
        for size, expected in [(0, 0), (8, 7)]:
            obj = self.obj('notype', '.data\n.globl x\nx: .quad 7\n.size x,' + str(size) + '\n')
            self.checked(['ld', '-shared', obj, '-o', 'libnotype.so'])
            self.checked(['gcc', '-no-pie', '-B' + str(self.root) + '/', 'main.o', './libnotype.so', '-Wl,-rpath,' + str(self.root), '-o', 'common'])
            self.assertEqual(self.tool([self.root / 'common']).returncode, expected)

    def test_f953_lld_preserves_overaligned_gnu_property(self):
        obj = self.obj('property', '.text\n.globl _start\n_start: ret\n.section .note.gnu.property,"a"\n.p2align 4\n.long 4,16,5\n.asciz "GNU"\n.p2align 4\n.long 0xc0000000,4,7,0\n', 'aarch64-linux-gnu')
        for reference in [True, False]:
            result, output = self.link('ld.lld', [obj], ['-r'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            notes = self.checked(['readelf', '-n', output])
            self.assertIn(b'BTI', notes)
            self.assertIn(b'PAC', notes)

    def test_f962_indirect_bss_provider_only_enlarges_common(self):
        (self.root / 'ld').symlink_to(self.binary)
        sources = {
            'a': 'int common1[8]; void foo(void){for(int i=0;i<8;i++)common1[i]=-1;}',
            'b': 'extern int common1[8]; void foo(void); int bar(void){foo();return common1[4];}',
            'm': 'int common1[1]; int bar(void); int main(void){return bar()+1;}',
        }
        for name, source in sources.items():
            (self.root / (name + '.c')).write_text(source)
            self.checked(['gcc', '-fcommon', '-fPIC', '-c', name + '.c', '-o', name + '.o'])
        self.checked(['gcc', '-shared', 'a.o', '-Wl,-soname,liba.so', '-o', 'liba.so'])
        self.checked(['gcc', '-shared', 'b.o', '-Wl,--no-as-needed', './liba.so', '-Wl,-rpath,' + str(self.root), '-o', 'libb.so'])
        self.checked(['gcc', '-B' + str(self.root) + '/', 'm.o', '-Wl,--as-needed', './liba.so', './libb.so',
                      '-Wl,-rpath,' + str(self.root), '-o', 'indirect-common'])
        self.assertEqual(self.tool([self.root / 'indirect-common']).returncode, 0)


if __name__ == '__main__':
    Elf.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
