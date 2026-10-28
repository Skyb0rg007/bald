#!/usr/bin/env python3
"""Independent qualification of the F780/F784/F816 unchecked siblings."""
from pathlib import Path
import os
import shutil
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf, elf_object
from reference_lld import reference_lld_dir


class OutsideLayout(Audit):
    def pair(self, objects, flags=(), compare=None):
        outputs = []
        for reference in [True, False]:
            result, output = self.link('ld.lld', objects, flags,
                                       output='reference' if reference else 'candidate',
                                       reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            image = elf(output)
            self.assert_headers(image)
            outputs.append(image)
        if compare:
            self.assertEqual(compare(outputs[0]), compare(outputs[1]))
        # Repeat through a warm cache and compare against a fresh incremental
        # link: publication and retained plans must agree with the cold path.
        self.compare('ld.lld', objects, flags)
        self.compare('ld.lld', objects, flags)
        return outputs

    def assert_headers(self, image):
        width = image['bits']
        data, endian = image['data'], image['endian']
        phoff = struct.unpack_from(endian + ('Q' if width == 64 else 'I'),
                                   data, 32 if width == 64 else 28)[0]
        phsize, count = struct.unpack_from(endian + 'HH', data, 54 if width == 64 else 42)
        self.assertEqual(count, len(image['programs']))
        self.assertLessEqual(phoff + count * phsize, len(data))
        loads = [p for p in image['programs'] if p[0] == 1]
        for p in image['programs']:
            self.assertLessEqual(p[2] + p[5], len(data))
            if p[0] == 1:
                self.assertLessEqual(p[5], p[6])
                self.assertEqual((p[2] - p[3]) % max(1, p[7]), 0)
            if p[0] == 6:
                self.assertEqual((p[2], p[5]), (phoff, count * phsize))
                self.assertTrue(any(load[2] <= p[2] and p[2] + p[5] <= load[2] + load[5]
                                    and load[3] <= p[3] and p[3] + p[6] <= load[3] + load[6]
                                    for load in loads))

    def test_f780_nonallocated_only_images_across_elf_classes_and_orders(self):
        for bits, big, machine in [(64, False, 62), (32, False, 3),
                                   (64, False, 183), (64, True, 183),
                                   (64, True, 22), (64, False, 243)]:
            with self.subTest(bits=bits, big=big, machine=machine):
                obj = elf_object(self.root / 'empty.o',
                                 [{'name': '.debug_info', 'type': 1, 'data': b'empty-input'}],
                                 bits=bits, big=big, machine=machine)
                for flags in [[], ['-static'], ['--gc-sections', '-e', '0']]:
                    images = self.pair([obj], flags)
                    for index, image in enumerate(images):
                        # Bald's established empty-image layout omits a LOAD
                        # when nothing is allocated. LLD maps its headers alone.
                        # Both plans must describe exactly what their writer emits.
                        self.assertEqual(sorted(p[0] for p in image['programs']),
                                         [1, 6, 0x6474e551] if index == 0 else [0x6474e551])
                        self.assertEqual(image['sections']['.debug_info'][1], b'empty-input')

    def test_f780_zero_base_and_low_text_keep_program_header_contract(self):
        for target, code in [('x86_64-linux-gnu', 'ret'), ('i386-linux-gnu', 'ret'),
                             ('aarch64-linux-gnu', 'ret'), ('s390x-linux-gnu', 'br %r14')]:
            obj = self.obj('text', '.text\n.globl _start\n_start: ' + code + '\n', target)
            for address in [0, 0x10, 0x100, 0x1000]:
                for spelling in ['-Ttext=', '--section-start=.text=']:
                    with self.subTest(target=target, address=address, spelling=spelling):
                        images = self.pair([obj], ['--image-base=0', spelling + hex(address)])
                        for image in images:
                            self.assertEqual(image['sections']['.text'][0][3], address)

    def test_f780_section_order_intentionally_unmapped_headers(self):
        obj = self.obj('ordered', '.globl _start\n_start: mov $60,%eax\nmov $42,%edi\nsyscall\n')
        for order in ['TEXT DATA BSS RODATA', '=0x500000 TEXT DATA BSS RODATA',
                      'EHDR PHDR TEXT DATA BSS RODATA']:
            for flavor in ['bald', 'ld.lld']:
                for extra in [[], ['-z', 'norelro'], ['-z', 'noseparate-code']]:
                    flags = ['-static', '--section-order=' + order, *extra]
                    result, output = self.link(flavor, [obj], flags)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                    image = elf(output)
                    self.assert_headers(image)
                    self.assertEqual(any(p[0] == 6 for p in image['programs']),
                                     flavor == 'ld.lld' and 'EHDR' in order)
                    self.assertEqual(self.tool([output]).returncode, 42)
                    self.compare(flavor, [obj], flags)

    def test_f784_synthetic_outputs_advance_inheritance_cursor(self):
        cases = [('x86_64-linux-gnu',
                  'movq foo@GOTPCREL(%rip),%rax\naddq foo@GOTPCREL(%rip),%rax\nret', '.quad'),
                 ('aarch64-linux-gnu',
                  'adrp x0,:got:foo\nldr x0,[x0,:got_lo12:foo]\nret', '.quad'),
                 ('armv7a-linux-gnueabihf',
                  '.syntax unified\nldr r0,1f\nbx lr\n1: .word foo(GOT)', '.word')]
        for target, code, directive in cases:
            obj = self.obj('synthetic', '.text\n.globl _start\n_start: ' + code +
                           '\n.section .rodata,"a"\n.globl foo\nfoo: ' + directive + ' 1\n', target)
            for got_name in ['.got', '.loader_slots']:
                script = self.root / 'synthetic.ld'
                script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
                                  '.rodata : { *(.rodata) } ' + got_name +
                                  ' : { *(.got) } .pad : { BYTE(42); . = ALIGN(8); } '
                                  '.pad2 : { BYTE(43); } }')
                with self.subTest(target=target, name=got_name):
                    images = self.pair([obj], ['--no-relax', '-T', script],
                                       lambda image: [(image['sections'][name][0][2] & 3,
                                                       image['sections'][name][1][0])
                                                      for name in ['.pad', '.pad2']])
                    for image in images:
                        for name in ['.pad', '.pad2']:
                            row = image['sections'][name][0]
                            self.assertEqual(row[2] & 3, 3)
                            self.assertTrue(any(p[0] == 1 and p[1] & 2
                                                and p[3] <= row[3] < p[3] + p[6]
                                                for p in image['programs']))

    def test_f816_combreloc_orders_relative_then_symbol_and_offset(self):
        obj = self.obj('relocations', '.text\n.globl _start\n_start: ret\n.data\n'
                       '.quad zeta,alpha,local,zeta,alpha,local\nlocal: .quad 42\n')
        outputs = {}
        for combine in [True, False]:
            flags = ['-shared', '-z', 'combreloc' if combine else 'nocombreloc']
            outputs[combine] = self.pair([obj], flags)
            for image in outputs[combine]:
                records = list(struct.iter_unpack('<QQq', image['sections']['.rela.dyn'][1]))
                if combine:
                    keys = [(0 if info & 0xffffffff == 8 else 1, info >> 32, offset)
                            for offset, info, _ in records]
                    self.assertEqual(keys, sorted(keys))
                    tags = dict(struct.iter_unpack('<qQ', image['sections']['.dynamic'][1]))
                    if 0x6ffffff9 in tags:
                        self.assertTrue(all(info & 0xffffffff == 8
                                            for _, info, _ in records[:tags[0x6ffffff9]]))
        # nocombreloc must preserve discovery among ordinary symbolic records;
        # sorting must not happen unconditionally when the flag disables it.
        records = list(struct.iter_unpack('<QQq', outputs[False][1]['sections']['.rela.dyn'][1]))
        symbolic = [(info >> 32, offset) for offset, info, _ in records if info >> 32]
        self.assertNotEqual(symbolic, sorted(symbolic))

    def test_f816_exported_ifunc_resolver_can_call_an_executable_symbol(self):
        source = ('void foo(void) __attribute__((ifunc("resolve_foo"))); '
                  'static void foo_impl(void) {} extern void abort(void); '
                  'void test(void) { void (*pg)(void)=foo; if(pg!=foo_impl) abort(); pg(); } '
                  'static void *resolve_foo(void) { extern void zoo(void); '
                  'void (*pz)(void)=zoo; pz(); return foo_impl; }')
        main = 'extern void test(void); void zoo(void) {} int main(void) { test(); return 42; }'
        targets = [('gcc', None, None),
                   ('aarch64-linux-gnu-gcc', 'qemu-aarch64-static', '/usr/aarch64-linux-gnu'),
                   ('riscv64-linux-gnu-gcc', 'qemu-riscv64-static', '/usr/riscv64-linux-gnu')]
        for compiler, emulator, sysroot in targets:
            self.assertIsNotNone(shutil.which(compiler), compiler)
            if emulator:
                self.assertIsNotNone(shutil.which(emulator), emulator)
            library_c, main_c = self.root / 'ifunc.c', self.root / 'main.c'
            library_c.write_text(source)
            main_c.write_text(main)
            library_o, main_o = self.root / 'ifunc.o', self.root / 'main.o'
            self.checked([compiler, '-O0', '-fPIC', '-c', library_c, '-o', library_o])
            self.checked([compiler, '-O0', '-fno-PIE', '-c', main_c, '-o', main_o])
            for reference in [True, False]:
                driver = reference_lld_dir() if reference else self.root
                for eager in [False, True]:
                    for needed in [False, True]:
                        with self.subTest(compiler=compiler, reference=reference, eager=eager, needed=needed):
                            common = [compiler, '-fuse-ld=lld', '-B' + str(driver) + os.sep]
                            options = ['-Wl,-z,now'] if eager else []
                            if needed:
                                options += ['-Wl,--as-needed']
                            library, output = self.root / 'libifunc.so', self.root / 'ifunc-exe'
                            self.checked([*common, '-shared', library_o, '-o', library, *options])
                            self.checked([*common, '-no-pie', main_o, library,
                                          '-Wl,-rpath,' + str(self.root), '-o', output, *options])
                            command = [emulator, '-L', sysroot, output] if emulator else [output]
                            result = self.tool(command)
                            self.assertEqual(result.returncode, 42, result.stderr.decode(errors='replace'))


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
