#!/usr/bin/env python3
"""F46 competing provider geometry, partial/LTO representation and retained edits."""
import itertools
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Commons(Audit):
    def provider(self, name, size, alignment, section='.bss', weak=False, kind='object'):
        # The symbol's alignment is less than its containing section's alignment.
        obj = self.obj(name, f'{section}\n.balign 256\n.zero {alignment}\n'
                       f'.globl foo\n.type foo,@{kind}\nfoo: .zero {size}\n.size foo,{size}\n'
                       + ('.weak foo\n' if weak else '')
                       + f'.text\n.globl probe{name}\nprobe{name}: ret\n')
        library = self.root / f'{name}.so'
        self.checked(['ld', '-shared', '-soname', library.name, obj, '-o', library])
        return library

    def geometry(self, image):
        e = Elf(image)
        foo = e.symbols()['foo']
        alias = e.symbols()['alias']
        neighbor = e.symbols()['neighbor']
        self.assertEqual(alias[0], foo[0])
        self.assertGreaterEqual(neighbor[0] + neighbor[1], neighbor[0])
        self.assertTrue(neighbor[0] + neighbor[1] <= foo[0]
                        or foo[0] + foo[1] <= neighbor[0])
        section = e.headers[foo[4]]
        self.assertLessEqual(foo[0] + foo[1], section[3] + section[5])
        dyn = e.sections.get('.dynamic')
        needed = []
        if dyn:
            strings = e.section_bytes(e.headers[dyn[6]])
            for at in range(dyn[4], dyn[4] + dyn[5], 16):
                tag, value = struct.unpack_from('<QQ', e.data, at)
                if tag == 1:
                    needed.append(e.string(strings, value))
        return foo[1], section[8], tuple(sorted(needed))

    def entry(self, calls=(), extent=8, align=4):
        # Write the last selected byte through one name and read through its alias.
        return self.obj('entry', '.text\n.globl _start\n_start:\n'
                        + ''.join(f'call probe{name}@PLT\n' for name in calls)
                        + 'movq $0x1919,neighbor(%rip)\nlea foo(%rip),%rax\nlea alias(%rip),%rdx\ncmp %rax,%rdx\njne 1f\n'
                        + f'test ${align - 1},%rax\njnz 1f\n'
                        + ('movaps (%rax),%xmm0\n' if align >= 16 and extent >= 16 else '')
                        + f'movb $71,{extent - 1}(%rax)\ncmpb $71,{extent - 1}(%rdx)\njne 1f\n'
                        + 'cmpq $0x1919,neighbor(%rip)\njne 1f\nxor %edi,%edi\njmp 2f\n1: mov $91,%edi\n2: mov $60,%eax\nsyscall\n')

    def test_f46_competing_dynamic_size_alignment_and_eligibility(self):
        common = self.obj('common', '.bss\n.byte 0\n.comm foo,8,4\n.comm neighbor,8,8\n')
        for section, weak, kind in [('.bss', False, 'object'), ('.data', False, 'object'),
                                    ('.bss', True, 'object'), ('.bss', False, 'function')]:
            a = self.provider('A', 128, 16)
            b = self.provider('B', 32, 64, section, weak, kind)
            for flavor, reverse, selected in itertools.product(['bald', 'ld.lld'], [False, True],
                                                               [None, (), ('A',), ('B',), ('A', 'B')]):
                libraries = [b, a] if reverse else [a, b]
                calls = () if selected is None else selected
                flags = ['--defsym=alias=foo', '-rpath', self.root,
                         '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
                objects = [self.entry(calls), common,
                           *(['--as-needed'] if selected is not None else []), *libraries]
                with self.subTest(section=section, weak=weak, kind=kind, flavor=flavor,
                                  reverse=reverse, selected=selected):
                    ref, image = self.link(flavor, objects, flags, reference=True)
                    self.assertEqual(ref.returncode, 0, ref.stderr)
                    expected = self.geometry(image)
                    # Section alignment alone is not a per-symbol guarantee; use the
                    # reference symbol's actual low bits to determine its alignment.
                    address = Elf(image).symbols()['foo'][0]
                    alignment = 4
                    if flavor == 'bald':
                        if 'A.so' in expected[2]:
                            alignment = 16
                        if 'B.so' in expected[2] and not weak and kind == 'object':
                            alignment = 64
                    self.assertEqual(address % alignment, 0)
                    objects[0] = self.entry(calls, max(1, expected[0]), alignment)
                    for reference in [True, False]:
                        result, image = self.link(flavor, objects, flags, reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        actual = self.geometry(image)
                        self.assertEqual((actual[0], actual[2]), (expected[0], expected[2]))
                        self.assertGreaterEqual(actual[1], alignment)
                        self.assertEqual(self.tool([image]).returncode, 0)

    def test_f46_archive_partial_and_ir_common_geometry(self):
        a = self.provider('A', 128, 16)
        b = self.provider('B', 32, 64)
        regular = self.obj('regular', '.comm foo,12,8\n.comm neighbor,8,8\n')
        stronger = self.obj('stronger', '.comm foo,24,32\n.globl marker\n.data\nmarker: .byte 1\n')
        self.checked(['llvm-ar', 'rcs', self.root / 'common.a', stronger])
        (self.root / 'ir.c').write_text('int foo[6] __attribute__((aligned(32))); int marker;')
        self.checked(['clang', '-flto', '-fcommon', '-c', self.root / 'ir.c', '-o', self.root / 'ir.o'])
        for flavor, representation in itertools.product(['bald', 'ld.lld'], ['loose', 'archive', 'partial', 'ir']):
            sources = [regular, self.root / 'common.a' if representation == 'archive' else
                       self.root / 'ir.o' if representation == 'ir' else stronger]
            if representation == 'partial':
                for producer in [True, False]:
                    result, partial = self.link(flavor, sources, ['-r'], output='partial.o', reference=producer)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result, partial2 = self.link(flavor, [partial], ['-r'], output='partial2.o', reference=not producer)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    # Both consumers see precisely the same reduced representation.
                    self.check_geometry_route(flavor, [partial2], a, b)
            else:
                self.check_geometry_route(flavor, sources, a, b, ir=representation == 'ir')

    def check_geometry_route(self, flavor, sources, a, b, ir=False):
        flags = ['--defsym=alias=foo', '--undefined=marker', '-rpath', self.root,
                 '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
        if ir and flavor == 'bald':
            # Use the same LLVM plugin provider as Bald's GNU adapter.
            import os
            plugins = ['-plugin', Path(os.environ['LLVM_CONFIG']).parent.parent / 'lib' / 'LLVMgold.so']
        else:
            plugins = []
        expected = None
        for reference in [True, False]:
            objects = [self.entry(('A', 'B'), 24, 32), *sources, a, b]
            result, image = self.link(flavor, objects, [*flags, *(plugins if reference else [])], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            geometry = self.geometry(image)
            if expected is None:
                expected = geometry
            if ir and flavor == 'ld.lld' and not reference:
                # LLD's bitcode COMMON becomes allocated storage before later DSOs
                # are processed (reverse the IR/DSO order and it grows to 128).
                # Bald retains COMMON until allocation and satisfies both providers.
                # Keep the representation split explicit and test its full extent.
                self.assertEqual(expected[0], 24)
                self.assertEqual(geometry[0], 128)
                self.assertEqual(geometry[2], expected[2])
                objects[0] = self.entry(('A', 'B'), 128, 32)
                result, image = self.link(flavor, objects, flags)
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                self.assertEqual((geometry[0], geometry[2]), (expected[0], expected[2]))
            self.assertEqual(self.tool([image]).returncode, 0)

        if ir and flavor == 'ld.lld':
            # Reversing the IR/DSO order makes the reference retain the native
            # enlarged COMMON; this independently identifies the policy boundary.
            for reference in [True, False]:
                objects = [self.entry(('A', 'B'), 128, 32), sources[0], a, b, sources[1]]
                result, image = self.link(flavor, objects, flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.geometry(image)[0], 128)
                self.assertEqual(self.tool([image]).returncode, 0)

    def test_f46_restarted_provider_size_alignment_and_needed_edits(self):
        common = self.obj('common', '.comm foo,8,8\n.comm neighbor,8,8\n')
        for flavor in ['bald', 'ld.lld']:
            for size, alignment, calls in [(128, 16, ('A',)), (192, 64, ('B',)),
                                           (32, 32, ('A', 'B')), (128, 16, ('A',))]:
                a = self.provider('A', size, alignment)
                b = self.provider('B', 64, 32)
                objects = [self.entry(calls), common, '--as-needed', a, b]
                flags = ['--defsym=alias=foo', '-rpath', self.root,
                         '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
                image, _ = self.compare(flavor, objects, flags)
                self.geometry(image)
                self.assertEqual(self.tool([image]).returncode, 0)
                self.compare(flavor, objects, flags)


if __name__ == '__main__':
    Commons.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
