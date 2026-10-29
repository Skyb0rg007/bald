#!/usr/bin/env python3
"""Partial output format refusal, with the GNU/LLD ELF-selector distinction."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


def arms():
    return [True] if REFERENCE_ONLY else [True, False]


class Formats(Audit):
    def setUp(self):
        super().setUp()
        self.objfile = self.obj('input', '''.text
.globl _start
_start:mov number(%rip),%edi
mov $60,%eax
syscall
.data
.globl number
number:.long 42
.quad _start
.section .note.GNU-stack,"",@progbits
''')

    def partial(self, flavor, options, reference):
        return self.link(flavor, [self.objfile], ['-r', *options], reference=reference, output='partial.o')

    def check_elf_relocations(self, path):
        image = elf(path)
        self.assertEqual(image['bits'], 64)
        self.assertEqual(struct.unpack_from('<H', image['data'], 18)[0], 62)
        self.assertEqual(struct.unpack_from('<H', image['data'], 16)[0], 1)
        types = {info & 0xffffffff for name, (_, data) in image['sections'].items()
                 if name.startswith('.rela') for _, info, _ in struct.iter_unpack('<QQq', data)}
        self.assertIn(1, types)  # R_X86_64_64 retains the pointer's relocation.
        self.assertIn(2, types)  # R_X86_64_PC32 retains the data reference.

    def test_raw_formats_cannot_publish_a_partial_object(self):
        for flavor in ['bald', 'ld.lld']:
            for raw in ['binary', 'ihex', 'srec']:
                for options in [['--oformat=' + raw], ['--oformat', raw]]:
                    for reference in arms():
                        result, _ = self.partial(flavor, options, reference)
                        self.assertNotEqual(result.returncode, 0, (flavor, options))
                script = self.root / 'raw.ld'
                script.write_text('OUTPUT_FORMAT(' + raw + ')\nSECTIONS { .text : { *(.text) } .data : { *(.data) } }\n')
                for reference in arms():
                    result, _ = self.partial(flavor, ['-T', script], reference)
                    self.assertNotEqual(result.returncode, 0, (flavor, raw))

    def test_GNU_rejects_incompatible_class_machine_and_generic_targets(self):
        for name in ['elf32-i386', 'elf64-littleaarch64', 'elf64-little', 'elf64-big']:
            for reference in arms():
                result, _ = self.partial('bald', ['--oformat=' + name], reference)
                self.assertNotEqual(result.returncode, 0, name)
        for flavor in ['bald', 'ld.lld']:
            for name in ['elf32-i386', 'elf64-littleaarch64']:
                script = self.root / 'target.ld'
                script.write_text('OUTPUT_FORMAT(' + name + ')\nSECTIONS { .text : { *(.text) } .data : { *(.data) } }\n')
                for reference in arms():
                    result, _ = self.partial(flavor, ['-T', script], reference)
                    self.assertNotEqual(result.returncode, 0, (flavor, name))

    def test_LLD_CLI_ELF_names_only_select_ELF_kind(self):
        # LLD23 deliberately does not derive class/machine from CLI elf* names;
        # script OUTPUT_FORMAT is a target identity and is tested separately.
        for name in ['elf', 'elf64-x86-64', 'elf32-i386', 'elf64-littleaarch64']:
            for reference in arms():
                result, path = self.partial('ld.lld', ['--oformat=' + name], reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.check_elf_relocations(path)

    def test_compatible_partial_consumption_and_changed_script_retention(self):
        for flavor, names in [('bald', ['default', 'elf64-x86-64']), ('ld.lld', ['elf', 'elf64-x86-64'])]:
            for name in names:
                for reference in arms():
                    result, partial = self.partial(flavor, ['--oformat=' + name], reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.check_elf_relocations(partial)
                    result, image = self.link(flavor, [partial], ['-e', '_start'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual(self.tool([image]).returncode, 42)
        # GNU's CLI target replaces the script target. LLD's CLI ELF-kind
        # selector leaves a script's raw/incompatible target in effect.
        override = self.root / 'override.ld'
        for target in ['binary', 'elf32-i386']:
            override.write_text('OUTPUT_FORMAT(' + target + ')\n')
            for flavor in ['bald', 'ld.lld']:
                for reference in arms():
                    result, path = self.partial(flavor, ['-T', override, '--oformat=elf64-x86-64'], reference)
                    if flavor == 'bald':
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        self.check_elf_relocations(path)
                    else:
                        self.assertNotEqual(result.returncode, 0)
        if REFERENCE_ONLY:
            return
        script = self.root / 'changing.ld'
        script.write_text('OUTPUT_FORMAT(elf64-x86-64)\n')
        for _ in range(2):
            result, path = self.link('bald', [self.objfile], ['-r', '-T', script], warm=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.check_elf_relocations(path)
        script.write_text('OUTPUT_FORMAT(binary)\n')
        for warm in [True, False]:
            result, path = self.link('bald', [self.objfile], ['-r', '-T', script], warm=warm)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('output format', result.stderr.decode())


if __name__ == '__main__':
    unittest.main()
