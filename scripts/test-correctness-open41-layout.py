#!/usr/bin/env python3
"""Open layout contracts F1239/F1240/F1242/F1262/F1268–F1273."""
import os
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')
Audit.binary = Path(sys.argv.pop(1)).resolve()


class Layout(Audit):
    machine = []

    def link(self, flavor, objects, flags=(), **kwargs):
        return super().link(flavor, objects, [*self.machine, *flags], **kwargs)

    def script(self, text, name='layout.ld'):
        path = self.root / name
        path.write_text(text)
        return path

    def good(self, flavor, objects, flags=(), reference=False, output='out'):
        result, path = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path

    def arms(self):
        return [True] if REFERENCE_ONLY else [True, False]

    def replay(self, flavor, objects, flags):
        if not REFERENCE_ONLY:
            self.compare(flavor, objects, flags)
            _, route = self.compare(flavor, objects, flags)
            self.assertIn('null-link:', route)

    def entry(self, bits=64):
        self.machine = ['-m', 'elf_i386'] if bits == 32 else []
        code = ('mov $60,%eax; mov $7,%edi; syscall' if bits == 64
                else 'mov $1,%eax; mov $7,%ebx; int $0x80')
        return self.obj('entry' + str(bits), '.text\n.globl _start,absolute_input\n'
                        '.set absolute_input,7\n_start: ' + code + '\n'
                        '.section .note.GNU-stack,"",@progbits\n',
                        target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')

    def test_f1239_cli_defined_names_precede_scripts_without_reordering_values(self):
        for bits in [32, 64]:
            obj = self.entry(bits)
            for flavor in ['bald', 'ld.lld']:
                for body in [False, True]:
                    for before in [False, True]:
                        for value in ['0', 'absolute_input', '(1 + 6)']:
                            assign = 'chosen = DEFINED(option) ? 3 : 1;'
                            script = self.script('SECTIONS { . = 0x400000; .text : { *(.text) ' +
                                                 (assign if body else '') + ' } ' +
                                                 ('' if body else assign) + ' }')
                            cli = ['--defsym=option=' + value]
                            flags = [*cli, '-T', script] if before else ['-T', script, *cli]
                            expected = None
                            for reference in self.arms():
                                path = self.good(flavor, [obj], flags, reference)
                                actual = Elf(path).symbols()['chosen']
                                if reference:
                                    expected = actual
                                else:
                                    self.assertEqual(actual, expected, (bits, flavor, body, before, value))
                                self.assertEqual(self.tool([path]).returncode, 7)
                            self.replay(flavor, [obj], flags)
            # The unused branch must stay unevaluated even during early checks.
            script = self.script('SECTIONS { . = 0x400000; .text : { '
                                 'chosen = DEFINED(option) ? 3 : 1 / .; *(.text) } }')
            for before in [False, True]:
                cli = ['--defsym=option=0']
                flags = [*cli, '-T', script] if before else ['-T', script, *cli]
                for reference in self.arms():
                    image = self.good('ld.lld', [obj], flags, reference)
                    self.assertEqual(Elf(image).symbols()['chosen'][0], 3)
                self.replay('ld.lld', [obj], flags)
            # A forward script assignment is not a command-line declaration.
            ordinary = self.script('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                   'chosen = DEFINED(option) ? 3 : 1; option = 7; }')
            for reference in self.arms():
                image = self.good('ld.lld', [obj], ['-T', ordinary], reference)
                self.assertEqual(Elf(image).symbols()['chosen'][0], 1)

    def test_f1240_memory_defined_sees_cli_names_in_both_positions(self):
        for bits in [32, 64]:
            obj = self.entry(bits)
            for flavor in ['bald', 'ld.lld']:
                for before in [False, True]:
                    for value in ['0', 'absolute_input', '(1 + 6)']:
                        script = self.script('MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : '
                                             '0x800000, LENGTH = DEFINED(option) ? 0x1000 : 0x2000 } '
                                             'SECTIONS { .text : { chosen = ABSOLUTE(.); *(.text) } >R }')
                        cli = ['--defsym=option=' + value]
                        flags = [*cli, '-T', script] if before else ['-T', script, *cli]
                        for reference in self.arms():
                            path = self.good(flavor, [obj], flags, reference)
                            image = Elf(path)
                            self.assertEqual(image.sections['.text'][3], 0x400000)
                            self.assertEqual(image.symbols()['chosen'][0], 0x400000)
                            self.assertEqual(self.tool([path]).returncode, 7)
                        self.replay(flavor, [obj], flags)
            # A similarly named forward script assignment retains LLD's phase.
            ordinary = self.script('MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : '
                                   '0x800000, LENGTH = 0x1000 } '
                                   'SECTIONS { .text : { *(.text) } >R } option = 7;')
            for reference in self.arms():
                image = self.good('ld.lld', [obj], ['-T', ordinary], reference)
                self.assertEqual(Elf(image).sections['.text'][3], 0x800000)
            # Response-file edits must refresh declaration presence and then
            # reach the real null route with the restored option.
            if not REFERENCE_ONLY:
                response = self.root / 'flags.rsp'
                script = self.script('MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : '
                                     '0x800000, LENGTH = 0x1000 } '
                                     'SECTIONS { .text : { *(.text) } >R }')
                for contents, address in [('--defsym=option=0', 0x400000), ('', 0x800000),
                                          ('--defsym=option=7', 0x400000)]:
                    response.write_text(contents)
                    flags = ['-T', script, '@' + str(response)]
                    image, _ = self.compare('ld.lld', [obj], flags)
                    self.assertEqual(Elf(image).sections['.text'][3], address)
                    self.replay('ld.lld', [obj], flags)


if __name__ == '__main__':
    unittest.main()
