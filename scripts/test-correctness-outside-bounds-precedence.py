#!/usr/bin/env python3
"""GNU unconditional default bounds preserve assignment-phase precedence."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
NAMES = ('_edata', '__bss_start', '_end')


class BoundsPrecedence(Audit):
    def obj_with_bounds(self, binding=None):
        source = '.text\n.globl _start\n_start: ret\n.data\n.globl regular\nregular: .quad 42\n'
        if binding:
            source += '.' + binding + ' ' + ','.join(NAMES) + '\n'
            source += ''.join(name + ': .quad 1\n' for name in NAMES)
        return self.obj('main', source + '.bss\n.zero 16\n')

    def symbols(self, image):
        output = self.checked(['nm', '-n', image])
        return {parts[2].decode(): int(parts[0], 16) for line in output.splitlines()
                if len(parts := line.split()) == 3}

    def bounds(self, image):
        sections = elf(image)['sections']
        data, bss = sections['.data'][0], sections['.bss'][0]
        return (data[3] + data[5], bss[3], bss[3] + bss[5])

    def test_constants_and_aliases_are_overridden_after_earlier_uses(self):
        for binding in [None, 'globl', 'weak']:
            obj = self.obj_with_bounds(binding)
            for name in NAMES:
                for expr in ['0x1234', 'regular', '_edata']:
                    flags = ['--defsym=' + name + '=' + expr]
                    # An alias read before the default assignment sees the
                    # command-line value. It must not get retroactively rebound.
                    if expr != '_edata':
                        flags += ['--defsym=observed=' + name]
                    for reference in [True, False]:
                        with self.subTest(binding=binding, name=name, expr=expr, reference=reference):
                            result, image = self.link('bald', [obj], flags, reference=reference)
                            self.assertEqual(result.returncode, 0, result.stderr.decode())
                            symbols = self.symbols(image)
                            self.assertEqual(tuple(symbols[n] for n in NAMES), self.bounds(image))
                            if expr != '_edata':
                                self.assertEqual(symbols['observed'],
                                                 0x1234 if expr == '0x1234' else symbols['regular'])

    def test_aliases_of_overridden_bounds_cannot_replace_the_final_bound(self):
        obj = self.obj_with_bounds()
        for name, target in [('_end', '_edata'), ('_edata', '_end'),
                             ('__bss_start', '_end')]:
            for reference in [True, False]:
                result, image = self.link('bald', [obj], ['--defsym=' + name + '=' + target],
                                          reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                symbols = self.symbols(image)
                self.assertEqual(tuple(symbols[n] for n in NAMES), self.bounds(image))

    def test_augment_insert_and_replacing_scripts_have_their_own_policy(self):
        obj = self.obj_with_bounds()
        for name, text, prefix, defaults in [
                ('augment', 'unrelated = 1;', [], True),
                ('augment-assignment', '_end = 0x1234;', [], True),
                ('positional-sections', 'SECTIONS { .extra : { BYTE(42); } }', [], True),
                ('insert', 'SECTIONS { .extra : { BYTE(42); } } INSERT AFTER .data;', ['-T'], True),
                ('replace', 'SECTIONS { . = 0x10000; .text : { *(.text) } '
                 '.data : { *(.data) } .bss : { *(.bss) } }', ['-T'], False),
                ('replace-assignment', '_end = 0x1234; SECTIONS { . = 0x10000; '
                 '.text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }', ['-T'], False)]:
            script = self.root / (name + '.ld')
            script.write_text(text)
            for reference in [True, False]:
                with self.subTest(script=name, reference=reference):
                    result, image = self.link('bald', [obj], [*prefix, script], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    symbols = self.symbols(image)
                    if defaults:
                        sections = elf(image)['sections']
                        self.assertTrue(set(NAMES).issubset(symbols))
                        self.assertEqual(symbols['__bss_start'], sections['.bss'][0][3])
                        self.assertGreaterEqual(symbols['_end'],
                                                sections['.bss'][0][3] + sections['.bss'][0][5])
                    else:
                        self.assertNotIn('_edata', symbols)
                        self.assertNotIn('__bss_start', symbols)
                        self.assertEqual(symbols.get('_end'), 0x1234 if 'assignment' in name else None)

    def test_dynamic_export_records_use_final_bounds_and_preserve_earlier_aliases(self):
        obj = self.obj_with_bounds()
        # A real DSO forces dynamic sections even on a non-PIE executable.
        provider = self.obj('provider', '.globl provider\nprovider: ret\n')
        result, library = self.link('bald', [provider], ['-shared'], output='provider.so', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        for name in NAMES:
            for reference in [True, False]:
                flags = ['-E', '--no-as-needed', '--defsym=' + name + '=0x1234',
                         '--defsym=observed=' + name]
                result, image = self.link('bald', [obj, library], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                parsed = elf(image)
                strings = parsed['sections']['.dynstr'][1]
                symbols = {}
                for offset, info, other, section, value, size in struct.iter_unpack(
                        '<IBBHQQ', parsed['sections']['.dynsym'][1]):
                    symbols[strings[offset:].split(b'\0', 1)[0].decode()] = (value, section)
                self.assertEqual(tuple(symbols[n][0] for n in NAMES), self.bounds(image))
                self.assertEqual(symbols['observed'][0], 0x1234)
                self.assertTrue(all(symbols[n][1] not in [0, 0xfff1] for n in NAMES))
        self.compare('bald', [obj, library], flags)
        self.compare('bald', [obj, library], flags)


if __name__ == '__main__':
    unittest.main()
