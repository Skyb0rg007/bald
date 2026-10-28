#!/usr/bin/env python3
"""Deferred/default and combined script reference regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf


class Scripts(Audit):
    def symbols(self, path):
        return {parts[2].decode(): int(parts[0], 16)
                for line in self.checked(['nm', '--defined-only', path]).splitlines()
                if len(parts := line.split()) == 3}

    def test_f546_gnu_explicit_directive_script_replaces_builtin_layout(self):
        obj = self.obj('directives', '.globl _start,marker\n_start: ret\nmarker:\n.data\n.byte 2\n')
        for text in ['', 'value = 9;', 'ENTRY(_start)', 'EXTERN(marker)',
                     'OUTPUT_ARCH(i386:x86-64)', 'OUTPUT_FORMAT(elf64-x86-64)']:
            script = self.root / 'directives.ld'
            script.write_text(text)
            for explicit in [False, True]:
                for flavor in ['bald', 'ld.lld']:
                    expected = None
                    for reference in [True, False]:
                        objects, flags = ([obj], ['-T', script]) if explicit else ([obj, script], [])
                        result, image = self.link(flavor, objects, flags, reference=reference)
                        self.assertEqual(result.returncode, 0, (text, explicit, flavor, result.stderr))
                        parsed = elf(image)
                        actual = [(name, parsed['sections'][name][0][3]) for name in ['.text', '.data']]
                        if flavor == 'ld.lld':
                            control, control_image = self.link(flavor, [obj], output='control', reference=reference)
                            self.assertEqual(control.returncode, 0, control.stderr)
                            control_sections = elf(control_image)['sections']
                            self.assertEqual(actual, [(name, control_sections[name][0][3]) for name in ['.text', '.data']])
                            continue
                        if reference:
                            expected = actual
                        self.assertEqual(actual, expected, (text, explicit, flavor))
                        if explicit and flavor == 'bald':
                            self.assertEqual(actual, [('.text', 0), ('.data', 1)])
                            loads = [p for p in parsed['programs'] if p[0] == 1]
                            self.assertEqual(len(loads), 1)
                            self.assertGreater(loads[0][2], 0)

    def test_f539_default_script_is_deferred_and_yields_to_explicit_scripts(self):
        obj = self.obj('basic', '.globl _start\n_start: ret\n.data\n.byte 2\n')
        default = self.root / 'default.ld'
        default.write_text('SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } z = 9; }')
        variants = [('full', 'SECTIONS { . = 0x200000; .text : { *(.text) } .data : { *(.data) } y = 7; }'),
                    ('assign', 'y = 7;'), ('insert', 'SECTIONS { .foo : { BYTE(1) } } INSERT AFTER .text;')]
        for kind, text in variants:
            explicit = self.root / (kind + '.ld')
            explicit.write_text(text)
            for reversed_order in [False, True]:
                flags = ['-T', explicit, '-dT', default] if reversed_order else ['-dT', default, '-T', explicit]
                for flavor in ['bald', 'ld.lld']:
                    expected = None
                    for reference in [True, False]:
                        result, image = self.link(flavor, [obj], flags, reference=reference)
                        self.assertEqual(result.returncode, 0, (kind, flavor, result.stderr))
                        symbols = self.symbols(image)
                        actual = {name: symbols.get(name) for name in ['_start', 'z', 'y']}
                        if flavor == 'ld.lld' and kind != 'full':
                            control, control_image = self.link(flavor, [obj], ['-T', explicit], output='control', reference=reference)
                            self.assertEqual(control.returncode, 0, control.stderr)
                            self.assertEqual(actual['_start'], self.symbols(control_image)['_start'])
                            actual.pop('_start')
                        if reference:
                            expected = actual
                        self.assertEqual(actual, expected, (kind, flavor, reversed_order))
                        self.assertEqual('z' in symbols, kind == 'insert' and flavor == 'bald')
                        if kind == 'insert' and flavor == 'bald':
                            self.assertEqual(elf(image)['sections']['.foo'][0][3], symbols['_start'] + 1)

    def test_f539_default_script_sees_every_defsym_and_late_search_directory(self):
        obj = self.obj('basic', '.globl _start\n_start: ret\n')
        directory = self.root / 'scripts'
        directory.mkdir()
        (directory / 'default.ld').write_text('_START = DEFINED(_START) ? _START : 0x900; '
                                             'SECTIONS { . = _START; .text : { *(.text) } }')
        for spelling in [['-dT', 'default.ld'], ['--default-script', 'default.ld'],
                         ['--default-script=default.ld']]:
            for earlier in [False, True]:
                definition = ['--defsym', '_START=0x800']
                flags = (definition + spelling if earlier else spelling + definition) + ['-L', directory]
                for flavor in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        result, image = self.link(flavor, [obj], flags, reference=reference)
                        self.assertEqual(result.returncode, 0, (spelling, flavor, result.stderr))
                        self.assertEqual(self.symbols(image)['_start'], 0x800)

    def test_f539_ignored_default_script_contributes_no_commands(self):
        obj = self.obj('basic', '.globl _start\n_start: ret\n')
        script = self.root / 'explicit.ld'
        script.write_text('y = 7;')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['-dT', 'missing.ld', '-T', script], reference=reference)
                self.assertEqual(result.returncode == 0, flavor == 'bald', result.stderr)
                if flavor == 'bald':
                    self.assertEqual(self.symbols(image)['y'], 7)
        (self.root / 'invalid.ld').write_text('THIS IS INVALID;')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['-dT', self.root / 'invalid.ld', '-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.symbols(image)['y'], 7)


if __name__ == '__main__':
    Scripts.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
