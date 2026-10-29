#!/usr/bin/env python3
"""CLI/script ordering and INSERT geometry regressions (F1322–F1423)."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols


class ScriptOrderInsert(Audit):
    def script(self, text, name='script.ld'):
        path = self.root / name
        path.write_text(text + '\n')
        return path

    def image(self, flavor, objects, flags, reference=False):
        result, path = self.link(flavor, objects, flags, reference=reference,
                                 output='oracle' if reference else 'out')
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return elf(path)

    def values(self, image, names):
        symbols = elf_symbols(image)
        return {name: symbols[name][0] for name in names}

    def test_f1322_positional_and_explicit_assignments_follow_argv(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad foo\n')
        implicit = self.script('foo = 119;', 'implicit.ld')
        for flavor in ['bald', 'ld.lld']:
            for full in [False, True]:
                explicit = self.script(('SECTIONS { .text 0x400000 : { *(.text) } ' if full else '') +
                                       'foo = 2;' + (' }' if full else ''), 'explicit.ld')
                for before in [False, True]:
                    flags = [implicit, '-T', explicit] if before else ['-T', explicit, implicit]
                    with self.subTest(flavor=flavor, full=full, before=before):
                        for cli in [[], ['--defsym=foo=9']]:
                            expected = self.image(flavor, [obj], flags + cli, True)
                            actual = self.image(flavor, [obj], flags + cli)
                            self.assertEqual(self.values(actual, ['foo']), self.values(expected, ['foo']))

    def test_f1323_assignment_only_script_with_insert(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad foo\n')
        ins = self.script('SECTIONS { .mine : { foo = .; LONG(1) } } INSERT AFTER .text;', 'insert.ld')
        plain = self.script('bar = 85;', 'plain.ld')
        for flags in [['-T', plain, '-T', ins], ['-T', ins, '-T', plain]]:
            expected = self.image('ld.lld', [obj], flags, True)
            actual = self.image('ld.lld', [obj], flags)
            self.assertEqual(self.values(actual, ['bar']), self.values(expected, ['bar']))
            self.assertEqual(elf_symbols(actual)['foo'][0], actual['sections']['.mine'][0][3])
            names = list(actual['sections'])
            self.assertLess(names.index('.text'), names.index('.mine'))
            self.assertLess(names.index('.mine'), names.index('.data'))

    def test_f1324_top_level_assignments_follow_orphan_layout(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad foo\n')
        for before in [False, True]:
            commands = ['foo = 85;', 'SECTIONS { .mine : { foo = .; LONG(1) } } INSERT AFTER .text;']
            ins = self.script(' '.join(commands if before else commands[::-1]))
            expected = self.image('ld.lld', [obj], ['-T', ins], True)
            actual = self.image('ld.lld', [obj], ['-T', ins])
            self.assertEqual(self.values(actual, ['foo']), self.values(expected, ['foo']))

    def test_f1332_numeric_defsym_before_insert(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        for flavor in ['bald', 'ld.lld']:
            for anchor in ['AFTER .text', 'BEFORE .data']:
                ins = self.script('SECTIONS { .mine : { LONG(1) } } INSERT ' + anchor + ';')
                for value in ['0', '0x10']:
                    for before in [False, True]:
                        flags = ['--defsym=zork=' + value, '-T', ins] if before else ['-T', ins, '--defsym=zork=' + value]
                        with self.subTest(flavor=flavor, anchor=anchor, value=value, before=before):
                            expected = self.image(flavor, [obj], flags, True)
                            actual = self.image(flavor, [obj], flags)
                            self.assertEqual(self.values(actual, ['zork']), self.values(expected, ['zork']))

    def test_f1333_partial_expression_defsym_order(self):
        obj = self.obj('entry', '.globl _start, b\n_start: ret\n.data\nb: .quad 2\n')
        for flavor in ['bald', 'ld.lld']:
            script = self.script('a = 2;')
            for rhs in ['_start', 'b+1', 'b-b+5', '7']:
                for before in [False, True]:
                    flags = ['--defsym=a=' + rhs, '-T', script] if before else ['-T', script, '--defsym=a=' + rhs]
                    with self.subTest(flavor=flavor, rhs=rhs, before=before):
                        expected = self.image(flavor, [obj], ['-r', *flags], True)
                        actual = self.image(flavor, [obj], ['-r', *flags])
                        self.assertEqual(elf_symbols(actual)['a'][:2], elf_symbols(expected)['a'][:2])


    def test_f1322_retained_script_edits_match_fresh(self):
        obj = self.obj('entry', '.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        implicit = self.script('foo = 119;', 'implicit.ld')
        explicit = self.script('foo = 2;', 'explicit.ld')
        for flavor in ['bald', 'ld.lld']:
            for value in [2, 9, 2]:
                explicit.write_text(f'SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} foo = {value}; }}\n')
                image, _ = self.compare(flavor, [obj], [implicit, '-T', explicit])
                self.assertEqual(elf_symbols(elf(image))['foo'][0], value)
                image, stderr = self.compare(flavor, [obj], [implicit, '-T', explicit])
                self.assertIn('null-link:', stderr)
                self.assertEqual(self.tool([image]).returncode, 7)



if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
