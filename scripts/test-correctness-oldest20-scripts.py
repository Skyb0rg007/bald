#!/usr/bin/env python3
"""Differential regressions for F1281/F1283/F1296/F1300."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Scripts(Audit):
    reference_only = False

    def script(self, text, name='script.ld'):
        path = self.root / name
        path.write_text(text + '\n')
        return path

    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, reference=reference or self.reference_only,
                                  output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(image)

    def pair(self, flavor, objects, flags, names):
        expected = self.linked(flavor, objects, flags, reference=True, output='oracle')
        actual = self.linked(flavor, objects, flags, output='candidate')
        def values(image):
            symbols = image.symbols()
            return {n: (v - symbols['_start'][0] if v >= 0x100000 else v)
                    for n in names for v in [symbols[n][0]]}
        self.assertEqual(values(actual), values(expected))
        return actual, expected

    def test_f1281_weak_as_needed_defsym_target_is_not_silently_zero(self):
        shared = self.obj('provider', '.globl foo\n.type foo,@function\nfoo:mov $42,%eax;ret\n')
        self.checked(['ld', '-shared', shared, '-o', self.root / 'provider.so'])
        for weak in [False, True]:
            entry = self.obj('entry', '.globl _start\n' + ('.weak foo\n' if weak else '') +
                             '_start:call alias\n' + ('.quad foo\n' if weak else ''))
            for extra in [[], ['-z', 'dynamic-undefined-weak'], ['-z', 'nodynamic-undefined-weak']]:
                flags = ['-pie', *extra, '--as-needed', self.root / 'provider.so', '--defsym=alias=foo']
                oracle, _ = self.link('bald', [entry], flags, reference=True, output='oracle')
                actual, _ = self.link('bald', [entry], flags, reference=self.reference_only)
                self.assertNotEqual(oracle.returncode, 0)
                self.assertNotEqual(actual.returncode, 0, actual.stderr.decode(errors='replace'))
        strong = self.obj('strong', '.globl _start\n_start:call foo;call alias\n')
        for flavor in ['bald']:
            self.pair(flavor, [strong], ['-pie', '--no-as-needed', self.root / 'provider.so', '--defsym=alias=foo'], ['alias'])

    def test_f1283_positional_assignments_and_all_defsym_forms(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        for flavor in ['bald', 'ld.lld']:
            for assignment in ['same = 52;', 'other = 52;', 'PROVIDE(other = _start);']:
                script = self.script(assignment)
                for rhs in ['7', '3+4', '_start']:
                    for before in [False, True]:
                        flags = ['--defsym=same=' + rhs, script] if before else [script, '--defsym=same=' + rhs]
                        with self.subTest(flavor=flavor, assignment=assignment, rhs=rhs, before=before):
                            self.pair(flavor, [entry], flags, ['same'])

    def test_f1283_positional_alias_observations_and_distinct_defsyms(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        script = self.script('seen = same; same = 52; after = same;')
        for flavor in ['bald', 'ld.lld']:
            self.pair(flavor, [entry], ['--defsym=same=7', script], ['seen', 'same', 'after'])
            other = self.script('other = 52;', 'other.ld')
            self.pair(flavor, [entry], [other, '--defsym=first=99', '--defsym=second=5'], ['other', 'first', 'second'])

    def test_f1296_gnu_insert_assignments_follow_numeric_defsyms(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        for body in [False, True]:
            for rhs in ['256', '128+128', '_start']:
                for before in [False, True]:
                    script = self.script('SECTIONS { ' + ('.extra : { marker = 5; }' if body else 'marker = 5;') + ' } INSERT AFTER .text;')
                    flags = ['--defsym=marker=' + rhs, '-T', script] if before else ['-T', script, '--defsym=marker=' + rhs]
                    with self.subTest(body=body, rhs=rhs, before=before):
                        self.pair('bald', [entry], flags, ['marker'])
        script = self.script('SECTIONS { .text 0x400000 : { *(.text) } marker = 5; }')
        for flavor in ['bald', 'ld.lld']:
            for before in [False, True]:
                flags = ['--defsym=marker=256', '-T', script] if before else ['-T', script, '--defsym=marker=256']
                self.pair(flavor, [entry], flags, ['marker'])

    def test_f1296_insert_observes_cli_definition_before_overwriting_it(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        script = self.script('SECTIONS { seen = DEFINED(marker) ? marker : 99; marker = 5; after = marker; } INSERT AFTER .text;')
        for rhs in ['256', '128+128']:
            for before in [False, True]:
                flags = ['--defsym=marker=' + rhs, '-T', script] if before else ['-T', script, '--defsym=marker=' + rhs]
                self.pair('bald', [entry], flags, ['seen', 'marker', 'after'])

    def test_f1296_retained_insert_edits_match_fresh_and_null(self):
        if self.reference_only:
            self.skipTest('candidate-only route proof')
        entry = self.obj('entry', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n')
        script = self.script('SECTIONS { marker = 5; } INSERT AFTER .text;')
        flags = ['-T', script, '--defsym=marker=256']
        for value in [5, 9]:
            script.write_text('SECTIONS { marker = ' + str(value) + '; } INSERT AFTER .text;\n')
            image, _ = self.compare('bald', [entry], flags)
            self.assertEqual(Elf(image).symbols()['marker'][0], value)
            image, stderr = self.compare('bald', [entry], flags)
            self.assertIn('bald: null-link:', stderr)
            self.assertEqual(self.tool([image]).returncode, 42)

    def test_f1300_gnu_queries_of_default_sections_emptied_by_gc(self):
        entry = self.obj('entry', '.globl _start\n_start:ret\n')
        data = self.obj('data', '.data\n.globl dead\ndead:.quad 1\n.bss\n.globl zero\nzero:.zero 16\n')
        for section in ['.data', '.bss', '.init', '.fini', '.rodata', '.rodata1', '.data1', '.tdata', '.tbss', '.init_array', '.fini_array', '.preinit_array', '.ctors', '.dtors', '.jcr', '.data.rel.ro', '.lrodata', '.ldata', '.lbss']:
            for query in ['ADDR', 'SIZEOF', 'ALIGNOF', 'LOADADDR']:
                script = self.script('answer = ' + query + '(' + section + ')' + (' - ADDR(.text)' if query in ['ADDR', 'LOADADDR'] else '') + ';')
                for objects in [[entry], [entry, data]]:
                    with self.subTest(section=section, query=query, objects=len(objects)):
                        self.pair('bald', objects, [script, '--gc-sections'], ['answer'])
        invalid = self.script('answer = ADDR(.nonexistent);')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, _ = self.link(flavor, [entry], [invalid, '--gc-sections'], reference=reference or self.reference_only)
                self.assertNotEqual(result.returncode, 0)


    def test_f1300_retained_default_query_edits_match_fresh_and_null(self):
        if self.reference_only:
            self.skipTest('candidate-only route proof')
        entry = self.obj('entry', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n')
        data = self.obj('data', '.data\n.quad 7\n.bss\n.zero 8\n')
        script = self.script('answer = SIZEOF(.data);')
        for expression in ['SIZEOF(.data)', 'ADDR(.bss) - ADDR(.text)', 'ALIGNOF(.bss)']:
            script.write_text('answer = ' + expression + ';\n')
            expected = self.linked('bald', [entry, data], [script, '--gc-sections'], reference=True, output='oracle')
            image, _ = self.compare('bald', [entry, data], [script, '--gc-sections'])
            self.assertEqual(Elf(image).symbols()['answer'][0], expected.symbols()['answer'][0])
            image, stderr = self.compare('bald', [entry, data], [script, '--gc-sections'])
            self.assertIn('bald: null-link:', stderr)
            self.assertEqual(self.tool([image]).returncode, 42)
        script.write_text('answer = ADDR(.nonexistent);\n')
        self.compare('bald', [entry, data], [script, '--gc-sections'], success=False)


if __name__ == '__main__':
    Scripts.reference_only = '--reference-only' in sys.argv
    if Scripts.reference_only:
        sys.argv.remove('--reference-only')
    Scripts.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
