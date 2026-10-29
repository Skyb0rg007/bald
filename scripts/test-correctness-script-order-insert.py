#!/usr/bin/env python3
"""CLI/script ordering and INSERT geometry regressions (F1322–F1423)."""
from pathlib import Path
import sys
import os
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
        for payload in ['', 'LONG(1)']:
            for before in [False, True]:
                commands = ['foo = 85;', 'SECTIONS { .mine : { foo = .; ' + payload + ' } } INSERT AFTER .text;']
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

    def test_f1402_lld_defined_observes_parse_position(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n')
        script = self.script('SECTIONS { seen = DEFINED(marker) ? marker : 99; marker = 5; after = marker; } INSERT AFTER .text;')
        for flavor in ['bald', 'ld.lld']:
            for before in [False, True]:
                flags = ['--defsym=marker=256', '-T', script] if before else ['-T', script, '--defsym=marker=256']
                with self.subTest(flavor=flavor, before=before):
                    expected = self.image(flavor, [obj], flags, True)
                    actual = self.image(flavor, [obj], flags)
                    self.assertEqual(self.values(actual, ['seen', 'marker', 'after']),
                                     self.values(expected, ['seen', 'marker', 'after']))


    def test_f1402_native_definition_visibility(self):
        entry = self.obj('entry', '.globl _start\n_start: ret\n')
        native = self.obj('native', '.globl marker\n.set marker, 42\n')
        script = self.script('SECTIONS { seen = DEFINED(marker); marker = 5; } INSERT AFTER .text;')
        for native_before in [False, True]:
            flags = ([native] if native_before else []) + ['-T', script, '--defsym=marker=256'] + ([] if native_before else [native])
            with self.subTest(native_before=native_before):
                expected = self.image('ld.lld', [entry], flags, True)
                actual = self.image('ld.lld', [entry], flags)
                self.assertEqual(self.values(actual, ['seen', 'marker']), self.values(expected, ['seen', 'marker']))

    def test_f1402_retained_defined_script_edits(self):
        entry = self.obj('entry', '.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        script = self.script('')
        for value in [99, 77, 99]:
            script.write_text(f'SECTIONS {{ seen = DEFINED(marker) ? marker : {value}; marker = 5; after = marker; }} INSERT AFTER .text;\n')
            flags = ['-T', script, '--defsym=marker=256']
            for _ in range(2):
                image, _ = self.compare('ld.lld', [entry], flags)
                self.assertEqual(self.values(elf(image), ['seen', 'marker', 'after']), {'seen': value, 'marker': 256, 'after': 5})
                self.assertEqual(self.tool([image]).returncode, 7)
    def test_f1416_f1423_dynamic_insert_converges(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.rodata\n.byte 7\n.data\n.quad 3\n.section .bar,"aw"\n.long 2\n')
        for mode in [[], ['-pie'], ['-shared']]:
            for anchor in ['AFTER .text', 'AFTER .rodata', 'AFTER .data', 'BEFORE .bss']:
                for prefix in ['. = ALIGN(16);', '. = . + 4;', 'begin = .;']:
                    script = self.script('SECTIONS { ' + prefix + ' .a2 : { *(.bar) } end = .; } INSERT ' + anchor + ';')
                    with self.subTest(mode=mode, anchor=anchor, prefix=prefix):
                        expected = self.image('bald', [obj], [*mode, '-T', script], True)
                        actual = self.image('bald', [obj], [*mode, '-T', script])
                        base = anchor.split()[-1] if anchor.startswith('AFTER') else '.data'
                        def relative(image):
                            at, extent = image['sections'][base][0][3:6:2]
                            row = image['sections']['.a2'][0]
                            cursor = at + extent
                            if prefix == '. = ALIGN(16);':
                                cursor = (cursor + 15) & ~15
                            return row[3] - cursor, row[5], elf_symbols(image)['end'][0] - row[3]
                        self.assertEqual(relative(actual), relative(expected))

    def test_f1417_insert_alignment_is_internal_padding(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad 3\n.section .foo,"aw"\n.long 1\n.section .bar,"aw"\n.long 2\n')
        for flavor in ['bald', 'ld.lld']:
            for anchor in ['AFTER .text', 'AFTER .data']:
                script = self.script('SECTIONS { .a1 : { *(.foo) . = ALIGN(256); } .a2 : { *(.bar) } } INSERT ' + anchor + ';')
                with self.subTest(flavor=flavor, anchor=anchor):
                    expected = self.image(flavor, [obj], ['-T', script], True)
                    actual = self.image(flavor, [obj], ['-T', script])
                    base = anchor.split()[-1]
                    def placement(image):
                        one, two = [image['sections'][name][0] for name in ['.a1', '.a2']]
                        previous = image['sections'][base][0]
                        # Default header reservations differ between linkers. Check
                        # the displacement and padding against each image's actual VMA.
                        self.assertEqual(one[5], ((one[3] + 4 + 255) & ~255) - one[3])
                        self.assertEqual(two[3], one[3] + one[5])
                        self.assertEqual(image['sections']['.a1'][1][:4], b'\1\0\0\0')
                        return one[3] - previous[3] - previous[5], one[8], two[8]
                    self.assertEqual(placement(actual), placement(expected))

    def test_f1417_header_alignment_does_not_raise_section_alignment(self):
        obj = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad 3\n.section .foo,"aw"\n.long 1\n.bss\n.space 16\n')
        for flavor in ['bald', 'ld.lld']:
            script = self.script('SECTIONS { .a1 ALIGN(256) : { *(.foo) } } INSERT AFTER .data;')
            for reference in [True, False]:
                image = self.image(flavor, [obj], ['-T', script], reference)
                data, added = [image['sections'][name][0] for name in ['.data', '.a1']]
                self.assertEqual(added[3], (data[3] + data[5] + 255) & ~255)
                self.assertEqual(added[8], 1)
                self.assertLessEqual(added[3] + added[5], image['sections']['.bss'][0][3])

    def test_f1423_real_gcc_registry_runtime(self):
        source = self.root / 'registry.c'
        source.write_text('__attribute__((section(".mytab"), used)) static int a=3, b=4;\n'
                          'extern int __tab_start[], __tab_end[];\n'
                          'int main(void) { int s=0; for(int*p=__tab_start;p<__tab_end;p++) s+=*p; return s; }\n')
        driver = self.root / 'ld'
        driver.symlink_to(self.binary)
        script = self.script('SECTIONS { __tab_start = .; .mytab : { KEEP(*(.mytab)) } __tab_end = .; } INSERT AFTER .rodata;')
        for mode in [[], ['-no-pie']]:
            output = self.root / 'registry'
            result = self.tool(['gcc', '-B' + str(self.root) + '/', '-O1', *mode, source,
                                '-Wl,--no-fork,--threads=1', '-Wl,-T,' + str(script), '-o', output])
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertEqual(self.tool([output]).returncode, 7)

    def test_upgrade_revalidates_old_expression_and_layout_records(self):
        baseline = os.environ.get('BALD_SCRIPT_BASELINE')
        if not baseline:
            self.skipTest('set BALD_SCRIPT_BASELINE to verify upgrade from an older linker')
        old = self.root / 'previous'
        old.mkdir()
        (old / 'ld.lld').symlink_to(Path(baseline).resolve())
        obj = self.obj('entry', '.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        script = self.script('SECTIONS { seen = DEFINED(marker) ? marker : 99; marker = 5; after = marker; } INSERT AFTER .text;')
        flags = ['-T', script, '--defsym=marker=256']
        previous = self.tool([old / 'ld.lld', '--no-fork', '--threads=1', '--incremental',
                              *flags, obj, '-o', self.root / 'out'], cache=True)
        self.assertEqual(previous.returncode, 0, previous.stderr.decode(errors='replace'))
        self.assertEqual(elf_symbols(elf(self.root / 'out'))['seen'][0], 256)
        image, stderr = self.compare('ld.lld', [obj], flags)
        self.assertEqual(elf_symbols(elf(image))['seen'][0], 99)
        self.assertNotIn('null-link:', stderr)
        self.assertEqual(self.tool([image]).returncode, 7)

    def test_f1402_retained_dso_definitions_remain_visible(self):
        entry = self.obj('entry', '.globl _start\n_start: ret\n.data\n.quad external\n')
        provider = self.obj('provider', '.data\n.globl external\nexternal: .long 7\n')
        library = self.root / 'libprovider.so'
        self.checked(['ld', '-shared', provider, '-o', library])
        script = self.script('SECTIONS { seen = DEFINED(external); } INSERT AFTER .text;')
        for before in [False, True]:
            flags = [library, '-T', script] if before else ['-T', script, library]
            flags += ['--defsym=marker=256']
            with self.subTest(before=before):
                expected = self.image('ld.lld', [entry], flags, True)
                actual = self.image('ld.lld', [entry], flags)
                self.assertEqual(self.values(actual, ['seen']), self.values(expected, ['seen']))


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
