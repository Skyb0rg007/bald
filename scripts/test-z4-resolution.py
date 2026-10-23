#!/usr/bin/env python3
"""Z4 resolution regressions against GNU ld 2.44 and pinned LLD 23."""
import platform
import sys
import unittest
from script_support import load_script

base = load_script('test-cataloged-options.py', 'z4_support')

@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux and GNU ld and pinned LLD references')
class Resolution(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    elf_linkers = base.CatalogedOptions.elf_linkers
    read = base.CatalogedOptions.read

    def archive(self, name, *objects):
        self.run_tool(['ar', 'rcs', name + '.a', *objects])
        return name + '.a'

    def dso(self, name, source):
        obj = self.obj(name, source)
        self.run_tool([base.GNU, '-shared', '-o', name + '.so', '-soname', name + '.so', obj])
        return name + '.so'

    def symbol(self, name):
        rows = [line.split() for line in self.read('-sW').splitlines() if line.split()[-1:] == [name]]
        self.assertTrue(rows, name)
        return rows[-1]

    def test_Z4_1_shared_definitions_enlarge_common(self):
        common = self.obj('common', '.data\n.quad value\n.comm value,4,4\n.comm neighbour,4,4\n')
        for section in ['.bss', '.data']:
            for weak in [False, True]:
                library = self.dso('provider', f'{section}\n.globl value\n' +
                                   ('.weak value\n' if weak else '') +
                                   '.type value,@object\n.size value,64\nvalue: .zero 64\n')
                for pair in self.elf_linkers():
                    observations = []
                    for linker in pair:
                        self.run_tool([linker, '-o', 'out', 'entry.o', common, library])
                        observations.append(int(self.symbol('value')[2]))
                    self.assertEqual(*observations, (section, weak, pair))

    def test_Z4_1_as_needed_common_size(self):
        common = self.obj('common', '.data\n.quad value\n.comm value,4,4\n')
        library = self.dso('provider', '.bss\n.globl value\n.type value,@object\n.size value,64\nvalue: .zero 64\n')
        for pair in self.elf_linkers():
            observed = []
            for linker in pair:
                self.run_tool([linker, '-o', 'out', 'entry.o', common, '--as-needed', library])
                observed.append((int(self.symbol('value')[2]), 'provider.so' in self.read('-dW')))
            self.assertEqual(*observed)

    def test_Z4_1_nondefault_common_visibility(self):
        library = self.dso('provider', '.bss\n.globl value\n.type value,@object\n.size value,64\nvalue: .zero 64\n')
        for visibility in ['hidden', 'protected', 'internal']:
            common = self.obj('common', f'.comm value,4,4\n.{visibility} value\n')
            for pair in self.elf_linkers():
                observed = []
                for linker in pair:
                    self.run_tool([linker, '-o', 'out', 'entry.o', common, library])
                    observed.append(int(self.symbol('value')[2]))
                self.assertEqual(*observed, (visibility, pair))

    def test_Z4_2_hidden_common_referenced_by_dso(self):
        common = self.obj('common', '.comm value,4,4\n.hidden value\n')
        library = self.dso('user', '.data\n.quad value\n')
        for pair in self.elf_linkers():
            for linker in pair:
                result = self.run_tool([linker, '-o', 'out', 'entry.o', common, library], success=False)
                self.assertNotEqual(result.returncode, 0, str(linker))
                self.assertIn('value', result.stderr)

    def test_Z4_7_ignored_duplicate_visibility(self):
        public = self.obj('public', '.data\n.globl value\nvalue: .quad 42\n')
        hidden = self.obj('hidden', '.data\n.globl value\n.hidden value\nvalue: .quad 99\n')
        library = self.dso('user', '.data\n.quad value\n')
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', '-z', 'muldefs', '-E', 'entry.o', public, hidden, library])
            self.assertEqual(self.symbol('value')[4:6], ['GLOBAL', 'DEFAULT'])

    def test_Z4_8_unique_weak_precedence(self):
        objects = {}
        for binding in ['unique', 'weak', 'global']:
            value = {'unique': 11, 'weak': 22, 'global': 33}[binding]
            objects[binding] = self.obj(binding, '.data\n' +
                ('.weak value\n' if binding == 'weak' else '.globl value\n') +
                ('.type value,@gnu_unique_object\n' if binding == 'unique' else '') +
                f'value: .quad {value}\n')
        for order in [('weak', 'unique'), ('unique', 'weak'), ('unique', 'global'), ('global', 'unique')]:
            for multiple in [False, True]:
                observed = []
                for linker in [base.LLD, self.root / 'ld.lld']:
                    result = self.run_tool([linker, '-o', 'out', 'entry.o', *(objects[b] for b in order),
                                            *(['-z', 'muldefs'] if multiple else [])], success=False)
                    if 'global' in order and not multiple:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn('value', result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        observed.append((self.symbol('value')[4], int(self.symbol('value')[1], 16) - int(self.symbol('datum')[1], 16)))
                if observed:
                    self.assertEqual(*observed, (order, multiple))

    def test_Z4_3_assignments_before_archive_prevent_extraction(self):
        main = self.obj('main', '.data\n.quad value\n')
        archive = self.archive('provider', self.obj('provider', '.data\n.globl value, extracted\nvalue: .quad 99\nextracted: .quad 1\n'))
        for kind in ['defsym', 'defsym_separate', 'assignment', 'provide', 'implicit_assignment', 'implicit_provide']:
            text = 'PROVIDE(value = 42);' if kind.endswith('provide') else 'value = 42;'
            (self.root / 'script').write_text(text + ' SECTIONS { .text : { *(.text) } .data : { *(.data) } }')
            opts = ['--defsym=value=42'] if kind == 'defsym' else (['--defsym', 'value=42'] if kind == 'defsym_separate' else (['script'] if kind.startswith('implicit') else ['-T', 'script']))
            for before in [True, False]:
                for linker in [base.GNU, self.root / 'bald']:
                    with self.subTest(kind=kind, before=before, linker=str(linker)):
                        inputs = opts + [archive] if before else [archive] + opts
                        self.run_tool([linker, '-o', 'out', 'entry.o', main, *inputs])
                        self.assertEqual(' extracted' in self.read('-sW'), not before or kind.startswith('implicit'))
                        if (before and not kind.startswith('implicit')) or not kind.endswith('provide'):
                            self.assertEqual(int(self.symbol('value')[1], 16), 42)

    def test_Z4_3_provide_leaves_earlier_common_eligible(self):
        common = self.obj('common', '.comm value,4,4\n')
        provider = self.obj('provider', '.data\n.globl value, extracted\nvalue: .long 42\nextracted: .long 1\n')
        archive = self.archive('provider', provider)
        (self.root / 'script').write_text('PROVIDE(value = 99); SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(COMMON) } }')
        for before in [False, True]:
            for linker in [base.GNU, self.root / 'bald']:
                inputs = [common, '-T', 'script'] if before else ['-T', 'script', common]
                self.run_tool([linker, '-o', 'out', 'entry.o', *inputs, archive])
                self.assertIn(' extracted', self.read('-sW'))

    def test_Z4_4_needed_dso_retains_later_as_needed_provider(self):
        archive = self.archive('early', self.obj('early', '.data\n.globl value, extracted\nvalue: .quad 99\nextracted: .quad 1\n'))
        user = self.dso('user', '.data\n.globl anchor\nanchor: .quad value\n')
        provider = self.dso('provider', '.data\n.globl value\nvalue: .quad 42\n')
        main = self.obj('main', '.data\n.quad anchor\n')
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', main, archive, user, '--as-needed', provider])
            self.assertIn('provider.so', self.read('-dW'))
            self.assertNotIn(' extracted', self.read('-sW'))

    def test_Z4_5_weak_to_common_does_not_repeat_group(self):
        weak = self.obj('weak', '.data\n.weak value\n.quad value\n')
        common = self.obj('common', '.comm value,4,4\n')
        for wide in [False, True]:
            padding = ''.join(f'.globl unused{i}\n.set unused{i},1\n' for i in range(16384)) if wide else ''
            provider = self.obj('provider', '.data\n.globl value, extracted\nvalue: .long 42\nextracted: .long 1\n' + padding)
            archive = self.archive('provider-wide' if wide else 'provider-small', provider)
            for linker in [base.GNU, self.root / 'bald']:
                self.run_tool([linker, '-o', 'out', 'entry.o', weak, '--start-group', archive, common, '--end-group'])
                self.assertNotIn(' extracted', self.read('-sW'))

    def test_Z4_6_common_upgrade_obeys_archive_map_order(self):
        common = self.obj('common', '.data\n.quad other\n.comm value,4,4\n')
        first = self.obj('first', '.data\n.globl value, first\nvalue: .long 11\nfirst: .long 1\n')
        second = self.obj('second', '.data\n.globl value, other\nvalue: .long 22\nother: .long 2\n')
        archive = self.archive('provider', first, second)
        for linker in [base.GNU, self.root / 'bald']:
            result = self.run_tool([linker, '-o', 'out', 'entry.o', common, archive], success=False)
            self.assertNotEqual(result.returncode, 0, str(linker))
            self.assertIn('value', result.stderr)
            self.run_tool([linker, '-o', 'out', '-z', 'muldefs', 'entry.o', common, archive])
            self.assertIn(' first', self.read('-sW'))

    def test_Z4_9_lld_wrap_follows_extraction(self):
        main = self.obj('main', '.data\n.quad value\n')
        archive = self.archive('provider', self.obj('provider', '.data\n.globl value, extracted\nvalue: .quad 42\nextracted: .quad 1\n'))
        wrapper = self.obj('wrapper', '.data\n.globl __wrap_value\n__wrap_value: .quad 11\n')
        for linker in [base.LLD, self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', '--wrap=value', 'entry.o', main, wrapper, archive])
            self.assertIn(' extracted', self.read('-sW'))

    def test_Z4_10_lld_dso_reference_preserves_prior_weak_undefined(self):
        weak = self.obj('weak', '.data\n.weak value\n.quad value\n')
        user = self.dso('user', '.data\n.quad value\n')
        archive = self.archive('provider', self.obj('provider', '.data\n.globl value, extracted\nvalue: .quad 42\nextracted: .quad 1\n'))
        for inputs, extracted in [([weak, user, archive], False), ([user, weak, archive], False),
                                  ([user, archive, weak], True), ([archive, weak, user], True),
                                  ([archive, user, weak], True)]:
            for linker in [base.LLD, self.root / 'ld.lld']:
                self.run_tool([linker, '-o', 'out', '--why-extract=why', 'entry.o', *inputs])
                self.assertEqual(' extracted' in self.read('-sW'), extracted, (linker, inputs))
                self.assertEqual('value' in (self.root / 'why').read_text(), extracted)

if __name__ == '__main__':
    unittest.main()
