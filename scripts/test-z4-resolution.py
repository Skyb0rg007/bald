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








if __name__ == '__main__':
    unittest.main()
