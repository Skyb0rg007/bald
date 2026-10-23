#!/usr/bin/env python3
"""Z4 resolution regressions against GNU ld 2.44 and pinned LLD 23."""
import re
import sys
import unittest
from script_support import load_script

base = load_script('test-cataloged-options.py', 'z4_support')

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

    def test_Z4_2_hidden_common_referenced_by_dso(self):
        common = self.obj('common', '.comm value,4,4\n.hidden value\n')
        library = self.dso('user', '.data\n.quad value\n')
        for pair in self.elf_linkers():
            for linker in pair:
                result = self.run_tool([linker, '-o', 'out', 'entry.o', common, library], success=False)
                self.assertNotEqual(result.returncode, 0, str(linker))
                self.assertIn('value', result.stderr)

if __name__ == '__main__':
    unittest.main()
