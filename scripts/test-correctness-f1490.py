#!/usr/bin/env python3
"""GNU copy definitions keep the DSO binding; LLD retains GLOBAL."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


class Regressions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-f1490-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'ld').symlink_to(BINARY)
        (self.root / 'ld.lld').symlink_to(BINARY)

    def run_tool(self, *args, code=0):
        result = subprocess.run(list(map(str, args)), cwd=self.root, text=True,
                                capture_output=True, timeout=90,
                                env=dict(os.environ, BALD_CACHE='0'))
        if code is not None:
            self.assertEqual(result.returncode, code, f'{args}\n{result.stderr}')
        return result.stdout if code is not None else result

    def source(self, name, text):
        (self.root / name).write_text(text)

    def link(self, own, *args):
        selector = ['-B' + str(self.root)] if own else ['-fuse-ld=bfd']
        self.run_tool('gcc', *selector, *args, '-o', 'out')

    def test_f1490_copy_definition_binding(self):
        self.source('lib.c', 'int v=5; extern int w __attribute__((weak,alias("v")));')
        self.run_tool('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libcopy.so')
        for name in ('v', 'w'):
            self.source('main.c', f'extern int {name}; int main(void){{return {name};}}')
            for pie in ('-pie', '-no-pie'):
                for own in (False, True):
                    self.link(own, pie, 'main.c', './libcopy.so', '-Wl,-rpath,' + str(self.root))
                    self.assertIn('COPY', self.run_tool('readelf', '-rW', 'out'))
                    symbols = self.run_tool('readelf', '--dyn-syms', '-W', 'out')
                    binding = re.search(r'OBJECT\s+(\w+)\s+DEFAULT\s+\d+\s+' + name + r'$', symbols, re.M)
                    self.assertIsNotNone(binding, symbols)
                    self.assertEqual(binding[1], 'WEAK' if name == 'w' else 'GLOBAL')
                    self.run_tool(self.root / 'out', code=5)

    def test_f1490_lld_copy_remains_global(self):
        self.source('lib.c', 'int v=5; extern int w __attribute__((weak,alias("v")));')
        self.source('main.c', 'extern int w; int main(void){return w;}')
        self.run_tool('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libcopy.so')
        self.run_tool('gcc', '-fuse-ld=lld', '-B' + str(self.root), '-no-pie',
                      'main.c', './libcopy.so', '-o', 'out')
        self.assertRegex(self.run_tool('readelf', '--dyn-syms', '-W', 'out'),
                         r'OBJECT\s+GLOBAL\s+DEFAULT\s+\d+\s+w\b')


if __name__ == '__main__':
    unittest.main()
