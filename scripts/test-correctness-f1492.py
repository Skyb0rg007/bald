#!/usr/bin/env python3
"""GNU post-LTO references rescan conditional DSOs in archive order."""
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
        tmp = tempfile.TemporaryDirectory(prefix='bald-f1492-')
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

    def test_f1492_gcc_generated_libcall(self):
        self.source('main.c', 'unsigned __int128 d(unsigned __int128 a,unsigned __int128 b){return a/b;} int main(int c,char**v){return (int)(d((unsigned __int128)c<<70,(unsigned __int128)c<<3)>>60);}')
        self.run_tool('gcc', '-flto', '-O2', '-c', 'main.c', '-o', 'main.o')
        for own in (False, True):
            self.link(own, '-flto', '-O2', 'main.o')
            self.assertNotIn('libgcc_s', self.run_tool('readelf', '-dW', 'out'))
            self.assertRegex(self.run_tool('nm', 'out'), r' [tT] __udivti3\b')
            self.run_tool(self.root / 'out', code=128)

    def test_f1492_unconditional_library_still_wins(self):
        self.source('main.c', 'unsigned __int128 d(unsigned __int128 a,unsigned __int128 b){return a/b;} int main(int c,char**v){return (int)(d((unsigned __int128)c<<70,(unsigned __int128)c<<3)>>60);}')
        self.run_tool('gcc', '-flto', '-O2', '-c', 'main.c', '-o', 'main.o')
        for own in (False, True):
            self.link(own, '-flto', '-O2', 'main.o', '-Wl,--no-as-needed', '-lgcc_s')
            self.assertIn('libgcc_s', self.run_tool('readelf', '-dW', 'out'))
            self.assertRegex(self.run_tool('nm', 'out'), r' U __udivti3\b')
            self.run_tool(self.root / 'out', code=128)

    def test_f1492_previously_needed_as_needed_library_still_wins(self):
        self.source('lib.c', 'int anchor(void){return 0;} unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)128<<60;}')
        self.run_tool('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libprovider.so')
        self.source('main.c', 'int anchor(void); int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3; return anchor()+(int)((a/b)>>60);}')
        self.run_tool('gcc', '-flto', '-O2', '-c', 'main.c', '-o', 'main.o')
        for own in (False, True):
            self.link(own, '-flto', '-O2', 'main.o', '-Wl,--as-needed',
                      './libprovider.so', '-Wl,-rpath,' + str(self.root))
            self.assertIn('libprovider.so', self.run_tool('readelf', '-dW', 'out'))
            self.assertRegex(self.run_tool('nm', 'out'), r' U __udivti3\b')
            self.run_tool(self.root / 'out', code=128)

    def test_f1492_rescanned_dso_before_archive_still_wins(self):
        self.source('lib.c', 'unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)128<<60;}')
        self.run_tool('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libprovider.so')
        self.source('main.c', 'int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return (int)((a/b)>>60);}')
        self.run_tool('gcc', '-flto', '-O2', '-c', 'main.c', '-o', 'main.o')
        for own in (False, True):
            self.link(own, '-flto', '-O2', 'main.o', '-Wl,--as-needed',
                      './libprovider.so', '-Wl,-rpath,' + str(self.root))
            self.assertIn('libprovider.so', self.run_tool('readelf', '-dW', 'out'))
            self.assertRegex(self.run_tool('nm', 'out'), r' U __udivti3\b')
            self.run_tool(self.root / 'out', code=128)

    def test_f1492_dso_before_ir_is_not_reopened(self):
        self.source('lib.c', 'unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)42<<60;}')
        self.run_tool('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libprovider.so')
        self.source('main.c', 'int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return (int)((a/b)>>60);}')
        self.run_tool('gcc', '-flto', '-O2', '-c', 'main.c', '-o', 'main.o')
        for own in (False, True):
            self.link(own, '-flto', '-O2', '-Wl,--as-needed',
                      './libprovider.so', 'main.o', '-Wl,-rpath,' + str(self.root))
            self.assertNotIn('libprovider.so', self.run_tool('readelf', '-dW', 'out'))
            self.assertRegex(self.run_tool('nm', 'out'), r' [tT] __udivti3\b')
            self.run_tool(self.root / 'out', code=128)

    def test_f1492_archive_before_rescanned_dso_still_wins(self):
        self.source('lib.c', 'unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)42<<60;}')
        self.run_tool('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libprovider.so')
        self.source('archive.c', 'unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)43<<60;}')
        self.run_tool('gcc', '-c', 'archive.c', '-o', 'archive.o')
        self.run_tool('ar', 'rcs', 'libarchive.a', 'archive.o')
        self.source('main.c', 'int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return (int)((a/b)>>60);}')
        self.run_tool('gcc', '-flto', '-O2', '-c', 'main.c', '-o', 'main.o')
        for own in (False, True):
            self.link(own, '-flto', '-O2', 'main.o', './libarchive.a',
                      '-Wl,--as-needed', './libprovider.so', '-Wl,-rpath,' + str(self.root))
            self.assertNotIn('libprovider.so', self.run_tool('readelf', '-dW', 'out'))
            self.assertRegex(self.run_tool('nm', 'out'), r' [tT] __udivti3\b')
            self.run_tool(self.root / 'out', code=43)


if __name__ == '__main__':
    unittest.main()
