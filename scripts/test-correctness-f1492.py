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


    def versioned_helper_inputs(self):
        self.source('helper.c', 'int anchor(void){return 0;} unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)42<<60;}')
        self.source('helper.map', 'HELPER_1 { global: __udivti3; anchor; local: *; };')
        self.run_tool('gcc', '-shared', '-fPIC', 'helper.c',
                      '-Wl,--version-script=helper.map', '-o', 'libversioned.so')
        self.source('main.c', 'int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return (int)((a/b)>>60);}')
        self.run_tool('gcc', '-O2', '-flto', '-c', 'main.c', '-o', 'main.o')

    def assert_helper(self, dynamic, result, library='libversioned.so'):
        symbols = self.run_tool('nm', 'out')
        self.assertRegex(symbols, r' U __udivti3\b' if dynamic else r' [tT] __udivti3\b')
        if dynamic:
            self.assertIn(library, self.run_tool('readelf', '-dW', 'out'))
        self.run_tool(self.root / 'out', code=result)

    def test_f1492_default_version_codegen_uses_archive(self):
        self.versioned_helper_inputs()
        for own in (False, True):
            for mode, dynamic, result in [('as-needed', False, 128),
                                          ('no-as-needed', True, 42)]:
                with self.subTest(own=own, mode=mode):
                    self.link(own, '-O2', '-flto', 'main.o', '-Wl,--' + mode,
                              './libversioned.so', '-Wl,-rpath,' + str(self.root))
                    self.assert_helper(dynamic, result)

    def test_f1492_default_version_without_archive_falls_back(self):
        self.versioned_helper_inputs()
        for own in (False, True):
            self.link(own, '-O2', '-flto', 'main.o', '-nostdlib', '-Wl,-e,main',
                      '-Wl,--as-needed', './libversioned.so')
            self.assertRegex(self.run_tool('nm', 'out'), r' U __udivti3\b')
            self.assertIn('libversioned.so', self.run_tool('readelf', '-dW', 'out'))
            self.assertIn('HELPER_1', self.run_tool('readelf', '-V', 'out'))

    def test_f1492_default_version_ir_and_native_anchors_differ(self):
        self.versioned_helper_inputs()
        self.source('anchor.c', 'int anchor(void); int native_anchor(void){return anchor();}')
        self.run_tool('gcc', '-O2', '-c', 'anchor.c', '-o', 'anchor.o')
        for native in (False, True):
            call = 'native_anchor' if native else 'anchor'
            self.source('main.c', 'int ' + call + '(void); int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return ' + call + '()+(int)((a/b)>>60);}')
            self.run_tool('gcc', '-O2', '-flto', '-c', 'main.c', '-o', 'main.o')
            for own in (False, True):
                with self.subTest(native=native, own=own):
                    self.link(own, '-O2', '-flto', *(['anchor.o'] if native else []),
                              'main.o', '-Wl,--as-needed', './libversioned.so',
                              '-Wl,-rpath,' + str(self.root))
                    self.assertIn('libversioned.so', self.run_tool('readelf', '-dW', 'out'))
                    self.assert_helper(native, 42 if native else 128)

    def test_f1492_default_version_ir_and_native_helper_refs_differ(self):
        self.versioned_helper_inputs()
        self.source('call.c', 'extern unsigned __int128 __udivti3(unsigned __int128,unsigned __int128); int helper_call(int c){return (int)(__udivti3((unsigned __int128)c<<70,(unsigned __int128)c<<3)>>60);}')
        self.source('main.c', 'int helper_call(int); int main(int c,char**v){return helper_call(c);}')
        self.run_tool('gcc', '-O2', '-flto', '-c', 'main.c', '-o', 'main.o')
        for native in (False, True):
            self.run_tool('gcc', '-O2', *([] if native else ['-flto']), '-c', 'call.c', '-o', 'call.o')
            for own in (False, True):
                with self.subTest(native=native, own=own):
                    self.link(own, '-O2', '-flto', 'call.o', 'main.o',
                              '-Wl,--as-needed', './libversioned.so',
                              '-Wl,-rpath,' + str(self.root))
                    self.assert_helper(native, 42 if native else 128)

    def test_f1492_mixed_default_version_and_plain_providers(self):
        self.versioned_helper_inputs()
        self.source('plain.c', 'unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)43<<60;}')
        self.run_tool('gcc', '-shared', '-fPIC', 'plain.c', '-o', 'libplain.so')
        for version_first in (False, True):
            libraries = ['./libversioned.so', './libplain.so']
            if not version_first:
                libraries.reverse()
            for own in (False, True):
                with self.subTest(version_first=version_first, own=own):
                    self.link(own, '-O2', '-flto', 'main.o', '-Wl,--as-needed',
                              *libraries, '-Wl,-rpath,' + str(self.root))
                    self.assert_helper(True, 42 if version_first else 43,
                                       'libversioned.so' if version_first else 'libplain.so')

    def test_f1492_ordinary_function_plugin_reference_version_alias(self):
        self.source('foo.c', 'int foo(void){return 42;}')
        self.source('archive.c', 'int foo(void){return 43;}')
        self.source('foo.map', 'FOO_1 { global: foo; local: *; };')
        self.source('main.c', 'int foo(void); int main(void){return foo();}')
        self.run_tool('gcc', '-c', 'archive.c', '-o', 'archive.o')
        self.run_tool('ar', 'rcs', 'libfoo.a', 'archive.o')
        for versioned in (False, True):
            self.run_tool('gcc', '-shared', '-fPIC', 'foo.c',
                          *(['-Wl,--version-script=foo.map'] if versioned else []),
                          '-o', 'libfoo.so')
            for native in (False, True):
                self.run_tool('gcc', '-O2', *([] if native else ['-flto']),
                              '-c', 'main.c', '-o', 'main.o')
                for own in (False, True):
                    with self.subTest(versioned=versioned, native=native, own=own):
                        self.link(own, '-O2', '-flto', 'main.o', '-Wl,--as-needed',
                                  './libfoo.so', './libfoo.a',
                                  '-Wl,-rpath,' + str(self.root))
                        dynamic = native or not versioned
                        self.assertEqual('libfoo.so' in self.run_tool('readelf', '-dW', 'out'), dynamic)
                        self.run_tool(self.root / 'out', code=42 if dynamic else 43)


    def test_f1492_default_version_lazy_and_multiple_ir(self):
        self.versioned_helper_inputs()
        self.source('main.c', 'int quotient(int); int main(int c,char**v){return quotient(c);}')
        self.source('quotient.c', 'int quotient(int c){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return (int)((a/b)>>60);}')
        for name in ['main', 'quotient']:
            self.run_tool('gcc', '-O2', '-flto', '-c', name + '.c', '-o', name + '.o')
        self.run_tool('ar', 'rcs', 'libir.a', 'quotient.o')
        for lazy in (False, True):
            for before in (False, True):
                inputs = ['main.o', './libir.a' if lazy else 'quotient.o']
                inputs.insert(0 if before else len(inputs), './libversioned.so')
                for own in (False, True):
                    with self.subTest(lazy=lazy, before=before, own=own):
                        self.link(own, '-O2', '-flto', '-Wl,--as-needed', *inputs,
                                  '-Wl,-rpath,' + str(self.root))
                        self.assert_helper(False, 128)

    def test_f1492_ordinary_ir_mixed_provider_order(self):
        self.source('versioned.c', 'int foo(void){return 42;}')
        self.source('plain.c', 'int foo(void){return 44;}')
        self.source('archive.c', 'int foo(void){return 43;}')
        self.source('foo.map', 'FOO_1 { global: foo; local: *; };')
        self.source('main.c', 'int foo(void); int main(void){return foo();}')
        self.run_tool('gcc', '-O2', '-flto', '-c', 'main.c', '-o', 'main.o')
        self.run_tool('gcc', '-shared', '-fPIC', 'versioned.c',
                      '-Wl,--version-script=foo.map', '-o', 'libversioned.so')
        self.run_tool('gcc', '-shared', '-fPIC', 'plain.c', '-o', 'libplain.so')
        self.run_tool('gcc', '-c', 'archive.c', '-o', 'archive.o')
        self.run_tool('ar', 'rcs', 'libfoo.a', 'archive.o')
        for first in ['versioned', 'plain']:
            other = 'plain' if first == 'versioned' else 'versioned'
            for own in (False, True):
                with self.subTest(first=first, own=own):
                    self.link(own, '-O2', '-flto', 'main.o', '-Wl,--as-needed',
                              './lib' + first + '.so', './lib' + other + '.so',
                              './libfoo.a', '-Wl,-rpath,' + str(self.root))
                    # The plain definition keeps its DSO on the initial IR scan;
                    # the preceding default-version alias never acquires that IR flag.
                    dynamic = self.run_tool('readelf', '-dW', 'out')
                    self.assertIn('libplain.so', dynamic)
                    self.assertNotIn('libversioned.so', dynamic)
                    self.run_tool(self.root / 'out', code=44)

    def test_f1492_ir_binding_preserves_native_read_positions(self):
        self.source('versioned.c', 'int foo(void){return 42;}')
        self.source('plain.c', 'int foo(void){return 44;}')
        self.source('foo.map', 'FOO_1 { global: foo; local: *; };')
        self.source('main.c', 'int foo(void); int main(void){return foo();}')
        self.source('native.c', 'int foo(void); int native(void){return foo();}')
        self.run_tool('gcc', '-O2', '-flto', '-c', 'main.c', '-o', 'main.o')
        self.run_tool('gcc', '-O2', '-c', 'native.c', '-o', 'native.o')
        self.run_tool('gcc', '-shared', '-fPIC', 'versioned.c',
                      '-Wl,--version-script=foo.map', '-o', 'libversioned.so')
        self.run_tool('gcc', '-shared', '-fPIC', 'plain.c', '-o', 'libplain.so')
        for position in ['before', 'between', 'after']:
            inputs = ['main.o', './libversioned.so', './libplain.so']
            inputs.insert({'before': 0, 'between': 2, 'after': 3}[position], 'native.o')
            for own in (False, True):
                with self.subTest(position=position, own=own):
                    self.link(own, '-O2', '-flto', '-Wl,--as-needed', *inputs,
                              '-Wl,-rpath,' + str(self.root))
                    dynamic = self.run_tool('readelf', '-dW', 'out')
                    self.assertEqual('libversioned.so' in dynamic, position == 'before')
                    self.assertEqual('libplain.so' in dynamic, position != 'before')
                    self.run_tool(self.root / 'out', code=42 if position == 'before' else 44)

    def test_f1492_ir_binding_keeps_late_library_for_other_symbol(self):
        self.source('versioned.c', 'int foo(void){return 42;} unsigned __int128 __udivti3(unsigned __int128 a,unsigned __int128 b){return (unsigned __int128)128<<60;}')
        self.source('plain.c', 'int foo(void){return 44;}')
        self.source('foo.map', 'FOO_1 { global: foo; __udivti3; local: *; };')
        self.source('main.c', 'int foo(void); int main(int c,char**v){unsigned __int128 a=(unsigned __int128)c<<70,b=(unsigned __int128)c<<3;return foo()+(int)((a/b)>>60)-128;}')
        self.run_tool('gcc', '-O2', '-flto', '-c', 'main.c', '-o', 'main.o')
        self.run_tool('gcc', '-shared', '-fPIC', 'versioned.c',
                      '-Wl,--version-script=foo.map', '-o', 'libversioned.so')
        self.run_tool('gcc', '-shared', '-fPIC', 'plain.c', '-o', 'libplain.so')
        for first in ['versioned', 'plain']:
            other = 'plain' if first == 'versioned' else 'versioned'
            for own in (False, True):
                with self.subTest(first=first, own=own):
                    self.link(own, '-O2', '-flto', 'main.o', '-Wl,--as-needed',
                              './lib' + first + '.so', './lib' + other + '.so',
                              '-nodefaultlibs', '-lc', '-Wl,-rpath,' + str(self.root))
                    dynamic = self.run_tool('readelf', '-dW', 'out')
                    self.assertIn('libplain.so', dynamic)
                    self.assertIn('libversioned.so', dynamic)
                    # The initial foo binding stays unversioned; the later
                    # compiler helper independently retains the versioned DSO.
                    symbols = self.run_tool('readelf', '--dyn-syms', '-W', 'out')
                    self.assertRegex(symbols, r'UND foo\s*\n')
                    self.assertNotIn('foo@FOO_1', symbols)
                    self.run_tool(self.root / 'out', code=42 if first == 'versioned' else 44)


if __name__ == '__main__':
    unittest.main()
