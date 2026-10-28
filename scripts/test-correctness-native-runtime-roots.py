#!/usr/bin/env python3
"""F513: native-format LTO archive selection before code generation."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import macho
from reference_lld import reference_lld
PE = Path(sys.argv.pop(1)).resolve()
MACHO = Path(sys.argv.pop(1)).resolve()
LIBLTO = '/usr/lib/llvm-18/lib/libLTO.so'

class RuntimeRoots(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-native-runtime-roots-')
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        (self.root / 'lld-link').symlink_to(PE)
        (self.root / 'ld64.lld').symlink_to(MACHO)

    def run_cmd(self, args):
        r = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True, text=True, timeout=120, env=dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1'))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def compile(self, name, text, triple, ir=True):
        (self.root / (name + '.c')).write_text(text)
        obj = self.root / (name + ('.bc' if ir else '.obj'))
        self.run_cmd(['clang-18', '-target', triple, '-O1', '-fno-builtin', *(['-flto'] if ir else []), '-c', name + '.c', '-o', obj])
        return obj

    def archive(self, member, thin=False):
        library = self.root / ('runtime-thin.lib' if thin else 'runtime.lib')
        library.unlink(missing_ok=True)
        self.run_cmd(['llvm-ar', 'rcsT' if thin else 'rcs', library, member])
        return library

    def exports(self, path):
        return self.run_cmd(['llvm-readobj', '--coff-exports', path]).stdout

    def pe_link(self, reference, objects, machine='x64', flags=()):
        tool = reference_lld('lld-link') if reference else self.root / 'lld-link'
        extra = [] if reference else ['--lto-library=' + LIBLTO]
        output = self.root / 'out.dll'
        self.run_cmd([tool, '/dll', '/noentry', '/machine:' + machine, '/safeseh:no', '/out:' + str(output), *extra, *flags, *objects])
        return self.exports(output)

    def test_pe_unused_runtime_ir_is_selected_before_codegen(self):
        for triple, machine in [('x86_64-pc-windows-msvc', 'x64'), ('i686-pc-windows-msvc', 'x86'), ('aarch64-pc-windows-msvc', 'arm64'), ('x86_64-w64-windows-gnu', 'x64'), ('aarch64-w64-windows-gnu', 'arm64'), ('i686-w64-windows-gnu', 'x86')]:
            with self.subTest(triple=triple):
                # Match the direct COFF driver's export spellings for MinGW i386.
                entry_name = 'int entry(void) __asm__("entry");' if triple == 'i686-w64-windows-gnu' else ''
                marker_name = 'int runtime_marker(void) __asm__("runtime_marker");' if entry_name else ''
                entry = self.compile('entry', entry_name + '__declspec(dllexport) int entry(void){return 7;}', triple)
                runtime = self.compile('runtime', marker_name + 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;} __declspec(dllexport) int runtime_marker(void){return 123;}', triple)
                for thin in [False, True]:
                    library = self.archive(runtime, thin)
                    for reference in [False, True]:
                        with self.subTest(reference=reference, thin=thin):
                            self.assertIn('runtime_marker', self.pe_link(reference, [entry, library], machine))

    def test_pe_codegen_runtime_call_retains_the_preselected_definition(self):
        for triple, machine in [('x86_64-pc-windows-msvc', 'x64'), ('i686-pc-windows-msvc', 'x86'), ('aarch64-pc-windows-msvc', 'arm64')]:
            with self.subTest(triple=triple):
                entry = self.compile('entry', '__declspec(dllexport) void entry(void*d,const void*s,__SIZE_TYPE__ n){__builtin_memcpy(d,s,n);}', triple)
                provider = self.compile('runtime', 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;} __declspec(dllexport) int runtime_marker(void){return 123;}', triple)
                library = self.archive(provider)
                for reference in [False, True]:
                    self.assertIn('runtime_marker', self.pe_link(reference, [entry, library], machine))

    def test_pe_native_and_unrelated_ir_providers_stay_lazy(self):
        triple = 'x86_64-pc-windows-msvc'
        entry = self.compile('entry', '__declspec(dllexport) int entry(void){return 7;}', triple)
        for ir, name in [(False, 'memcpy'), (True, 'unrelated')]:
            member = self.compile('other', f'void *{name}(void*d,const void*s,__SIZE_TYPE__ n){{return d;}} __declspec(dllexport) int unrelated_marker(void){{return 9;}}', triple, ir)
            library = self.archive(member)
            for reference in [False, True]:
                self.assertNotIn('unrelated_marker', self.pe_link(reference, [entry, library]))

    def test_pe_first_ir_can_itself_be_lazily_extracted(self):
        triple = 'x86_64-pc-windows-msvc'
        member = self.compile('main', '__declspec(dllexport) int entry(void){return 7;}', triple)
        self.run_cmd(['llvm-ar', 'rcs', 'entry.lib', member])
        runtime = self.compile('runtime', 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;} __declspec(dllexport) int runtime_marker(void){return 123;}', triple)
        library = self.archive(runtime)
        for reference in [False, True]:
            self.assertIn('runtime_marker', self.pe_link(reference, ['entry.lib', library], flags=['/include:entry']))

    def test_pe_late_default_library_gets_runtime_roots(self):
        triple = 'x86_64-pc-windows-msvc'
        entry = self.compile('entry', '#pragma comment(lib,"runtime.lib")\n__declspec(dllexport) int entry(void){return 7;}', triple)
        runtime = self.compile('runtime', 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;} __declspec(dllexport) int runtime_marker(void){return 123;}', triple)
        self.archive(runtime)
        for reference in [False, True]:
            self.assertIn('runtime_marker', self.pe_link(reference, [entry], flags=['/libpath:' + str(self.root)]))

    def test_pe_runtime_abi_overrides_stay_target_specific(self):
        for triple, stack in [('x86_64-pc-windows-msvc', '__chkstk'), ('x86_64-w64-windows-gnu', '___chkstk_ms')]:
            with self.subTest(triple=triple):
                entry = self.compile('entry', '__declspec(dllexport) int entry(void){return 7;}', triple)
                for name in ['__chkstk', '___chkstk_ms', '__aeabi_dadd']:
                    member = self.compile('other', f'void {name}(void){{}} __declspec(dllexport) int runtime_marker(void){{return 123;}}', triple)
                    library = self.archive(member)
                    for reference in [False, True]:
                        with self.subTest(name=name, reference=reference):
                            self.assertEqual('runtime_marker' in self.pe_link(reference, [entry, library]), name == stack)

    def test_pe_eager_native_definition_does_not_force_conflicting_ir(self):
        triple = 'x86_64-pc-windows-msvc'
        entry = self.compile('entry', '__declspec(dllexport) int entry(void){return 7;}', triple)
        provider = self.compile('native', 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;}', triple, False)
        lazy = self.compile('runtime', 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;} __declspec(dllexport) int runtime_marker(void){return 123;}', triple)
        library = self.archive(lazy)
        for reference in [False, True]:
            self.assertNotIn('runtime_marker', self.pe_link(reference, [entry, provider, library]))

    def test_macho_only_selects_runtime_provider_when_codegen_needs_it(self):
        triple = 'x86_64-apple-macos13'
        runtime = self.compile('runtime', 'void *memcpy(void*d,const void*s,__SIZE_TYPE__ n){return d;} int runtime_marker(void){return 123;}', triple)
        library = self.archive(runtime)
        for needed in [False, True]:
            text = 'void entry(void*d,const void*s,__SIZE_TYPE__ n){__builtin_memcpy(d,s,n);}' if needed else 'int entry(void){return 7;}'
            entry = self.compile('entry', text, triple)
            for reference in [False, True]:
                tool = reference_lld('ld64.lld') if reference else self.root / 'ld64.lld'
                extra = [] if reference else ['-lto_library', LIBLTO]
                output = self.root / 'out.dylib'
                self.run_cmd([tool, '-dylib', '-arch', 'x86_64', '-platform_version', 'macos', '13', '13', '-no_uuid', *extra, entry, library, '-o', output])
                self.assertEqual('_runtime_marker' in macho(output)['symbols'], needed)
if __name__ == '__main__':
    unittest.main()
