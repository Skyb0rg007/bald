#!/usr/bin/env python3
"""LTO regressions for the frozen correctness 451–500 slice."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import macho
from reference_lld import reference_lld

ELF, MACHO, PE = [Path(sys.argv.pop(1)).resolve() for _ in range(3)]
LIBRARY = '/usr/lib/llvm-18/lib/libLTO.so'
PLUGIN = '/usr/lib/llvm-18/lib/LLVMgold.so'


class LtoCases(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-open-lto-451-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for flavor, binary in [('ld.lld', ELF), ('ld64.lld', MACHO), ('lld-link', PE)]:
            (self.root / flavor).symlink_to(binary)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        (self.root / 'libSystem.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _unused ]\n...\n')

    def tool(self, args, success=True):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        if success is not None:
            self.assertEqual(result.returncode == 0, success,
                f'{args}: {result.stderr.decode(errors="replace")}')
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def obj(self, name, source, triple, flags=()):
        path = self.root / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        self.tool(['clang-18', '-target', triple, '-O2', '-c', *flags, path, '-o', output])
        return output

    def mlink(self, inputs, flags=(), reference=False, success=True):
        output = self.root / ('ref.dylib' if reference else 'own.dylib')
        tool = reference_lld('ld64.lld') if reference else self.root / 'ld64.lld'
        self.tool([tool, '-arch', 'x86_64', '-dylib', '-platform_version', 'macos', '11', '11', '-L.', '-lSystem',
                   *([] if reference else ['-lto_library', LIBRARY]), *flags, *inputs, '-o', output], success)
        return output

    @staticmethod
    def body(path, name, size=6):
        image = macho(path)
        value = image['symbols'][name][3]
        for address, extent, _, data in image['sections'].values():
            if address <= value < address + extent:
                return data[value - address:value - address + size]
        raise AssertionError(f'missing body {name}')

    def test_f515_strong_ir_beats_native_weak_and_duplicates_strong(self):
        ir = self.obj('ir', 'int sf(void){return 1;}', 'x86_64-apple-macos11', ['-flto'])
        weak = self.obj('weak', '__attribute__((weak)) int sf(void){return 2;}', 'x86_64-apple-macos11')
        strong = self.obj('strong', 'int sf(void){return 3;}', 'x86_64-apple-macos11')
        for reverse in [False, True]:
            inputs = [weak, ir] if reverse else [ir, weak]
            bodies = []
            for reference in [False, True]:
                image = self.mlink(inputs, reference=reference)
                bodies.append(self.body(image, '_sf'))
                self.assertEqual(macho(image)['symbols']['_sf'][2] & 0x80, 0)
            self.assertEqual(*bodies)
            inputs = [strong, ir] if reverse else [ir, strong]
            for reference in [False, True]:
                self.mlink(inputs, reference=reference, success=False)

    def test_f515_weak_native_ir_ties_follow_input_order(self):
        ir = self.obj('weak-ir', '__attribute__((weak)) int wf(void){return 1;}', 'x86_64-apple-macos11', ['-flto'])
        native = self.obj('weak-native', '__attribute__((weak)) int wf(void){return 2;}', 'x86_64-apple-macos11')
        for inputs in [[ir, native], [native, ir]]:
            bodies = [self.body(self.mlink(inputs, reference=reference), '_wf') for reference in [False, True]]
            self.assertEqual(*bodies)

    def test_f515_common_sizes_and_flat_namespace_stay_strong(self):
        ir = self.obj('common-ir', 'int cm; int *get(void){return &cm;} int sf(void){return 1;}', 'x86_64-apple-macos11', ['-flto', '-fcommon'])
        native = self.obj('common-native', 'long long cm[4];', 'x86_64-apple-macos11', ['-fcommon'])
        for reverse in [False, True]:
            inputs = [native, ir] if reverse else [ir, native]
            for reference in [False, True]:
                image = self.mlink(inputs, ['-flat_namespace'], reference=reference)
                decoded = macho(image)
                self.assertGreaterEqual(decoded['sections'][('__DATA', '__common')][1], 32)
                self.assertEqual(decoded['symbols']['_cm'][2] & 0x80, 0)
                self.assertEqual(decoded['symbols']['_sf'][2] & 0x80, 0)

    def test_f512_unused_thin_inputs_have_skip_indexes_and_imports(self):
        a = self.obj('start', 'void _start(void){}', 'x86_64-linux-gnu', ['-flto=thin'])
        b = self.obj('unused', 'int unused(void){return 3;}', 'x86_64-linux-gnu', ['-flto=thin'])
        prefix = str(self.root / 'mapped')
        for reference in [False, True]:
            for suffix in ['.thinlto.bc', '.imports']:
                for path in self.root.rglob('*' + suffix):
                    path.unlink()
            tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
            self.tool([tool, *([] if reference else ['-plugin', PLUGIN]), '--thinlto-index-only', '--thinlto-emit-imports-files',
                       '--thinlto-prefix-replace=' + str(self.root) + ';' + prefix,
                       a, '--start-lib', b, '--end-lib', '-o', self.root / 'index.out'])
            index = Path(prefix) / 'unused.o.thinlto.bc'
            self.assertTrue(index.exists())
            self.assertEqual((Path(prefix) / 'unused.o.imports').read_bytes(), b'')
            decoded = self.tool(['llvm-bcanalyzer-18', '-dump', index]).stdout
            self.assertIn(b'<FLAGS op0=2/>', decoded)
            native = self.root / f'skip-{reference}.o'
            self.tool(['clang-18', '-c', '-x', 'ir', b, '-fthinlto-index=' + str(index), '-o', native])
            if native.stat().st_size:
                self.assertNotIn(b' unused', self.tool(['nm', native]).stdout)

    def test_f513_runtime_libcalls_extract_only_ir_providers(self):
        main = self.obj('loop', 'char buf[1000]; __attribute__((noinline)) void clear(char*p,int n){for(int i=0;i<n;i++)p[i]=0;} int unrelated(void){return 3;} void _start(void){clear(buf,1000); long code=buf[0]||buf[999]||unrelated()!=3; __asm__ volatile("syscall"::"a"(60L),"D"(code):"rcx","r11","memory"); __builtin_unreachable();}', 'x86_64-linux-gnu', ['-flto'])
        provider = self.obj('memset', 'typedef __SIZE_TYPE__ size_t; void *memset(void*d,int c,size_t n){char*p=d;for(size_t i=0;i<n;i++)p[i]=c;return d;}', 'x86_64-linux-gnu', ['-flto', '-fno-builtin'])
        unused = self.obj('unrelated', 'int unrelated(void){return 9;} void __gnu_f2h_ieee(void){}', 'x86_64-linux-gnu', ['-flto'])
        library = self.root / 'runtime.a'
        self.tool(['ar', 'rcs', library, provider, unused])
        copied = self.root / 'llvm-18/lib/LLVMgold.so'
        copied.parent.mkdir(parents=True)
        copied.write_bytes(Path(PLUGIN).read_bytes())
        binary = self.root / 'bin'
        binary.mkdir()
        wrapper = binary / 'clang'
        wrapper.write_text('#!/bin/sh\nif [ "$1" = "-print-file-name=LLVMgold.so" ]; then echo ' + str(copied) + '; else exec clang-18 "$@"; fi\n')
        wrapper.chmod(0o755)
        base_path = self.env['PATH']
        for plugin in [PLUGIN, copied]:
            self.env['PATH'] = str(binary) + os.pathsep + base_path if plugin == copied else base_path
            for lazy in [[library], ['--start-lib', provider, unused, '--end-lib']]:
                for reference in [False, True]:
                    tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
                    output = self.root / 'runtime.out'
                    self.tool([tool, *([] if reference else ['-plugin', plugin]), main, *lazy, '-o', output])
                    self.assertEqual(self.tool([output], success=None).returncode, 0)
        self.tool(['llvm-dis-18', main, '-o', self.root / 'opaque.ll'])
        self.tool(['llvm-as-18', self.root / 'opaque.ll', '-o', self.root / 'opaque.bc'])
        for reference in [False, True]:
            tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
            output = self.root / 'opaque.out'
            self.tool([tool, self.root / 'opaque.bc', library, '-o', output])
            self.assertEqual(self.tool([output], success=None).returncode, 0)
        divide = self.obj('divide', 'typedef unsigned __int128 U; volatile U a=100,b=7; U q(void){return a/b;} void _start(void){long code=q()!=14; __asm__ volatile("syscall"::"a"(60L),"D"(code):"rcx","r11","memory");__builtin_unreachable();}', 'x86_64-linux-gnu', ['-flto'])
        implementation = self.obj('udiv', 'typedef unsigned __int128 U; U __udivti3(U a,U b){U q=0; while(a>=b){a-=b;q++;}return q;}', 'x86_64-linux-gnu', ['-flto', '-fno-builtin'])
        for reference in [False, True]:
            tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
            output = self.root / 'divide.out'
            self.tool([tool, *([] if reference else ['-plugin', copied]), divide, '--start-lib', implementation, '--end-lib', '-o', output])
            self.assertEqual(self.tool([output], success=None).returncode, 0)

    def test_f513_unused_runtime_ir_is_selected_before_codegen(self):
        main = self.obj('runtime-root', 'void _start(void){} int duplicate(void){return 1;}', 'x86_64-linux-gnu', ['-flto'])
        provider = self.obj('runtime-provider', 'void *memset(void*p,int c,__SIZE_TYPE__ n){return p;} int duplicate(void){return 2;}', 'x86_64-linux-gnu', ['-flto', '-fno-builtin'])
        unrelated = self.obj('runtime-control', 'int duplicate(void){return 3;} void foreign_abi(void){}', 'x86_64-linux-gnu', ['-flto'])
        native = self.obj('runtime-native', 'void *memset(void*p,int c,__SIZE_TYPE__ n){return p;} int duplicate(void){return 2;}', 'x86_64-linux-gnu', ['-fno-builtin'])
        for reference in [False, True]:
            tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
            common = [tool, *([] if reference else ['-plugin', PLUGIN]), main, '--start-lib']
            # No IR call can trigger post-codegen extraction; the runtime root
            # itself must expose the duplicate before compiling either module.
            self.tool([*common, provider, '--end-lib', '-o', self.root / 'unused-runtime'], success=False)
            self.tool([*common, unrelated, native, '--end-lib', '-o', self.root / 'unused-control'])

    def test_f513_native_link_does_not_activate_lazy_runtime_ir(self):
        native = self.obj('native-root', 'void _start(void){} int marker(void){return 1;}', 'x86_64-linux-gnu')
        for thin in [False, True]:
            provider = self.obj('lazy-runtime', 'void *memset(void*p,int c,__SIZE_TYPE__ n){return p;} int marker(void){return 2;}', 'x86_64-linux-gnu', ['-flto=thin' if thin else '-flto', '-fno-builtin'])
            archive = self.root / 'lazy-runtime.a'
            archive.unlink(missing_ok=True)
            self.tool(['llvm-ar-18', 'rcs', archive, provider])
            for lazy in [[archive], ['--start-lib', provider, '--end-lib']]:
                for reverse in [False, True]:
                    inputs = [*lazy, native] if reverse else [native, *lazy]
                    for reference in [False, True]:
                        tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
                        result = self.tool([tool, '--trace', *inputs, '-o', self.root / 'native-runtime.out'])
                        # A lazy runtime definition alone does not activate ELF
                        # LTO. Extracting it would expose the duplicate marker.
                        self.assertNotIn(b'lazy-runtime', result.stdout + result.stderr)

    def test_f514_pie_absolute_references_are_not_dso_local(self):
        ir = self.obj('address', 'extern char foo[]; void _start(void){ long code=(unsigned long)foo==0x1000?0:1; __asm__ volatile("syscall"::"a"(60L),"D"(code):"rcx","r11","memory"); __builtin_unreachable(); }', 'x86_64-linux-gnu', ['-flto', '-fPIE', '-ffreestanding'])
        absolute = self.root / 'absolute.s'
        absolute.write_text('.globl foo\n.set foo,0x1000\n.section .note.GNU-stack,"",@progbits\n')
        self.tool(['clang-18', '-c', absolute, '-o', self.root / 'absolute.o'])
        for native in [False, True]:
            for reference in [False, True]:
                tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
                output = self.root / 'absolute.out'
                self.tool([tool, *([] if reference else ['-plugin', PLUGIN]), '-pie', '--no-dynamic-linker',
                           *([self.root / 'absolute.o'] if native else ['--defsym=foo=0x1000']), ir, '-o', output])
                self.assertEqual(self.tool([output], success=None).returncode, 0)

    def cpp(self, name, source, flags=()):
        path = self.root / (name + '.cc')
        path.write_text(source)
        output = path.with_suffix('.o')
        self.tool(['clang++-18', '-target', 'x86_64-windows-msvc', '-O2', '-c', *flags, path, '-o', output])
        return output

    def plink(self, inputs, reference=False, success=True):
        output = self.root / ('ref.dll' if reference else 'own.dll')
        tool = reference_lld('lld-link') if reference else self.root / 'lld-link'
        self.tool([tool, '/dll', '/noentry', '/nodefaultlib', *([] if reference else ['--lto-library=' + LIBRARY]), *inputs, '/out:' + str(output)], success)
        return output

    @staticmethod
    def pe_export_body(path, export_name):
        data = path.read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        optional = pe + 24
        table = optional + struct.unpack_from('<H', data, pe + 20)[0]
        sections = []
        for i in range(struct.unpack_from('<H', data, pe + 6)[0]):
            at = table + i * 40
            size, rva, raw_size, raw = struct.unpack_from('<4I', data, at + 8)
            sections.append((rva, size, raw))
        def read(rva):
            address, _, raw = next(row for row in sections if row[0] <= rva < row[0] + row[1])
            return data[raw + rva - address:]
        export = read(struct.unpack_from('<I', data, optional + 112)[0])
        count = struct.unpack_from('<I', export, 24)[0]
        functions, names, ordinals = struct.unpack_from('<3I', export, 28)
        for i in range(count):
            name = read(struct.unpack_from('<I', read(names), i * 4)[0]).split(b'\0', 1)[0]
            if name == export_name:
                ordinal = struct.unpack_from('<H', read(ordinals), i * 2)[0]
                return read(struct.unpack_from('<I', read(functions), ordinal * 4)[0])[:6]
        raise AssertionError(f'missing export {export_name}')

    def test_f516_pe_ir_native_comdat_follows_input_order(self):
        ir = self.cpp('comdat-ir', '__declspec(dllexport) inline __attribute__((noinline)) int f(){return 1;} extern "C" __declspec(dllexport) int g1(){return f();}', ['-flto'])
        native = self.cpp('comdat-native', '__declspec(dllexport) inline __attribute__((noinline)) int f(){return 2;} extern "C" int g1(); extern "C" __declspec(dllexport) int entry(){return 10*g1()+f();}')
        for reverse in [False, True]:
            inputs = [native, ir] if reverse else [ir, native]
            bodies = [self.pe_export_body(self.plink(inputs, reference), b'?f@@YAHXZ') for reference in [False, True]]
            self.assertEqual(*bodies)

    def test_f517_pe_weak_native_ir_ties(self):
        ir = self.obj('pe-weak-ir', '__attribute__((weak)) int wf(void){return 1;} int g1(void){return wf();}', 'x86_64-windows-msvc', ['-flto'])
        native = self.obj('pe-weak-native', '__attribute__((weak)) int wf(void){return 2;} int g2(void){return wf();}', 'x86_64-windows-msvc')
        for inputs in [[ir, native], [native, ir]]:
            bodies = [self.pe_export_body(self.plink(['/export:wf', *inputs], reference), b'wf') for reference in [False, True]]
            self.assertEqual(*bodies, inputs)

    def test_f517_pe_two_ir_weak_definitions_choose_last(self):
        first = self.obj('first-weak-ir', '__attribute__((weak)) int wf(void){return 1;} int g1(void){return wf();}', 'x86_64-windows-msvc', ['-flto'])
        second = self.obj('last-weak-ir', '__attribute__((weak)) int wf(void){return 2;} int g2(void){return wf();}', 'x86_64-windows-msvc', ['-flto'])
        for inputs in [[first, second], [second, first]]:
            bodies = [self.pe_export_body(self.plink(['/export:wf', *inputs], reference), b'wf') for reference in [False, True]]
            self.assertEqual(*bodies)

    def test_f515_pe_strong_ir_collisions_do_not_weaken_definitions(self):
        ir = self.obj('pe-ir', '__declspec(dllexport) int sf(void){return 1;}', 'x86_64-windows-msvc', ['-flto'])
        weak = self.obj('pe-weak', '__attribute__((weak)) int sf(void){return 2;}', 'x86_64-windows-msvc')
        strong = self.obj('pe-strong', 'int sf(void){return 3;}', 'x86_64-windows-msvc')
        for reverse in [False, True]:
            inputs = [weak, ir] if reverse else [ir, weak]
            bodies = [self.pe_export_body(self.plink(inputs, reference), b'sf') for reference in [False, True]]
            self.assertEqual(*bodies)
            inputs = [strong, ir] if reverse else [ir, strong]
            for reference in [False, True]:
                self.plink(inputs, reference, success=False)


if __name__ == '__main__':
    unittest.main()
