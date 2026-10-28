#!/usr/bin/env python3
"""Reference/runtime witnesses for ten next-fifty Mach-O and cache findings."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()
SPLIT = '--split' in sys.argv
if SPLIT:
    sys.argv.remove('--split')


class NextMachoCache(Audit):
    def setUp(self):
        super().setUp()
        if SPLIT:
            for flavor, backend in [('bald', 'bald-elf'), ('ld.lld', 'bald-elf'), ('ld64.lld', 'bald-macho'), ('wasm-ld', 'bald-wasm'), ('lld-link', 'bald-pe')]:
                (self.root / flavor).unlink()
                (self.root / flavor).symlink_to(self.binary.parent / backend)
        (self.root / 'ld').symlink_to(self.binary.parent / 'bald-elf' if SPLIT else self.binary)

    def flags(self, arch, *extra):
        return ['-arch', arch, '-platform_version', 'macos', '13', '13', *extra]

    def source(self, name, text, target='x86_64-linux-gnu', flags=()):
        path = self.root / (name + '.c')
        path.write_text(text)
        output = path.with_suffix('.o')
        self.checked(['clang', '--target=' + target, '-c', *flags, path, '-o', output])
        return output

    def stub(self, arch):
        path = self.root / 'libSystem.tbd'
        path.write_text(f'''--- !tapi-tbd
tbd-version: 4
targets: [ {arch}-macos ]
install-name: /usr/lib/libSystem.B.dylib
exports:
  - targets: [ {arch}-macos ]
    symbols: [ dyld_stub_binder ]
...
''')
        return path

    def test_f1131_haswell_executable_lib64(self):
        obj = self.obj('main', '.globl _main\n_main:ret\n', 'x86_64h-apple-macos13')
        result, out = self.link('ld64.lld', [obj, self.stub('x86_64')], self.flags('x86_64h'))
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        subtype = struct.unpack_from('<I', out.read_bytes(), 8)[0]
        self.assertEqual(subtype & 0xffffff, 8)
        self.assertTrue(subtype & 0x80000000)

    def test_f1132_pie_preserves_dylib_and_bundle(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('lib', '.globl _f\n_f:ret\n', arch + '-apple-macos13')
            for kind, expected in [('-dylib', 6), ('-bundle', 8)]:
                for reference in [True, False]:
                    result, out = self.link('ld64.lld', [obj, self.stub(arch)], self.flags(arch, kind, '-pie'), reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual(struct.unpack_from('<I', out.read_bytes(), 12)[0], expected)

    def symbol_rows(self, image):
        data = image.read_bytes()
        command = next(raw for kind, raw in macho(image)['commands'] if kind == 2)
        offset, count, strings = struct.unpack_from('<III', command, 8)
        rows = []
        for i in range(count):
            name, kind, section, desc, value = struct.unpack_from('<IBBHQ', data, offset + 16 * i)
            rows.append((data[strings + name:].split(b'\0', 1)[0], kind, section, desc, value))
        return rows

    def test_f1133_obsolete_s_preserves_debug_map_and_locals(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.source('debug', 'static volatile int local; int main(void){return local;}', arch + '-apple-macos13', ['-g'])
            for reference in [True, False]:
                first, plain = self.link('ld64.lld', [obj, self.stub(arch)], self.flags(arch), output='plain', reference=reference)
                second, stripped = self.link('ld64.lld', [obj, self.stub(arch)], self.flags(arch, '-s'), output='stripped', reference=reference)
                self.assertEqual(first.returncode, 0, first.stderr.decode())
                self.assertEqual(second.returncode, 0, second.stderr.decode())
                self.assertIn('obsolete', second.stderr.decode())
                self.assertEqual(self.symbol_rows(plain), self.symbol_rows(stripped))
                self.assertTrue(any(kind == 0x66 for _, kind, *_ in self.symbol_rows(plain)))

    def test_f1134_library_option_is_joined_only(self):
        obj = self.obj('main', '.globl _main\n_main:ret\n', 'arm64-apple-macos13')
        self.stub('arm64')
        for reference in [True, False]:
            joined, _ = self.link('ld64.lld', [obj], self.flags('arm64', '-L', self.root, '-lSystem'), reference=reference)
            self.assertEqual(joined.returncode, 0, joined.stderr.decode())
            separate, _ = self.link('ld64.lld', [obj], self.flags('arm64', '-L', self.root, '-l', 'System'), reference=reference)
            self.assertNotEqual(separate.returncode, 0)

    def run_env(self, args, **extra):
        env = dict(os.environ, BALD_CACHE=str(self.root / 'cache'), ZERO_AR_DATE='1')
        env.update(extra)
        return subprocess.run(list(map(str, args)), cwd=self.root, env=env, capture_output=True, timeout=90)

    def test_f1138_debug_object_dates_and_cache_transitions(self):
        from reference_lld import reference_lld
        a = self.source('a', 'int b(void); int main(void){return b();}', 'arm64-apple-macos13', ['-g'])
        b = self.source('b', 'int b(void){return 0;}', 'arm64-apple-macos13', ['-g'])
        os.utime(a, (1700000100, 1700000100))
        os.utime(b, (1700000200, 1700000200))
        archive = self.root / 'libb.a'
        self.checked(['llvm-ar', 'rcU', archive, b])
        for reference in [True, False]:
            driver = reference_lld('ld64.lld') if reference else self.root / 'ld64.lld'
            flags = [] if reference else ['--no-fork', '--threads=1', '--incremental', '--stats']
            for setting, timestamp in [('0', 1700000100), ('1', 0), ('0', 1700000100), ('0', 1700000300)]:
                if timestamp == 1700000300:
                    os.utime(a, (timestamp, timestamp))
                image = self.root / 'dated'
                result = self.run_env([driver, *flags, *self.flags('arm64'), a, archive, self.stub('arm64'), '-o', image], ZERO_AR_DATE=setting)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                dates = {name.decode(): value for name, kind, _, _, value in self.symbol_rows(image) if kind == 0x66}
                self.assertEqual(dates[str(a)], timestamp)
                self.assertEqual(dates[str(archive) + '(b.o)'], 1700000200 if setting == '0' else 0)
            os.utime(a, (1700000100, 1700000100))

        source = self.root / 'lto.c'
        source.write_text('int f(int x){return x+1;}')
        bitcode = self.root / 'lto.o'
        self.checked(['clang-18', '--target=x86_64-apple-macos13', '-g', '-flto', '-c', source, '-o', bitcode])
        for reference in [True, False]:
            driver = reference_lld('ld64.lld') if reference else self.root / 'ld64.lld'
            flags = [] if reference else ['--no-fork', '--threads=1']
            image = self.root / 'lto-image'
            result = self.run_env([driver, *flags, *self.flags('x86_64', '-dylib'), bitcode, '-o', image], ZERO_AR_DATE='0')
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue(all(value == 0 for _, kind, _, _, value in self.symbol_rows(image) if kind == 0x66))

    def gcc_object(self, name, text, *flags):
        path = self.root / (name + '.c')
        path.write_text(text)
        output = path.with_suffix('.o')
        self.checked(['gcc', '-c', '-O1', *flags, path, '-o', output])
        return output

    def incremental(self, objects, output='program', cache=True, extra=()):
        return self.run_env(['gcc', '-B' + str(self.root) + '/', *objects, '-o', self.root / output,
                             '-Wl,--incremental,--stats,--no-fork,--threads=1', *extra],
                            BALD_CACHE=str(self.root / 'cache') if cache else 'off')

    def runtime(self, path):
        result = self.tool([path])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout

    def test_f1139_new_weak_linker_definitions_match_full_link(self):
        main = self.gcc_object('main', '#include <stdio.h>\nlong f(int);int main(void){printf("%ld\\n",f(5));}')
        obj = self.gcc_object('part', 'long f(int x){return x+1;}')
        initial = self.incremental([main, obj])
        self.assertEqual(initial.returncode, 0, initial.stderr.decode())
        obj = self.gcc_object('part', 'extern char __ehdr_start[] __attribute__((weak));extern char __init_array_start[] __attribute__((weak));long f(int x){return x+1+(__ehdr_start!=0)+10*(__init_array_start!=0);}')
        result = self.incremental([main, obj])
        fresh = self.incremental([main, obj], 'fresh-program', cache=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(fresh.returncode, 0, fresh.stderr.decode())
        self.assertEqual(self.runtime(self.root / 'program'), b'17\n')
        self.assertEqual(self.runtime(self.root / 'program'), self.runtime(self.root / 'fresh-program'))
        # An INSERT script supplies newly referenced weak symbols only at full layout.
        (self.root / 'cache').unlink()
        script = self.root / 'provide.t'
        script.write_text('SECTIONS { PROVIDE(custom = 77); } INSERT AFTER .data;\n')
        extra = ['-Wl,-T,' + str(script)]
        obj = self.gcc_object('part', 'long f(int x){return x+1;}')
        initial = self.incremental([main, obj], extra=extra)
        self.assertEqual(initial.returncode, 0, initial.stderr.decode())
        obj = self.gcc_object('part', 'extern char custom[] __attribute__((weak));long f(int x){return x+1+(custom!=0);}')
        result = self.incremental([main, obj], extra=extra)
        fresh = self.incremental([main, obj], 'fresh-program', cache=False, extra=extra)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(fresh.returncode, 0, fresh.stderr.decode())
        self.assertIn('not re-placed', result.stderr.decode())
        self.assertEqual(self.runtime(self.root / 'program'), b'7\n')
        self.assertEqual(self.runtime(self.root / 'program'), self.runtime(self.root / 'fresh-program'))

    def test_f1154_gnu_failed_link_removes_stale_output_and_record(self):
        main = self.obj('main', '.globl _start\n_start:call f\nmov $60,%eax\nxor %edi,%edi\nsyscall\n')
        part = self.obj('part', '.globl f\nf:ret\n')
        for flavor, removed in [('bald', True), ('ld.lld', False)]:
            good, image = self.link(flavor, [main, part], warm=True)
            self.assertEqual(good.returncode, 0, good.stderr.decode())
            self.assertTrue((self.root / 'cache').is_file())
            bad, _ = self.link(flavor, [main], warm=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(image.exists(), not removed)
            if removed:
                self.assertFalse((self.root / 'cache').exists())

    def test_f1155_close_pinned_function_thunks_decline(self):
        main = self.gcc_object('main', '#include <stdio.h>\nint f(int),a_only(void);int main(void){printf("%d %d\\n",f(5),a_only());}')
        for protection in ['none', 'branch']:
            obj = self.gcc_object('part', 'int f(int x){return x+1;}int a_only(void){return 1;}', '-fcf-protection=' + protection)
            initial = self.incremental([main, obj])
            self.assertEqual(initial.returncode, 0, initial.stderr.decode())
            terms = '+'.join(f'(x*{i}^(x>>{i%4}))' for i in range(1, 60))
            obj = self.gcc_object('part', f'int f(int x){{return {terms};}}int a_only(void){{return 1;}}', '-fcf-protection=' + protection)
            result = self.incremental([main, obj])
            fresh = self.incremental([main, obj], 'fresh-program', cache=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(fresh.returncode, 0, fresh.stderr.decode())
            self.assertEqual(self.runtime(self.root / 'program'), self.runtime(self.root / 'fresh-program'))

    def test_f1171_cache_namespace_cannot_replace_link_files(self):
        obj = self.obj('entry', '.globl _start\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n')
        original = obj.read_bytes()
        for suffix, target in [('', 'output'), ('', 'input'), ('.elf-render-reuse', 'output'), ('.elf-render-reuse', 'input'), ('', 'map')]:
            cache = self.root / ('out' if target == 'output' else 'entry.o' if target == 'input' else 'report.map')
            if suffix:
                cache = self.root / 'derived'
                if target == 'input':
                    derived = self.root / (cache.name + suffix)
                    derived.write_bytes(original)
                else:
                    derived = self.root / (cache.name + suffix)
            output = derived if suffix and target == 'output' else self.root / 'out'
            input_path = derived if suffix and target == 'input' else obj
            flags = ['-Map', self.root / 'report.map'] if target == 'map' else []
            result = self.run_env([self.root / 'bald', '--no-fork', '--threads=1', input_path, *flags, '-o', output], BALD_CACHE=str(cache))
            self.assertNotEqual(result.returncode, 0, (target, suffix, result.stderr.decode()))
            self.assertIn('BALD_CACHE', result.stderr.decode())
            self.assertEqual(input_path.read_bytes(), original)
            self.assertEqual(obj.read_bytes(), original)
        # A namespace rejection must preserve even an input whose prefix looks
        # like a cache record: GNU failure cleanup must not unlink that input.
        cache_input = self.root / 'cache-input'
        raw = b'BALDHCE\0' + bytes(64)
        cache_input.write_bytes(raw)
        result = self.run_env([self.root / 'bald', '--no-fork', '--threads=1', cache_input,
                               '-o', self.root / 'out'], BALD_CACHE=str(cache_input))
        self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn('BALD_CACHE', result.stderr.decode())
        self.assertEqual(cache_input.read_bytes(), raw)

    def test_f1171_searched_archive_and_wasm_are_protected(self):
        obj = self.obj('entry', '.globl _start\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n')
        archive = self.root / 'libprotected.a'
        self.checked(['llvm-ar', 'rc', archive, obj])
        original = archive.read_bytes()
        result = self.run_env([self.root / 'bald', '--no-fork', '--threads=1', '-L', self.root,
                               '-lprotected', '-u', '_start', '-o', self.root / 'out'], BALD_CACHE=str(archive))
        self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn('BALD_CACHE', result.stderr.decode())
        self.assertEqual(archive.read_bytes(), original)
        wasm = self.source('wasm', 'int f(void){return 7;}', 'wasm32-unknown-unknown')
        for location in [wasm, self.root / 'program.wasm', self.root / 'program.map']:
            before = wasm.read_bytes()
            result = self.run_env([self.root / 'wasm-ld', '--no-entry', '--export=f', wasm,
                                   '-Map=' + str(self.root / 'program.map'), '-o', self.root / 'program.wasm'],
                                  BALD_CACHE=str(location))
            self.assertNotEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn('BALD_CACHE', result.stderr.decode())
            self.assertEqual(wasm.read_bytes(), before)

    def test_f1171_alias_inputs_and_optional_pe_paths_are_protected(self):
        obj = self.obj('entry', '.globl _start\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n')
        original = obj.read_bytes()
        for label, derived, hard in [('symlink', False, False), ('hardlink', False, True), ('derived-symlink', True, False)]:
            cache = self.root / (label + '-record')
            target = self.root / (cache.name + '.elf-render-reuse') if derived else cache
            target.write_bytes(original)
            alias = self.root / (label + '-alias.o')
            if hard:
                os.link(target, alias)
            else:
                alias.symlink_to(target)
            result = self.run_env([self.root / 'bald', '--no-fork', '--threads=1', alias, '-o', self.root / 'out'], BALD_CACHE=str(cache))
            self.assertNotEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn('BALD_CACHE', result.stderr.decode())
            self.assertEqual(alias.read_bytes(), original)
            self.assertEqual(target.read_bytes(), original)
        atomic_cache = self.root / 'atomic.record'
        def install_old_temporary_alias():
            os.link(obj, atomic_cache.with_suffix('.bald-cache.tmp.' + str(os.getpid())))
        environment = dict(os.environ, BALD_CACHE=str(atomic_cache))
        child = subprocess.Popen(list(map(str, [self.root / 'bald', '--no-fork', '--threads=1', obj, '-o', self.root / 'atomic-output'])), cwd=self.root, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=install_old_temporary_alias)
        _, diagnostic = child.communicate(timeout=90)
        self.assertEqual(child.returncode, 0, diagnostic.decode())
        self.assertEqual(obj.read_bytes(), original)
        self.assertEqual(atomic_cache.with_suffix('.bald-cache.tmp.' + str(child.pid)).read_bytes(), original)
        pe = self.source('pe', 'void mainCRTStartup(void){}', 'x86_64-pc-windows-msvc')
        natvis = self.root / 'debug-record'
        original_xml = b'<AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010"/>'
        natvis.write_bytes(original_xml)
        alias = self.root / 'visualizers.natvis'
        alias.symlink_to(natvis)
        result = self.run_env([self.root / 'lld-link', '--no-fork', '--threads=1', pe, '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/incremental', '/opt:noref', '/debug', '/pdb:' + str(self.root / 'program.pdb'), '/natvis:' + str(alias), '/out:' + str(self.root / 'program.exe')], BALD_CACHE=str(natvis))
        self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn('BALD_CACHE', result.stderr.decode())
        self.assertEqual(natvis.read_bytes(), original_xml)

    def test_f1172_new_aliases_share_one_function_address(self):
        main = self.gcc_object('main', '#include <stdio.h>\nint f(int),g(int),h(int);int main(void){printf("%d %d %d %d\\n",f(2),g(2),h(2),f==g);}')
        obj = self.gcc_object('part', 'int f(int x){return x*3;}int g(int x){return x*5;}int h(int x){return x*7;}', '-falign-functions=16')
        initial = self.incremental([main, obj])
        self.assertEqual(initial.returncode, 0, initial.stderr.decode())
        obj = self.gcc_object('part', 'int f(int x){return x*3;}int g(int) __attribute__((alias("f")));int h(int x){return x*7;}', '-falign-functions=16')
        result = self.incremental([main, obj])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(self.runtime(self.root / 'program'), b'6 6 14 1\n')


if __name__ == '__main__':
    unittest.main()
