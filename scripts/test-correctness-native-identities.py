#!/usr/bin/env python3
"""F363-F365, F377-F381 and F397: native identities at load and output boundaries."""
import os
import json
import shutil
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from reference_lld import reference_lld

TEST_FORMAT = os.environ.get('BALD_TEST_FORMAT')
FLAVOR_FORMAT = {'lld-link': 'pe', 'ld64.lld': 'macho', 'wasm-ld': 'wasm', 'ld.lld': 'elf'}


class NativeIdentities(unittest.TestCase):
    binary = None

    def setUp(self):
        if os.name != 'posix':
            self.skipTest('native byte filenames require POSIX')
        self.temp = tempfile.TemporaryDirectory(prefix='bald-native-identities-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for flavor in ['bald', 'ld.lld', 'lld-link', 'ld64.lld', 'wasm-ld']:
            (self.root / flavor).symlink_to(self.binary)

    def run_tool(self, args, *, cwd=None, env=None, success=True):
        result = subprocess.run(list(map(os.fspath, args)), cwd=cwd or self.root,
            env={**os.environ, 'BALD_CACHE': 'off', **(env or {})}, capture_output=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, (args, result.stderr))
        return result

    def obj(self, name, source, target='x86_64-linux-gnu', flags=()):
        path = self.root / name
        asm = path.with_suffix('.s')
        asm.write_bytes(source if isinstance(source, bytes) else source.encode())
        self.run_tool(['clang', '--target=' + target, '-c', *flags, asm, '-o', path])
        return path

    def link(self, flavor, args, *, reference=False, cwd=None, env=None, success=True):
        binary = reference_lld(flavor) if reference else self.root / flavor
        controls = [] if reference else ['--threads=1']
        return self.run_tool([binary, *controls, *args], cwd=cwd, env=env, success=success)

    def native(self, name):
        return self.root / os.fsdecode(name)

    def test_pe_native_inputs_lib_and_defaultlib_identity(self):
        target = 'x86_64-windows-msvc'
        entry = self.obj('entry.obj', '.text\n.globl entry\nentry: call selected; call decoy; ret\n', target)
        selected = self.obj('selected.obj', '.text\n.globl selected\nselected: mov $11,%eax; ret\n', target)
        decoy = self.obj('decoy.obj', '.text\n.globl decoy\ndecoy: mov $99,%eax; ret\n', target)
        native_dir, alias_dir = self.native(b'w\xff'), self.root / 'w\ufffd'
        native_dir.mkdir(); alias_dir.mkdir()
        self.run_tool(['llvm-ar', 'rcs', native_dir / 'x.lib', selected])
        self.run_tool(['llvm-ar', 'rcs', alias_dir / 'x.lib', decoy])
        directive = b' /defaultlib:"' + os.fsencode(alias_dir / 'x.lib') + b'"'
        directives = self.obj('directives.obj', b'.section .drectve,"yn"\n.byte ' + b','.join(str(b).encode() for b in directive) + b'\n', target)
        flags = ['/entry:entry', '/subsystem:console', '/timestamp:0', '/manifest:no']
        for reference in [True, False]:
            # Both same-basename archives must load, despite the native path's lossy alias.
            self.link('lld-link', [*flags, '/out:both.exe', entry, directives, 'x.lib'], reference=reference, cwd=native_dir)
            # Native positional and native /DEFAULTLIB use the same byte-preserving path search.
            raw_input = native_dir / os.fsdecode(b'entry\xff.obj')
            raw_input.write_bytes(entry.read_bytes())
            self.link('lld-link', [*flags, '/out:lib.exe', raw_input, '/defaultlib:x', alias_dir / 'x.lib'],
                reference=reference, env={'LIB': os.fspath(native_dir)})
            self.link('lld-link', [*flags, '/out:direct.exe', entry, '/defaultlib:' + os.fspath(native_dir / 'x.lib'), alias_dir / 'x.lib'], reference=reference)

    def test_elf_native_environment_and_rpath_search(self):
        native_dir = self.native(b'd\xff'); native_dir.mkdir()
        selected = self.obj('selected.o', '.text\n.globl selected\nselected: ret\n')
        wrapper = self.obj('wrapper.o', '.text\n.globl exported\nexported: jmp selected@PLT\n')
        entry = self.obj('entry.o', '.text\n.globl _start\n_start: call exported@PLT; ret\n')
        self.run_tool(['ld', '-shared', '-soname', 'libselected.so', selected, '-o', native_dir / 'libselected.so'])
        self.run_tool(['ld', '-shared', wrapper, native_dir / 'libselected.so', '-o', self.root / 'libwrapper.so'])
        for env_name in ['LD_LIBRARY_PATH', 'LD_RUN_PATH']:
            env = {'LD_LIBRARY_PATH': '', 'LD_RUN_PATH': '', env_name: os.fspath(native_dir)}
            for binary in ['ld', self.root / 'bald']:
                self.run_tool([binary, entry, self.root / 'libwrapper.so', '-o', 'out'], env=env)
        for option in ['-rpath', '--rpath=', '-rpath-link', '--rpath-link=']:
            value = os.fspath(native_dir)
            args = [option + value] if option.endswith('=') else [option, value]
            self.run_tool([self.root / 'bald', entry, self.root / 'libwrapper.so', *args, '-o', 'out'],
                env={'LD_LIBRARY_PATH': '', 'LD_RUN_PATH': ''})
            if 'link' not in option:
                self.assertIn(os.fsencode(native_dir) + b'\0', (self.root / 'out').read_bytes())

    def test_elf_gcc_native_lto_staging(self):
        if not shutil.which('gcc') or os.uname().machine != 'x86_64':
            self.skipTest('requires native x86-64 GCC LTO plugin')
        native = self.native(b'lto-tmp\xff'); native.mkdir()
        start = self.root / 'start.c'
        start.write_text('extern long chosen(void); __attribute__((noreturn)) void _start(void) { long r=chosen(); __asm__ volatile("syscall"::"a"(60L),"D"(r):"rcx","r11","memory"); __builtin_unreachable(); }\n')
        chosen = self.root / 'chosen.c'; chosen.write_text('long chosen(void) { return 11; }\n')
        flags = ['gcc', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-pie', '-flto', '-c']
        self.run_tool([*flags, start, '-o', 'start.o'])
        member = self.native(b'member\xff.o')
        self.run_tool([*flags, chosen, '-o', member])
        self.run_tool(['ar', 'rcs', 'chosen.a', member])
        plugin = self.run_tool(['gcc', '-print-file-name=liblto_plugin.so']).stdout.strip().decode()
        wrapper = self.run_tool(['gcc', '-print-prog-name=lto-wrapper']).stdout.strip().decode()
        if not Path(plugin).is_file() or not Path(wrapper).is_file():
            self.skipTest('GCC LTO plugin or wrapper unavailable')
        env = {'TMPDIR': str(native), 'COLLECT_GCC': 'gcc',
               'COLLECT_GCC_OPTIONS': "'-O2' '-flto' '-fno-pie' '-nostdlib' '-no-pie'"}
        for name, binary in [('gnu', 'ld'), ('bald', self.root / 'bald')]:
            self.run_tool([binary, '-plugin', plugin, '-plugin-opt=' + wrapper,
                '-plugin-opt=-fresolution=' + str(self.root / (name + '.res')),
                'start.o', 'chosen.a', '-o', name + '.out'], env=env)
            result = self.run_tool([self.root / (name + '.out')], success=False)
            self.assertEqual(result.returncode, 11, result.stderr)

    def test_wasm_native_thin_archive_and_reports(self):
        source = self.root / 'wasm.c'; source.write_text('int selected(void) { return 11; }\n')
        directory = self.native(b'wasm\xff'); directory.mkdir()
        member = directory / os.fsdecode(b'selected\xff.o')
        self.run_tool(['clang', '--target=wasm32', '-c', source, '-o', member])
        for thin in [False, True]:
            archive = directory / ('thin.a' if thin else 'regular.a')
            self.run_tool(['llvm-ar', 'rcsT' if thin else 'rcs', archive, member])
            for reference in [True, False]:
                result = self.link('wasm-ld', ['--no-entry', '--export=selected', '--trace', '--why-extract=why.txt', '-Map=map.txt', archive, '-o', 'out.wasm'], reference=reference)
                self.assertIn(b'selected\xff.o', result.stdout)
                why, map_text = [(self.root / name).read_bytes() for name in ['why.txt', 'map.txt']]
                for text in [why, map_text]:
                    self.assertIn(b'selected\xff.o', text)
                    self.assertNotIn(b'\0', text)
            # Direct native object inputs must also parse.
            self.link('wasm-ld', ['--no-entry', '--export=selected', member, '-o', 'direct.wasm'])

    def test_macho_oso_map_trace_and_native_archive_member(self):
        source = self.root / 'macho.c'; source.write_text('int selected(void) { return 11; }\n')
        directory = self.native(b'macho\xff'); directory.mkdir()
        obj = directory / os.fsdecode(b'selected\xff.o')
        self.run_tool(['clang', '--target=x86_64-apple-macosx11.0', '-g', '-c', source, '-o', obj])
        archive = directory / 'libselected.a'; self.run_tool(['llvm-ar', 'rcs', archive, obj])
        flags = ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0', '-dylib', '-install_name', '/usr/lib/test.dylib', '-no_uuid', '-u', '_selected']
        for input_path in [obj, archive]:
            for reference in [True, False]:
                result = self.link('ld64.lld', [*flags, '-t', '-map', 'map.txt', input_path, '-o', 'out.dylib'], reference=reference)
                self.assertIn(b'macho\xff', result.stdout + result.stderr)
                self.assertIn(b'selected\xff.o', (self.root / 'map.txt').read_bytes())
                names = macho_oso(self.root / 'out.dylib')
                self.assertTrue(any(b'macho\xff' in name and b'selected\xff.o' in name for name in names), names)
                self.assertTrue(all(b'\xef\xbf\xbd' not in name for name in names), names)
        # A relative object under a native cwd must resolve its absolute N_OSO there.
        self.link('ld64.lld', [*flags, obj.name, '-o', 'relative.dylib'], cwd=directory)
        self.assertIn(os.fsencode(obj), macho_oso(directory / 'relative.dylib'))
        self.link('ld64.lld', [*flags, '-oso_prefix', str(self.root) + '/', obj, '-o', 'prefix.dylib'])
        self.assertIn(os.fsencode(obj.relative_to(self.root)), macho_oso(self.root / 'prefix.dylib'))
        self.link('ld64.lld', [*flags, '-oso_prefix', str(directory) + '/', obj, '-o', 'native-prefix.dylib'])
        self.assertIn(os.fsencode(obj.name), macho_oso(self.root / 'native-prefix.dylib'))

    def test_pe_codeview_and_pdb_paths_under_native_cwd(self):
        entry = self.obj('pdb.obj', '.text\n.globl entry\nentry: ret\n', 'x86_64-windows-msvc')
        for directory in [self.native(b'pdb\xff'), self.root / 'pdb\ufffd']:
            directory.mkdir()
            native_input = directory / os.fsdecode(b'a\xff.obj')
            native_input.write_bytes(entry.read_bytes())
            archive = directory / os.fsdecode(b'library \xff.lib')
            unused = self.obj('unused.obj', '.text\n.globl unused\nunused: ret\n', 'x86_64-windows-msvc')
            self.run_tool(['llvm-ar', 'rcs', archive, unused])
            for reference in [True, False, False]:
                self.link('lld-link', ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/manifest:no', '/timestamp:0', '/debug', '/pdb:a.pdb', '/out:a.exe', native_input.name, '/defaultlib:' + str(archive)], reference=reference, cwd=directory,
                    env={'BALD_CACHE': str(self.root / 'cache')})
                image = (directory / 'a.exe').read_bytes()
                rsds = image.index(b'RSDS') + 24
                self.assertEqual(image[rsds:image.index(0, rsds)], os.fsencode(directory / 'a.pdb'))
                pdb = (directory / 'a.pdb').read_bytes()
                for suffix in [b'/a\xff.obj', b'/a.pdb']:
                    self.assertIn(os.fsencode(directory) + suffix + b'\0', pdb)
                self.assertIn(b'cwd\0' + os.fsencode(directory) + b'\0', pdb)
                self.assertNotIn(b'--bald-internal-', pdb)
                self.assertIn(b'/defaultlib:' + os.fsencode(archive), pdb)

    def test_pe_native_archive_member_names_reach_pdb_and_map(self):
        target = 'x86_64-windows-msvc'
        entry = self.obj('entry.obj', '.text\n.globl entry\nentry: call selected; ret\n', target)
        member = self.obj(os.fsdecode(b'member\xff.obj'), '.text\n.globl selected\nselected: ret\n', target)
        archive = self.root / 'members.lib'
        self.run_tool(['llvm-ar', 'rcs', archive, member])
        flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/manifest:no', '/timestamp:0', '/debug', '/pdb:members.pdb', '/lldmap:map.txt', '/out:members.exe']
        for reference in [True, False]:
            self.link('lld-link', [*flags, entry, archive], reference=reference)
            self.assertIn(b'member\xff.obj', (self.root / 'map.txt').read_bytes())
            pdb = (self.root / 'members.pdb').read_bytes()
            self.assertIn(b'member\xff.obj\0', pdb)
            self.assertIn(os.fsencode(archive) + b'\0', pdb)
            self.assertNotIn(b'<non-UTF-8>', pdb)

    def test_macho_reexport_rpaths_and_basename_search(self):
        obj = self.obj('entry.o', '.text\n.globl _entry\n_entry: ret\n', 'x86_64-apple-macosx11.0')
        flags = ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0', '-dylib', '-u', '_selected']
        def stub(path, install, exports=(), reexports=(), rpaths=()):
            library = {'target_info': [{'target': 'x86_64-macos', 'min_deployment': '11.0'}],
                       'install_names': [{'name': install}],
                       'exported_symbols': [{'text': {'global': list(exports)}}]}
            if reexports: library['reexported_libraries'] = [{'names': list(reexports)}]
            if rpaths: library['rpaths'] = [{'targets': ['arm64-macos'], 'paths': ['/wrong-architecture']},
                                          {'targets': ['x86_64-macos'], 'paths': list(rpaths)}]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({'tapi_tbd_version': 5, 'main_library': library}))
        child = self.root / 'rpath-only' / 'libB.tbd'
        stub(child, '@rpath/libB.dylib', ['_selected'])
        main = self.root / 'libA.tbd'
        stub(main, '/usr/local/lib/libA.dylib', reexports=['@rpath/libB.dylib'], rpaths=[str(child.parent)])
        for reference in [True, False]:
            self.link('ld64.lld', [*flags, obj, main, '-o', 'rpath.dylib'], reference=reference)
        # Re-exported absolute install names first search by basename in -L.
        child = self.root / 'libraries' / 'libC.tbd'
        stub(child, '/missing/libC.dylib', ['_selected'])
        stub(main, '/usr/local/lib/libA.dylib', reexports=['/missing/libC.dylib'])
        for reference in [True, False]:
            self.link('ld64.lld', [*flags, '-L' + str(child.parent), obj, main, '-o', 'library.dylib'], reference=reference)
        # Framework install names use the framework basename in -F too.
        framework_root = self.root / 'frameworks'
        framework = framework_root / 'Foo.framework' / 'Versions' / 'A' / 'Foo.tbd'
        install = '/missing/Foo.framework/Versions/A/Foo'
        stub(framework, install, ['_selected'])
        stub(main, '/usr/local/lib/libA.dylib', reexports=[install])
        for reference in [True, False]:
            self.link('ld64.lld', [*flags, '-F' + str(framework_root), obj, main, '-o', 'framework.dylib'], reference=reference)

    def test_macho_yaml_rejects_unknown_and_version_inappropriate_keys(self):
        obj = self.obj('entry.o', '.text\n.globl _entry\n_entry: ret\n', 'x86_64-apple-macosx11.0')
        flags = ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0', '-dylib']
        stub = self.root / 'bad.tbd'
        for field in ['unknown-key: 1', 'exports:\n  - archs: [ x86_64 ]\n    objc-eh-types: [ Missing ]']:
            stub.write_text('--- !tapi-tbd-v2\narchs: [ x86_64 ]\nplatform: macosx\ninstall-name: /usr/lib/bad.dylib\n' + field + '\n...\n')
            for reference in [True, False]:
                result = self.link('ld64.lld', [*flags, obj, stub, '-o', 'bad.dylib'], reference=reference, success=False)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'unknown key', result.stderr.lower())

    def test_native_inputs_keep_warm_and_cold_images_equal(self):
        cases = [
            ('lld-link', 'x86_64-windows-msvc', '.text\n.globl entry\nentry: ret\n',
             ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/manifest:no', '/timestamp:0', '/incremental', '/out:pe.exe'], 'pe.exe'),
            ('ld64.lld', 'x86_64-apple-macosx11.0', '.text\n.globl _entry\n_entry: ret\n',
             ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0', '-dylib', '-no_uuid', '--incremental', '-oso_prefix', str(self.root) + '/', '-o', 'macho.dylib'], 'macho.dylib'),
        ]
        for flavor, target, source, flags, output in cases:
            if TEST_FORMAT and FLAVOR_FORMAT[flavor] != TEST_FORMAT:
                continue
            obj_flags = ['-g'] if flavor == 'ld64.lld' else []
            obj = self.obj(os.fsdecode(b'cached-' + flavor.encode() + b'\xff.o'), source, target, flags=obj_flags)
            args = [*flags, obj]
            self.link(flavor, args)
            expected = (self.root / output).read_bytes()
            for _ in range(2):
                self.link(flavor, args, env={'BALD_CACHE': str(self.root / 'cache')})
                self.assertEqual((self.root / output).read_bytes(), expected)
            obj = self.obj(obj.name, source.replace('ret', 'nop; ret'), target, flags=obj_flags)
            self.link(flavor, args, env={'BALD_CACHE': str(self.root / 'cache')})
            edited = (self.root / output).read_bytes()
            self.link(flavor, args)
            self.assertEqual((self.root / output).read_bytes(), edited)
        if TEST_FORMAT and TEST_FORMAT != 'wasm':
            return
        source = self.root / 'wasm-cache.c'; source.write_text('int selected(void) { return 11; }\n')
        obj = self.native(b'cached-wasm\xff.o')
        self.run_tool(['clang', '--target=wasm32', '-c', source, '-o', obj])
        args = ['--no-entry', '--export=selected', '--incremental', obj, '-o', 'wasm.wasm']
        self.link('wasm-ld', args)
        expected = (self.root / 'wasm.wasm').read_bytes()
        for _ in range(2):
            self.link('wasm-ld', args, env={'BALD_CACHE': str(self.root / 'wasm-cache')})
            self.assertEqual((self.root / 'wasm.wasm').read_bytes(), expected)
        source.write_text('int selected(void) { return 22; }\n')
        self.run_tool(['clang', '--target=wasm32', '-c', source, '-o', obj])
        self.link('wasm-ld', args, env={'BALD_CACHE': str(self.root / 'wasm-cache')})
        edited = (self.root / 'wasm.wasm').read_bytes()
        self.link('wasm-ld', args)
        self.assertEqual((self.root / 'wasm.wasm').read_bytes(), edited)

    def test_reproducer_native_names_are_distinct_and_replayable(self):
        for flavor, target, flags in [
            ('ld.lld', 'x86_64-linux-gnu', ['-r']),
            ('ld64.lld', 'x86_64-apple-macosx11.0', ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0', '-dylib']),
        ]:
            if TEST_FORMAT and FLAVOR_FORMAT[flavor] != TEST_FORMAT:
                continue
            prefix = b'.text\n.globl selected\nselected: ret\n' if flavor == 'ld.lld' else b'.text\n.globl _selected\n_selected: ret\n'
            one = self.obj(os.fsdecode(b'input\xff.o'), prefix, target)
            two = self.obj('input\ufffd.o', prefix.replace(b'selected', b'decoy'), target)
            quoted_name = b'quoted space\\\xff".o'
            three = self.obj(os.fsdecode(quoted_name), prefix.replace(b'selected', b'quoted'), target)
            self.link(flavor, [*flags, one, two, three, '--reproduce=repro.tar', '-o', 'out'])
            with tarfile.open(self.root / 'repro.tar', encoding='utf8', errors='surrogateescape') as tar:
                names = [os.fsencode(member.name) for member in tar.getmembers()]
                self.assertEqual(sum(name.endswith(b'input\xff.o') for name in names), 1)
                self.assertEqual(sum(name.endswith(b'input\xef\xbf\xbd.o') for name in names), 1)
                self.assertEqual(sum(name.endswith(quoted_name) for name in names), 1)
                response = tar.extractfile('repro/response.txt').read()
                self.assertNotIn(b'--bald-internal-', response)
                replay = self.root / ('replay-' + flavor); replay.mkdir()
                tar.extractall(replay, filter='data')
            self.link(flavor, ['@response.txt'], cwd=replay / 'repro')


def macho_oso(path):
    data = path.read_bytes(); at = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, at)
        if command == 2:
            symbols, count, strings, _ = struct.unpack_from('<4I', data, at + 8)
            names = []
            for index in range(count):
                name, kind = struct.unpack_from('<IB', data, symbols + index * 16)
                if kind == 0x66:
                    start = strings + name
                    names.append(data[start:data.index(0, start)])
            return names
        at += size
    raise AssertionError('missing Mach-O symbol table')


def load_tests(loader, tests, pattern):
    if not TEST_FORMAT:
        return tests
    if TEST_FORMAT not in {'elf', 'macho', 'pe', 'wasm'}:
        raise ValueError('BALD_TEST_FORMAT must be elf, macho, pe or wasm')
    names = loader.getTestCaseNames(NativeIdentities)
    selected = [name for name in names if name.startswith('test_' + TEST_FORMAT + '_')
        or name == 'test_native_inputs_keep_warm_and_cold_images_equal' and TEST_FORMAT in {'pe', 'macho', 'wasm'}
        or name == 'test_reproducer_native_names_are_distinct_and_replayable' and TEST_FORMAT in {'elf', 'macho'}]
    return unittest.TestSuite(NativeIdentities(name) for name in selected)


if __name__ == '__main__':
    NativeIdentities.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
