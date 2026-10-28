#!/usr/bin/env python3
"""PE ThinLTO index/import/remapping controls with real backend consumption."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--clang', default='clang-18')
parser.add_argument('--library', type=Path, default=Path('/usr/lib/llvm-18/lib/libLTO.so'))
parser.add_argument('--wine', default='/usr/lib/wine/wine64')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


class PeThinLto(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-pe-index-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'lld-link').symlink_to(ARGS.bald.resolve())
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='', WINEDEBUG='-all')
        self.a = self.obj('a', 'extern int g(int);int mainCRTStartup(void){return g(20)+1;}')
        self.b = self.obj('b', 'int g(int x){return 2*x;}')

    def tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def checked(self, command):
        result = self.tool(command)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result

    def obj(self, name, source, mode='thin'):
        path = self.root / f'{name}.c'
        path.write_text(source + '\n')
        output = path.with_suffix('.obj')
        self.checked([ARGS.clang, '-target', 'x86_64-pc-windows-msvc', '-O2',
                      *([f'-flto={mode}'] if mode else []), '-c', path, '-o', output])
        return output

    def link(self, inputs, flags=(), reference=False, success=True):
        output = self.root / 'image.exe'
        output.unlink(missing_ok=True)
        command = [reference_lld('lld-link') if reference else self.root / 'lld-link',
                   '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
                   '/out:' + str(output), *flags, *inputs]
        if not reference:
            command += ['--lto-library=' + str(ARGS.library)]
        result = self.tool(command)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result, output

    def companions(self, inputs):
        result = {}
        for obj in inputs:
            index = Path(str(obj) + '.thinlto.bc')
            imports = Path(str(obj) + '.imports')
            self.assertTrue(index.is_file(), index)
            if index.stat().st_size:
                self.assertEqual(index.read_bytes()[:4], b'BC\xc0\xde')
            result[obj.name] = imports.read_text() if imports.is_file() else None
        return result

    def test_indices_match_reference_imports_and_drive_native_backends(self):
        expected = None
        for reference in [True, False]:
            result, image = self.link([self.a, self.b],
                                      ['/thinlto-index-only', '/thinlto-emit-imports-files'], reference)
            self.assertFalse(image.exists())
            imports = self.companions([self.a, self.b])
            self.assertIn(str(self.b), imports[self.a.name])
            if reference:
                expected = imports
            else:
                self.assertEqual(imports, expected)
        native = []
        for obj in [self.a, self.b]:
            output = obj.with_name(obj.stem + '-native.obj')
            self.checked([ARGS.clang, '-target', 'x86_64-pc-windows-msvc', '-O2', '-c', '-x', 'ir',
                          '-fthinlto-index=' + str(obj) + '.thinlto.bc', obj, '-o', output])
            native.append(output)
        _, image = self.link(native)
        result = self.tool([ARGS.wine, image])
        self.assertEqual(result.returncode, 41, result.stderr.decode(errors='replace'))

    def test_index_list_and_prefix_mapping(self):
        mapped = self.root / 'Mapped'
        flags = ['/thinlto-index-only:' + str(self.root / 'Modules.TXT'),
                 '/thinlto-emit-imports-files',
                 '/thinlto-prefix-replace:' + str(self.root) + ';' + str(mapped)]
        expected = None
        for reference in [True, False]:
            _, image = self.link([self.a, self.b], flags, reference)
            self.assertFalse(image.exists())
            imports = self.companions([mapped / self.a.name, mapped / self.b.name])
            modules = (self.root / 'Modules.TXT').read_text().splitlines()
            if reference:
                expected = imports, modules
            else:
                self.assertEqual((imports, modules), expected)

    def test_suffix_replacement_matches_reference(self):
        flags = ['/thinlto-index-only', '/thinlto-emit-imports-files',
                 '/thinlto-object-suffix-replace:.obj;.native.o']
        expected = None
        names = [self.a.with_suffix('.native.o'), self.b.with_suffix('.native.o')]
        for reference in [True, False]:
            _, image = self.link([self.a, self.b], flags, reference)
            self.assertFalse(image.exists())
            imports = self.companions(names)
            if reference:
                expected = imports
            else:
                self.assertEqual(imports, expected)

    def test_lazy_ir_stays_unselected_and_full_ir_gets_empty_companions(self):
        lazy = self.obj('lazy', 'int never_selected(void){return 9;}')
        full = self.obj('full', 'int full(void){return 17;}', 'full')
        flags = ['/thinlto-index-only', '/thinlto-emit-imports-files']
        _, image = self.link([self.a, self.b, full, '/start-lib', lazy, '/end-lib'], flags)
        self.assertFalse(image.exists())
        self.companions([self.a, self.b, full])
        self.assertEqual(Path(str(full) + '.thinlto.bc').read_bytes(), b'')
        self.assertFalse(Path(str(lazy) + '.thinlto.bc').exists())
        self.assertFalse(Path(str(lazy) + '.imports').exists())

    def test_native_only_index_stage_and_import_flag_without_index(self):
        native = self.obj('native', 'int mainCRTStartup(void){return 41;}', None)
        modules = self.root / 'native-modules.txt'
        _, image = self.link([native], ['/thinlto-index-only:' + str(modules)])
        self.assertFalse(image.exists())
        self.assertFalse(modules.exists())
        for reference in [True, False]:
            _, image = self.link([self.a, self.b], ['/thinlto-emit-imports-files'], reference)
            self.assertTrue(image.is_file())

    def test_full_only_prefix_and_native_object_retention(self):
        full = self.obj('only-full', 'int mainCRTStartup(void){return 41;}', 'full')
        mapped = self.root / 'FullMapped'
        for reference in [True, False]:
            native = self.root / ('ref-native.obj' if reference else 'own-native.obj')
            _, image = self.link([full], ['/thinlto-index-only', '/thinlto-emit-imports-files',
                                         '/thinlto-prefix-replace:' + str(self.root) + ';' + str(mapped),
                                         '/lto-obj-path:' + str(native)], reference)
            self.assertFalse(image.exists())
            self.assertEqual(Path(str(mapped / full.name) + '.thinlto.bc').read_bytes(), b'')
            self.assertEqual(native.read_bytes()[:2], b'\x64\x86')

    def test_bad_mapping_and_unwritable_module_list_are_rejected(self):
        for flags in [['/thinlto-prefix-replace:bad'],
                      ['/thinlto-object-suffix-replace:a;b;c'],
                      ['/thinlto-index-only:' + str(self.root)],
                      ['/thinlto-index-only', '/lldltocache:' + str(self.a)]]:
            result, _ = self.link([self.a, self.b], flags, success=False)
            self.assertEqual(result.returncode, 1, result.stderr)


if __name__ == '__main__':
    unittest.main()
