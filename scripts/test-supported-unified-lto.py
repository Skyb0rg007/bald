#!/usr/bin/env python3
"""Unified full/Thin LTO through the matching LLVMgold backend (LLVM20+)."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--llvm', type=Path, required=True)
parser.add_argument('--old-llvm', type=Path)
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


class UnifiedLto(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-unified-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for flavor in ['bald', 'ld.lld']:
            (self.root / flavor).symlink_to(ARGS.bald.resolve())
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        (self.root / 'a.c').write_text('extern int g(int);int f(int x){return g(x)+1;}\n')
        (self.root / 'b.c').write_text('int g(int x){return 2*x;}\n')
        compiler = self.root / 'compiler'
        compiler.mkdir()
        clang = compiler / 'clang'
        clang.write_text('#!/bin/sh\nif [ "$1" = "-print-file-name=LLVMgold.so" ]; then\n'
                         f' printf "%s\\n" {shlex.quote(str(ARGS.llvm / "lib/LLVMgold.so"))}\n'
                         f'else exec {shlex.quote(str(ARGS.llvm / "bin/clang"))} "$@"; fi\n')
        clang.chmod(0o755)
        self.env['PATH'] = str(compiler) + os.pathsep + os.environ.get('PATH', '')

    def tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def checked(self, command):
        result = self.tool(command)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result

    def objects(self, llvm, mode):
        result = []
        for name in ['a', 'b']:
            output = self.root / f'{name}-{llvm.name}-{mode}.o'
            self.checked([llvm / 'bin/clang', '-O2', '-fPIC', f'-flto={mode}', '-funified-lto',
                          '-c', self.root / f'{name}.c', '-o', output])
            result.append(output)
        return result

    def assert_function(self, image):
        self.checked([sys.executable, '-c',
                      'import ctypes,sys;f=ctypes.CDLL(sys.argv[1]).f;'
                      'assert [f(x) for x in (-1,0,20)]==[-1,1,41]', image])

    def test_full_and_thin_modes_with_both_unified_input_spellings(self):
        for input_mode in ['full', 'thin']:
            objects = self.objects(ARGS.llvm, input_mode)
            for mode in ['full', 'thin']:
                image = self.root / f'{input_mode}-{mode}.so'
                self.checked([self.root / 'ld.lld', '-shared', *objects,
                              f'--lto={mode}', '-o', image])
                self.assert_function(image)
                self.checked([reference_lld('ld.lld'), '-shared', *objects,
                              f'--lto={mode}', '-o', image])
                self.assert_function(image)

    def test_final_mode_controls_backend_task_count(self):
        objects = self.objects(ARGS.llvm, 'full')
        for first, final in [('full', 'thin'), ('thin', 'full')]:
            path = self.root / f'objects-{final}'
            image = self.root / f'last-{final}.so'
            self.checked([self.root / 'ld.lld', '-shared', *objects,
                          f'--lto={first}', f'--lto={final}',
                          f'--lto-obj-path={path}', '-o', image])
            self.assert_function(image)
            generated = [p for p in self.root.glob(path.name + '*') if p.is_file()]
            self.assertEqual(len(generated), 1 if final == 'full' else 3)
            self.assertTrue(all(p.read_bytes()[:4] == b'\x7fELF' for p in generated))

    def test_explicit_plugin_and_plain_native_links(self):
        objects = self.objects(ARGS.llvm, 'thin')
        image = self.root / 'explicit.so'
        self.checked([self.root / 'bald', '-shared', *objects, '--lto=thin',
                      '-plugin', ARGS.llvm / 'lib/LLVMgold.so', '-o', image])
        self.assert_function(image)
        native = self.root / 'native.o'
        self.checked([ARGS.llvm / 'bin/clang', '-O2', '-c', self.root / 'b.c', '-o', native])
        self.checked([self.root / 'ld.lld', '-shared', native, '--lto=full', '-o', image])
        self.checked([self.root / 'ld.lld', '-shared', native, '--lto=thin', '-o', image])

    def test_invalid_mode_is_rejected_without_ir(self):
        result = self.tool([self.root / 'ld.lld', '--lto=invalid'])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'unknown LTO mode', result.stderr)

    def test_older_producer_selects_a_capable_backend(self):
        if ARGS.old_llvm is None:
            self.skipTest('--old-llvm needed for the explicit older-producer control')
        objects = self.objects(ARGS.old_llvm, 'thin')
        major = self.checked([ARGS.llvm / 'bin/clang', '-dumpversion']).stdout.decode().split('.')[0]
        (self.root / 'compiler' / f'clang-{major}').symlink_to(ARGS.llvm / 'bin/clang')
        clang = self.root / 'compiler' / 'clang'
        clang.write_text('#!/bin/sh\nif [ "$1" = "-print-file-name=LLVMgold.so" ]; then\n'
                         f' printf "%s\\n" {shlex.quote(str(ARGS.old_llvm / "lib/LLVMgold.so"))}\n'
                         f'else exec {shlex.quote(str(ARGS.old_llvm / "bin/clang"))} "$@"; fi\n')
        image = self.root / 'older.so'
        result = self.checked([self.root / 'ld.lld', '-shared', *objects,
                               '--lto=thin', '--verbose', '-o', image])
        self.assertIn(str(ARGS.llvm / 'lib/LLVMgold.so').encode(), result.stderr)
        self.assert_function(image)
        result = self.tool([self.root / 'bald', '-shared', *objects, '--lto=thin',
                            '-plugin', ARGS.old_llvm / 'lib/LLVMgold.so', '-o', image])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'--lto requires LLVM 20 or newer', result.stderr)


if __name__ == '__main__':
    unittest.main()
