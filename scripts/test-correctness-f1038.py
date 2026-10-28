#!/usr/bin/env python3
"""F1038: preserve old LLVMgold BB maps and refuse removed labels safely.

Requires both an LLVM <=19 installation and an LLVM >=20 installation; tests
never silently skip either compatibility side. The new LLVM's shared libraries
must be discoverable (LD_LIBRARY_PATH for an extracted Linux package).
"""
import argparse
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--old-llvm', type=Path, default=Path('/usr/lib/llvm-18'))
parser.add_argument('--new-llvm', type=Path, required=True)
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()


class BasicBlockLabels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for root, old in [(ARGS.old_llvm, True), (ARGS.new_llvm, False)]:
            version = subprocess.check_output([root / 'bin/clang', '-dumpversion'], text=True)
            major = int(version.strip().split('.')[0])
            if not ((1 <= major <= 19) if old else major >= 20):
                raise AssertionError(f'wrong LLVM compatibility side: {root}: {version}')
            if not (root / 'lib/LLVMgold.so').is_file():
                raise AssertionError(f'missing gold plugin: {root}')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-f1038-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.linker = self.root / 'ld.lld'
        self.linker.symlink_to(ARGS.bald)
        self.gnu_linker = self.root / 'bald'
        self.gnu_linker.symlink_to(ARGS.bald)
        self.source = self.root / 'f.c'
        self.source.write_text('int f(int x){return x?1:2;}\n')
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root,
                                env=self.env, capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def checked(self, command):
        result = self.run_tool(command)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result

    def object(self, llvm, mode):
        output = self.root / f'{llvm.name}-{mode}.o'
        self.checked([llvm / 'bin/clang', '-O2', f'-flto={mode}', '-c',
                      self.source, '-o', output])
        return output

    def link(self, obj, flags, plugin=None, reference=False):
        output = self.root / ('ref.so' if reference else 'own.so')
        output.unlink(missing_ok=True)
        command = [reference_lld('ld.lld') if reference else
                   (self.gnu_linker if plugin is not None else self.linker),
                   '-shared', obj, *flags, '-o', output]
        if plugin is not None:
            command += ['-plugin', plugin]
        result = self.run_tool(command)
        return result, output

    def assert_function(self, output):
        self.assertTrue(elf(output)['sections']['.text'][1])
        self.checked([sys.executable, '-c',
                      'import ctypes,sys;f=ctypes.CDLL(sys.argv[1]).f;'
                      'assert [f(x) for x in (-1,0,1)]==[1,2,1]', output])

    def assert_map(self, output):
        self.assertTrue(elf(output)['sections']['.llvm_bb_addr_map'][1])
        self.assert_function(output)

    def assert_refusal(self, result, output):
        self.assertEqual(result.returncode, 1, result.stderr.decode(errors='replace'))
        self.assertIn(b'--lto-basic-block-sections=labels', result.stderr)
        self.assertIn(b'gold plugin', result.stderr)
        self.assertFalse(output.exists())
        self.assertNotIn(b'Error loading basic block sections', result.stderr)
        self.assertNotIn(b'killed by signal', result.stderr)

    def test_old_plugin_keeps_full_and_thin_bb_address_maps(self):
        for mode in ['full', 'thin']:
            obj = self.object(ARGS.old_llvm, mode)
            for flags in [['--lto-basic-block-sections=labels'],
                          ['-plugin-opt=-basic-block-sections=labels']]:
                with self.subTest(mode=mode, flags=flags):
                    result, output = self.link(obj, flags, ARGS.old_llvm / 'lib/LLVMgold.so')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_map(output)
            result, output = self.link(obj, ['--lto-basic-block-sections=labels'], reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            # The pinned Rust LLD 23 accepts the deprecated spelling but its
            # backend currently omits the map; LLVM18 gold's preserved map
            # above is checked independently, rather than trusting the oracle.
            self.assert_function(output)

    def test_new_plugin_refuses_labels_instead_of_crashing(self):
        for mode in ['full', 'thin']:
            obj = self.object(ARGS.new_llvm, mode)
            for flags in [['--lto-basic-block-sections=labels'],
                          ['-plugin-opt=-basic-block-sections=labels'],
                          ['-plugin-opt=--basic-block-sections=labels'],
                          ['-plugin-opt=-basic-block-sections', '-plugin-opt=labels']]:
                with self.subTest(mode=mode, flags=flags):
                    self.assert_refusal(*self.link(obj, flags, ARGS.new_llvm / 'lib/LLVMgold.so'))
            result, output = self.link(obj, ['--lto-basic-block-sections=labels'], reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_function(output)

    def test_ld_lld_discovers_old_and_new_plugins_from_the_compiler(self):
        for llvm, supported in [(ARGS.old_llvm, True), (ARGS.new_llvm, False)]:
            # An extracted distro clang can report /lib/LLVMgold.so from the
            # host. Model the compiler's normal matching-artifact response,
            # then require verbose discovery to name that exact plugin.
            directory = self.root / f'discovery-{llvm.name}'
            directory.mkdir()
            compiler = directory / 'clang'
            plugin = llvm / 'lib/LLVMgold.so'
            compiler.write_text('#!/bin/sh\nif [ "$1" = "-print-file-name=LLVMgold.so" ]; then\n'
                                f' printf "%s\\n" {shlex.quote(str(plugin))}\nelse\n'
                                f' exec {shlex.quote(str(llvm / "bin/clang"))} "$@"\nfi\n')
            compiler.chmod(0o755)
            self.env['PATH'] = str(directory) + os.pathsep + os.environ.get('PATH', '')
            for mode in ['full', 'thin']:
                result, output = self.link(self.object(llvm, mode),
                                           ['--verbose', '--lto-basic-block-sections=labels'])
                self.assertIn(str(plugin).encode(), result.stderr)
                if supported:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_map(output)
                else:
                    self.assert_refusal(result, output)

    def test_last_value_wins_and_unrelated_codegen_options_still_work(self):
        obj = self.object(ARGS.new_llvm, 'full')
        for flags in [['--lto-basic-block-sections=all'],
                      ['--lto-basic-block-sections=none'],
                      ['--lto-basic-block-sections=labels', '--lto-basic-block-sections=none'],
                      ['-plugin-opt=-basic-block-sections=labels',
                       '-plugin-opt=--basic-block-sections', '-plugin-opt=all']]:
            with self.subTest(flags=flags):
                result, output = self.link(obj, flags, ARGS.new_llvm / 'lib/LLVMgold.so')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_function(output)
                self.assertNotIn('.llvm_bb_addr_map', elf(output)['sections'])

    def test_actual_loaded_version_wins_over_misleading_plugin_path(self):
        for llvm, misleading_major, supported in [(ARGS.old_llvm, 23, True),
                                                  (ARGS.new_llvm, 18, False)]:
            parent = self.root / f'llvm-{misleading_major}' / 'lib'
            parent.mkdir(parents=True)
            plugin = parent / 'LLVMgold.so'
            plugin.symlink_to(llvm / 'lib/LLVMgold.so')
            result, output = self.link(self.object(llvm, 'full'),
                                       ['--lto-basic-block-sections=labels'], plugin)
            if supported:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_map(output)
            else:
                self.assert_refusal(result, output)

    def test_unknown_custom_plugin_refuses_before_onload(self):
        source = self.root / 'plugin.c'
        obj = self.object(ARGS.old_llvm, 'full')
        for unversioned_llvm in [False, True]:
            source.write_text('int onload(void *tv){__builtin_trap();}\n' +
                              ('void *LLVMGetGlobalContext(void){return 0;}\n'
                               if unversioned_llvm else ''))
            plugin = self.root / f'unknown-{unversioned_llvm}.so'
            self.checked(['cc', '-shared', '-fPIC', source, '-o', plugin])
            result, output = self.link(obj, ['--lto-basic-block-sections=labels'], plugin)
            self.assert_refusal(result, output)
            self.assertIn(b'cannot safely', result.stderr)

    def test_native_link_ignores_lto_labels_without_loading_a_plugin(self):
        obj = self.root / 'native.o'
        self.checked([ARGS.new_llvm / 'bin/clang', '-O2', '-c', self.source, '-o', obj])
        for reference in [True, False]:
            result, output = self.link(obj, ['--lto-basic-block-sections=labels'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('.llvm_bb_addr_map', elf(output)['sections'])
            self.assert_function(output)

    def test_new_spelling_has_an_explicit_plugin_capability_diagnostic(self):
        obj = self.object(ARGS.new_llvm, 'full')
        result, output = self.link(obj, ['--lto-basic-block-address-map'],
                                   ARGS.new_llvm / 'lib/LLVMgold.so')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'no basic-block address-map option', result.stderr)
        self.assertFalse(output.exists())
        result, output = self.link(obj, ['--lto-basic-block-address-map'], reference=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_function(output)


if __name__ == '__main__':
    unittest.main()
