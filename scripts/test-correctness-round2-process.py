#!/usr/bin/env python3
"""F915/F921/F927–F930: process dispatch and filesystem side effects."""
import os
from pathlib import Path
import subprocess
import sys
import unittest

from correctness_completion_support import Audit
from reference_lld import reference_lld


class Process(Audit):
    def test_f915_chroot_root_script_and_missing_absolute_input(self):
        obj = self.obj('input', '.globl _start\n_start: ret\n')
        root = self.root / 'chroot'
        root.mkdir()
        (root / 'input.o').write_bytes(obj.read_bytes())
        (root / 'scr').write_text('INPUT(/input.o)\n')
        for reference in [True, False]:
            linker = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
            result = self.tool([linker, '--chroot', root, '/scr', '-o', 'relative-out'])
            self.assertEqual(result.returncode, 0, result.stderr)
        result, _ = self.link('ld.lld', ['/bald_missing_absolute_input'])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b'unknown option', result.stderr)

    def test_f921_missing_output_parent_is_never_created(self):
        obj = self.obj('input', '.globl _start\n_start: ret\n')
        for flavor in ['bald', 'ld.lld']:
            for cache in [None, 'off', str(self.root / 'cache')]:
                output = self.root / ('missing-' + flavor) / 'absent' / 'out'
                env = dict(os.environ)
                env.pop('BALD_CACHE', None)
                if cache is not None:
                    env['BALD_CACHE'] = cache
                result = subprocess.run([self.root / flavor, '--incremental', obj, '-o', output], cwd=self.root,
                                        env=env, capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertFalse(output.parent.parent.exists())

    def test_f927_run_preserves_linker_personality_and_cross_target(self):
        result = self.checked([self.binary, '-run', 'ld.lld', '--version'])
        self.assertIn(b'LLD 23', result)
        data = self.root / 'data.bin'
        data.write_bytes(b'abc')
        for command, machine in [('aarch64-linux-gnu-ld', 183), ('riscv64-linux-gnu-ld', 243)]:
            output = self.root / 'cross.o'
            self.checked([self.binary, '-run', command, '-r', '-b', 'binary', data, '-o', output])
            self.assertEqual(int.from_bytes(output.read_bytes()[18:20], 'little'), machine)

    def test_f928_preload_directory_with_separators_is_not_silently_used(self):
        for name in ['runtime space', 'runtime:colon']:
            directory = self.root / name
            directory.mkdir(mode=0o700)
            result = subprocess.run([self.binary, '-run', 'sh', '-c', 'ld --version'], cwd=self.root,
                env=dict(os.environ, XDG_RUNTIME_DIR=str(directory)), capture_output=True, timeout=30)
            if result.returncode == 0:
                self.assertIn(b'bald', result.stdout)
            self.assertNotIn(b'cannot be preloaded', result.stderr)

    def test_f929_run_never_expands_child_response_arguments(self):
        (self.root / 'self').write_text('@self')
        os.mkfifo(self.root / 'fifo')
        for argument in ['@self', '@fifo', '@/dev/zero']:
            result = self.checked([self.binary, '-run', 'printf', '%s', argument])
            self.assertEqual(result, argument.encode())

    def test_f930_triple_bin_directory_selects_default_machine(self):
        data = self.root / 'data.bin'
        data.write_bytes(b'abc')
        for triple, machine in [('aarch64-linux-gnu', 183), ('riscv64-linux-gnu', 243)]:
            directory = self.root / triple / 'bin'
            directory.mkdir(parents=True)
            (directory / 'ld').symlink_to(self.binary)
            for args in [[directory / 'ld'], [self.binary, '-run', directory / 'ld']]:
                output = self.root / 'cross.o'
                self.checked([*args, '-r', '-b', 'binary', data, '-o', output])
                self.assertEqual(int.from_bytes(output.read_bytes()[18:20], 'little'), machine)


if __name__ == '__main__':
    Process.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
