#!/usr/bin/env python3
"""F54 worker-width invariance and frontend-specific oversized requests."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


class WorkerWidths(unittest.TestCase):
    def test_all_frontends_preserve_output_and_reject_huge_requests(self):
        with tempfile.TemporaryDirectory(prefix='bald-f54-') as directory:
            root = Path(directory)
            env = dict(os.environ, BALD_CACHE='off', BALD_RELINK_CACHE='off')
            env.pop('RAYON_NUM_THREADS', None)
            cases = [
                ('bald', 'x86_64-linux-gnu', ['-e', 'entry']),
                ('lld-link', 'x86_64-windows-msvc', ['/entry:entry', '/subsystem:console', '/nodefaultlib']),
                ('ld64.lld', 'x86_64-apple-macos', ['-arch', 'x86_64', '-platform_version', 'macos',
                                                 '14.0', '14.0', '-e', '_entry', '-no_uuid', '-static']),
                ('wasm-ld', 'wasm32-unknown-unknown', ['--no-entry', '--export=entry']),
            ]
            for name, target, flags in cases:
                with self.subTest(frontend=name):
                    linker = root / name
                    linker.symlink_to(BINARY)
                    source, obj, output = root / 'entry.c', root / 'entry.o', root / 'image'
                    source.write_text('void entry(void) {}\n')
                    assembled = subprocess.run(['clang', f'--target={target}', '-c', source, '-o', obj],
                                               capture_output=True, timeout=60)
                    self.assertEqual(assembled.returncode, 0, assembled.stderr)
                    destination = ['/out:' + str(output)] if name == 'lld-link' else ['-o', str(output)]
                    process_flags = [] if name == 'wasm-ld' else ['--no-fork']
                    expected = None
                    for count in [1, 2, 4]:
                        result = subprocess.run([linker, *process_flags, f'--threads={count}',
                                                 *flags, str(obj), *destination], env=env,
                                                capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        actual = output.read_bytes()
                        if expected is None:
                            expected = actual
                        self.assertEqual(actual, expected)
                    for count in [4097, 2**64 - 1]:
                        output.write_bytes(b'previous output')
                        result = subprocess.run([linker, *process_flags, f'--threads={count}',
                                                 *flags, str(obj), *destination], env=env,
                                                capture_output=True, timeout=60)
                        if name == 'wasm-ld':
                            # The separate Wasm parser accepts positive usize
                            # counts; its executor clamps through pool::threads.
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(output.read_bytes(), expected)
                        else:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn(b'thread', result.stderr.lower())
                            self.assertEqual(output.read_bytes(), b'previous output')


if __name__ == '__main__':
    unittest.main()
