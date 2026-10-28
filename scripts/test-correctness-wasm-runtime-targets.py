#!/usr/bin/env python3
"""F513: older LLVM runtime queries obey the Wasm target ABI."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()

class Targets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-wasm-runtime-targets-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, args):
        return subprocess.run(list(map(str, args)), cwd=self.root, env=self.env, capture_output=True, timeout=90)

    def ir(self, name, source, triple, thin):
        path = self.root / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        result = self.run_tool(['clang-18', '-target', triple, '-O2', '-fno-builtin', '-flto=thin' if thin else '-flto', '-c', path, '-o', output])
        self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def test_target_runtime_providers_only(self):
        for bits in [32, 64]:
            for os_ in ['unknown', 'emscripten', 'wasi']:
                triple = f'wasm{bits}-unknown-{os_}'
                for thin in [False, True]:
                    entry = self.ir('entry', 'int entry(void){return 42;} int marker(void){return 1;}', triple, thin)
                    for name in ['__gnu_f2h_ieee', '__gnu_h2f_ieee', '__divti3', 'memset', '__small_printf']:
                        with self.subTest(triple=triple, thin=thin, name=name):
                            member = self.ir('provider', f'void {name}(void){{}} int marker(void){{return 2;}}', triple, thin)
                            archive = self.root / 'provider.a'
                            archive.unlink(missing_ok=True)
                            ar = self.run_tool(['llvm-ar-18', 'rcs', archive, member])
                            self.assertEqual(ar.returncode, 0, ar.stderr)
                            runtime = name in ['__divti3', 'memset'] or (name == '__small_printf' and os_ == 'emscripten')
                            for reference in [True, False]:
                                tool = reference_lld('wasm-ld') if reference else BINARY
                                result = self.run_tool([tool, f'-mwasm{bits}', '--no-entry', '--export=entry', '--trace', *([] if reference else ['--lto-library=/usr/lib/llvm-18/lib/libLTO.so']), entry, archive, '-o', self.root / 'out.wasm'])
                                self.assertEqual(result.returncode == 0, not runtime, (reference, result.stdout, result.stderr))
                                if runtime:
                                    self.assertIn(b'marker', result.stderr)
                                else:
                                    self.assertNotIn(b'provider.a(', result.stdout)

if __name__ == '__main__':
    unittest.main()
