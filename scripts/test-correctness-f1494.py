#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["wasmtime"]
# ///
"""Non-PIC wasm dynamic-library inputs: imports, startup fixups and execution."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import wasmtime
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()

class Regressions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-f1494-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'wasm-ld').symlink_to(BINARY)
        self.reference = reference_lld('wasm-ld')
        (self.root / 'side.c').write_text('int side_var=7; int side_fn(int x){return x+1;}')
        self.checked(['clang', '--target=wasm32', '-O2', '-fPIC', '-fvisibility=default', '-c', 'side.c', '-o', 'side.o'])
        self.checked([self.reference, '-shared', '--experimental-pic', 'side.o', '-o', 'side.so'])

    def tool(self, args):
        return subprocess.run(list(map(str, args)), cwd=self.root,
                              env=dict(os.environ, BALD_CACHE='0'), capture_output=True, timeout=90)

    def checked(self, args):
        result = self.tool(args)
        self.assertEqual(result.returncode, 0, f'{args}: {result.stderr.decode()}')
        return result

    def compile_main(self, pointers=False, missing=False):
        source = ('int side_fn(int); extern int side_var; ' +
                  ('int *ptr=&side_var; int run(int x){return side_fn(x)+*ptr;}' if pointers else
                   'int run(int x){return side_fn(x)+side_var;}'))
        if missing: source += 'extern int missing(int); int absent(void){return missing(1);}'
        (self.root / 'main.c').write_text(source)
        self.checked(['clang', '--target=wasm32', '-O2', '-fPIC', '-fvisibility=default', '-c', 'main.c', '-o', 'main.o'])

    def execute(self, path):
        engine = wasmtime.Engine()
        module = wasmtime.Module(engine, path.read_bytes())
        imports = {(i.module, i.name) for i in module.imports}
        self.assertIn(('env', 'side_fn'), imports)
        self.assertIn(('GOT.mem', 'side_var'), imports)
        store = wasmtime.Store(engine)
        externs = []
        for item in module.imports:
            if (item.module, item.name) == ('env', 'side_fn'):
                externs.append(wasmtime.Func(store, item.type, lambda x: x+1))
            elif (item.module, item.name) == ('GOT.mem', 'side_var'):
                externs.append(wasmtime.Global(store, item.type, 4096))
            else:
                self.fail(f'unexpected import {item.module}.{item.name}')
        instance = wasmtime.Instance(store, module, externs)
        exports = instance.exports(store)
        exports['memory'].write(store, struct.pack('<I', 7), 4096)
        if '__wasm_apply_data_relocs' in exports:
            exports['__wasm_apply_data_relocs'](store)
        exports['__wasm_call_ctors'](store)
        self.assertEqual(exports['run'](store, 5), 13)
        return imports

    def test_dynamic_main_imports_functions_data_and_initializers(self):
        for pointers in [False, True]:
            self.compile_main(pointers)
            for policy in [[], ['--unresolved-symbols=import-dynamic']]:
                imports = []
                for linker in [self.reference, self.root / 'wasm-ld']:
                    self.checked([linker, '-Bdynamic', '--no-entry', '--export=run',
                                  '--export=__wasm_call_ctors', '--export-if-defined=__wasm_apply_data_relocs', *policy, 'main.o', 'side.so', '-o', 'out.wasm'])
                    imports.append(self.execute(self.root / 'out.wasm'))
                self.assertEqual(*imports)

    def test_static_input_mode_and_unprovided_symbols_still_fail(self):
        self.compile_main(missing=True)
        for linker in [self.reference, self.root / 'wasm-ld']:
            for flags, message in [(['-Bstatic'], 'static'),
                                   (['-Bdynamic', '--export=absent'], 'missing')]:
                result = self.tool([linker, *flags, '--no-entry', '--export=run',
                                    'main.o', 'side.so', '-o', 'bad.wasm'])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr.decode())

if __name__ == '__main__':
    unittest.main()
