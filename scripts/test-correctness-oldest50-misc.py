#!/usr/bin/env python3
"""Oldest-fifty Wasm and diagnostic fixes, checked against pinned linkers."""
from pathlib import Path
import os
import re
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Miscellaneous(Audit):
    def wasm_object(self, name, source, flags=()):
        path = self.root / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        self.checked(['clang', '--target=wasm32-unknown-unknown', '-O2',
                      *flags, '-c', path, '-o', output])
        return output

    def map_symbols(self, path):
        return [line.split()[-1] for line in path.read_text().splitlines() if line.split()]

    def wasm_run(self, path):
        return int(self.checked(['node', '-e',
            "const fs=require('fs');const m=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])));process.stdout.write(String(m.exports._start()));",
            path]))

    def test_f1054_undefined_data_has_no_map_storage_in_final_or_partial_links(self):
        obj = self.wasm_object('weak', '__attribute__((weak)) extern int wd; int g=3; '
                               'int _start(void){return g+(&wd ? wd:1);}')
        for partial in [False, True]:
            flags = ['-r'] if partial else ['--no-entry', '--export=_start']
            for reference in [True, False]:
                mapping = self.root / ('reference.map' if reference else 'candidate.map')
                options = [*flags, '-Map=' + str(mapping)]
                if reference:
                    process, output = self.link('wasm-ld', [obj], options, reference=True,
                                                output='reference.wasm')
                    self.assertEqual(process.returncode, 0, process.stderr)
                else:
                    output, _ = self.compare('wasm-ld', [obj], options)
                names = self.map_symbols(mapping)
                self.assertNotIn('wd', names)
                self.assertNotIn('.bss', names)
                self.assertIn('g', names)
                if not partial:
                    self.assertEqual(self.wasm_run(output), 4)

    def test_f1054_only_defining_objects_own_data_rows_including_zero_fill(self):
        user = self.wasm_object('user', '__attribute__((weak)) extern int wd; int g=3; '
                                'int _start(void){return g+(&wd ? wd:1);}')
        for zero in [False, True]:
            provider = self.wasm_object('provider', 'int wd;' if zero else 'int wd=7;')
            for reference in [True, False]:
                mapping = self.root / ('reference.map' if reference else 'candidate.map')
                options = ['--no-entry', '--export=_start', '-Map=' + str(mapping)]
                process, output = self.link('wasm-ld', [user, provider], options,
                                            reference=reference, output='reference.wasm' if reference else 'out')
                self.assertEqual(process.returncode, 0, process.stderr)
                self.assertEqual(self.map_symbols(mapping).count('wd'), 1)
                self.assertEqual(self.wasm_run(output), 3 if zero else 10)

    def test_f1055_legacy_table_import_requires_reserved_name_before_link_or_patch(self):
        obj = self.wasm_object('table', 'int f(int x){return x;} int (*p)(int)=f; '
                               'int _start(void){return p(1);}', ['-mno-reference-types'])
        original = obj.read_bytes()
        self.assertIn(b'__indirect_function_table', original)
        bad = original.replace(b'__indirect_function_table', b'__indirect_function_tablX')
        for partial in [False, True]:
            flags = ['-r'] if partial else ['--no-entry', '--export=_start']
            for reference in [True, False]:
                obj.write_bytes(original)
                good, image = self.link('wasm-ld', [obj], flags, reference=reference,
                                         output='reference.wasm' if reference else 'out', warm=not reference)
                self.assertEqual(good.returncode, 0, good.stderr)
                if not partial:
                    self.assertEqual(self.wasm_run(image), 1)
                obj.write_bytes(bad)
                result, _ = self.link('wasm-ld', [obj], flags, reference=reference,
                                       output='bad.wasm', warm=not reference)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b'table import __indirect_function_tablX is missing a symbol table entry', result.stderr)
                self.assertNotIn(b'panicked', result.stderr)
                obj.write_bytes(original)
                if not reference:
                    self.compare('wasm-ld', [obj], flags)

    def test_f1066_wasm_undefined_diagnostics_use_llvm_names(self):
        for name, readable in [('_ZTVN4llvm4PassE', 'vtable for llvm::Pass'),
                               ('_ZN4llvm15AnalysisManagerINS_6ModuleEJEE3fooEv',
                                'llvm::AnalysisManager<llvm::Module>::foo()')]:
            obj = self.wasm_object('names', 'extern int value __asm__("' + name + '"); '
                                    'int _start(void){return value;}')
            for demangle in [True, False]:
                flags = ['--no-entry', '--export=_start',
                         '--demangle' if demangle else '--no-demangle']
                for reference in [True, False]:
                    result, _ = self.link('wasm-ld', [obj], flags, reference=reference)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn((readable if demangle else name).encode(), result.stderr)


if __name__ == '__main__':
    unittest.main()
