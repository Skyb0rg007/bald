#!/usr/bin/env -S uv run --managed-python --script
"""Final Y review, including Wasm BSS and link reports."""
import re
import unittest
from script_support import load_script
from reference_lld import reference_lld

previous = load_script('test-final-y-native.py', 'final_y_native')
base = previous.base


class FinalY(previous.FinalY):
    def wasm_object(self):
        (self.root / 'wasm.c').write_text('int initialized=7; int zeros[1024]; '
                                         'int get(void) { return initialized + zeros[0]; }')
        self.run_tool(['clang', '--target=wasm32', '-fPIC', '-O1', '-c', 'wasm.c', '-o', 'wasm.o'])

    def test_final_Y26_4_pie_bss(self):
        self.wasm_object()
        (self.root / 'wasm-ld').symlink_to(base.BINARY)
        for linker in [reference_lld('wasm-ld'), self.root / 'wasm-ld']:
            self.run_tool([linker, '-pie', '--no-entry', '--export=get', '-o', 'out', 'wasm.o'])
            sections = self.run_tool(['llvm-readobj', '--sections', 'out']).stdout
            data = sections.split('Type: DATA')[1].split('}')[0]
            self.assertLess(int(re.search(r'Size: (\d+)', data)[1]), 64, str(linker))

    def test_final_Y26_4_nested_map(self):
        self.wasm_object()
        (self.root / 'wasm-ld').symlink_to(base.BINARY)
        for linker in [reference_lld('wasm-ld'), self.root / 'wasm-ld']:
            self.run_tool([linker, '--no-entry', '--export=get', '--Map=out.map', '-o', 'out', 'wasm.o'])
            text = (self.root / 'out.map').read_text()
            self.assertLess(text.index(' CODE'), text.index('wasm.o:(get)'))
            self.assertLess(text.index('wasm.o:(get)'), text.index(' DATA'))
            self.assertRegex(text, r'(?m)^\s*-\s+[0-9a-f]+\s+[0-9a-f]+\s{17}get$')
            self.assertIn('wasm.o:(.data.initialized)', text)

    def test_final_Y26_4_trace_lazy_only_before_a_reference(self):
        self.wasm_object()
        (self.root / 'caller.c').write_text('extern int get(void); int caller(void) { return get(); }')
        self.run_tool(['clang', '--target=wasm32', '-c', 'caller.c', '-o', 'caller.o'])
        self.run_tool(['llvm-ar', 'rcs', 'values.a', 'wasm.o'])
        (self.root / 'wasm-ld').symlink_to(base.BINARY)
        for inputs in [['caller.o', 'values.a'], ['values.a', 'caller.o']]:
            traces = []
            for linker in [reference_lld('wasm-ld'), self.root / 'wasm-ld']:
                result = self.run_tool([linker, '--no-entry', '--export=caller', '--trace-symbol=get',
                                       '-o', 'out', *inputs])
                traces.append([line for line in (result.stdout + result.stderr).splitlines()
                               if ' get' in line])
            self.assertEqual(sorted(traces[0]), sorted(traces[1]), str(inputs))
            self.assertEqual(sum('lazy definition' in line for line in traces[1]), int(inputs[0] == 'values.a'))


if __name__ == '__main__':
    unittest.main()
