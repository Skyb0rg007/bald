#!/usr/bin/env python3
"""LLD version-word punctuation and static Wasm base-global regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Syntax(Audit):
    def test_F1331_lld_cpp_destructor_and_operator_patterns(self):
        source = self.root / 'cpp.cc'
        source.write_text('namespace ns { struct S { ~S(); }; S::~S(){} }\n'
                          'int operator+(ns::S const&, int){return 9;}\n')
        obj = source.with_suffix('.o')
        self.checked(['g++', '-fPIC', '-c', source, '-o', obj])
        raw = self.obj('raw', '.globl "raw~name","raw+name","raw=name"\n'
                       '"raw~name":ret\n"raw+name":ret\n"raw=name":ret\n')
        script = self.root / 'version.map'
        script.write_text('{ global: raw~*; raw+*; raw=*; extern "C++" { ns::S::~S*; operator+*; }; local: *; };')
        for reference in [True, False]:
            result, path = self.link('ld.lld', [obj, raw], ['-shared', '--version-script=' + str(script)], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            symbols = self.checked(['nm', '-DC', '--defined-only', path])
            for name in [b'ns::S::~S()', b'operator+', b'raw~name', b'raw+name', b'raw=name']:
                self.assertIn(name, symbols)
        self.compare('ld.lld', [obj, raw], ['-shared', '--version-script=' + str(script)])
        result, _ = self.link('bald', [obj, raw], ['-shared', '--version-script=' + str(script)])
        self.assertNotEqual(result.returncode, 0)

    def wasm_obj(self, name, base, mutable, ty='i32'):
        source = self.root / (name + '.s')
        source.write_text('.globaltype ' + base + ', ' + ty + ('' if mutable else ', immutable') + '\n'
                          '.globl ' + name + '\n.functype ' + name + ' () -> (' + ty + ')\n' +
                          name + ':\n.functype ' + name + ' () -> (' + ty + ')\nglobal.get ' + base + '\nend_function\n')
        obj = source.with_suffix('.o')
        self.checked(['llvm-mc-18', '-triple=wasm32', '-filetype=obj', source, '-o', obj])
        return obj

    def test_F1433_static_base_globals_allow_mixed_reference_mutability(self):
        for base in ['__memory_base', '__table_base']:
            immutable = self.wasm_obj('immutable', base, False)
            mutable = self.wasm_obj('mutable', base, True)
            for objects in [[immutable, mutable], [mutable, immutable]]:
                for reference in [True, False]:
                    result, path = self.link('wasm-ld', objects, ['--no-entry', '--export=immutable', '--export=mutable'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    code = 'const fs=require("fs");const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1]))).exports;if(e.immutable()!==e.mutable())process.exit(1);'
                    self.checked(['node', '-e', code, path])
                self.compare('wasm-ld', objects, ['--no-entry', '--export=immutable', '--export=mutable'])
                self.compare('wasm-ld', objects, ['--no-entry', '--export=immutable', '--export=mutable'])
            wrong = self.wasm_obj('wrong', base, False, 'i64')
            result, _ = self.link('wasm-ld', [immutable, wrong], ['--no-entry', '--export=immutable', '--export=wrong'])
            self.assertNotEqual(result.returncode, 0)
        stack = self.wasm_obj('stack', '__stack_pointer', False)
        result, _ = self.link('wasm-ld', [stack], ['--no-entry', '--export=stack'])
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
