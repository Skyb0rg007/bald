#!/usr/bin/env python3
"""Production-artifact witnesses for F1091-94, F1101/02/05."""
from pathlib import Path
import json
import os
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
PLUGIN = '/usr/lib/llvm-18/lib/LLVMgold.so'


class Repairs(Audit):
    def source(self, name, text, flags=(), target=None):
        path = self.root / name
        path.write_text(text)
        output = path.with_suffix('.o')
        self.checked(['clang-18', *(['--target='+target] if target else []), '-O1', '-fno-stack-protector', '-c', *flags, path, '-o', output])
        return output

    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, output = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return output

    def wasm_run(self, output, imports='{}', expression='i.exports.run()'):
        program = 'const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));const i=new WebAssembly.Instance(m,'+imports+');console.log('+expression+');'
        return self.checked(['node', '-e', program, output]).decode().strip()

    def test_f1091_shared_tls_got_global_indices(self):
        data = self.source('tls.c', '_Thread_local int t3=9;', ['-matomics', '-mbulk-memory'], 'wasm32')
        for kind in ['GOT@TLS', 'GOT']:
            obj = self.obj('got', '\t.globaltype __tls_base, i32\n\t.section .text.addr,"",@\n\t.globl addr\n\t.type addr,@function\naddr:\n\t.functype addr () -> (i32)\n\tglobal.get t3@'+kind+'\n\tend_function\n', 'wasm32', ['-matomics', '-mbulk-memory'])
            expected = None
            for reference in [True, False]:
                output = self.linked('wasm-ld', [obj, data], ['--no-entry', '--export=addr', '--export=__wasm_init_tls', '--shared-memory', '--max-memory=1048576'], reference)
                value = self.wasm_run(output, expression='(i.exports.__wasm_init_tls(60000),new Int32Array(i.exports.memory.buffer)[i.exports.addr()/4])')
                if reference: expected = value
                self.assertEqual(value, expected)

    def test_f1092_option_table_contract(self):
        obj = self.source('wasm.c', 'int _start(void){return 0;}', target='wasm32')
        rejected = [[key, value] for key, value in [('--initial-memory','131072'), ('--max-memory','262144'), ('--table-base','3'), ('--initial-heap','1024'), ('--page-size','65536'), ('--extra-features','atomics'), ('--why-extract','why.txt'), ('--thinlto-jobs','1')]]
        rejected += [['-w'], ['--no-threads'], ['-z', 'stack-size'], ['-shared', '--table-base=1'], ['-pie','--table-base=1'], ['--import-table','--export=__indirect_function_table']]
        for flags in rejected:
            for reference in [True, False]:
                with self.subTest(flags=flags, reference=reference):
                    result, _ = self.link('wasm-ld', [obj], flags, reference=reference)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
        for flags in [['-O-1'], ['--Map='], ['-Map',''], ['--why-extract='], ['--error-limit=-1']]:
            for reference in [True, False]: self.linked('wasm-ld', [obj], flags, reference)
        wide = self.source('wide.c', 'int _start(void){return 0;}', target='wasm64')
        for reference in [True,False]:
            result,_ = self.link('wasm-ld',[wide],reference=reference)
            self.assertNotEqual(result.returncode,0)
            self.linked('wasm-ld',[wide],['-mwasm64'],reference)
        for tool in [self.root/'wasm-ld', reference_lld('wasm-ld')]:
            result = self.tool([tool, obj])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'no output file specified', result.stderr)

    def test_f1093_partial_lto_preserves_static_and_pic_models(self):
        for thin in [False, True]:
            for pic in [False, True]:
                obj = self.source('partial.c', 'extern int ext; int g=5; int *p=&g; int get(void){return g+ext+*p;}', ['-flto=thin' if thin else '-flto', *(['-fPIC'] if pic else [])], 'wasm32')
                observations=[]
                for reference in [True, False]:
                    output = self.linked('wasm-ld', [obj], ['-r'], reference)
                    relocs=self.checked(['llvm-objdump-18', '-r', output]).decode()
                    observations.append(('R_WASM_MEMORY_ADDR_REL_SLEB' in relocs, '__memory_base' in relocs))
                    if not pic:
                        self.assertNotIn('R_WASM_MEMORY_ADDR_REL_SLEB', relocs)
                        self.assertIn('R_WASM_MEMORY_ADDR_LEB', relocs)
                self.assertEqual(observations[0], observations[1])

    def test_f1094_distinct_symbols_sharing_function_import(self):
        obj = self.source('aliases.c', '__attribute__((import_module("m"),import_name("x"))) int both(int);\n__attribute__((import_module("m"),import_name("x"))) int both_alias(int);\nint (*volatile fp[])(int)={both,both_alias};\nint run(void){return fp[0]==fp[1];}', target='wasm32')
        for reference in [True, False]:
            output=self.linked('wasm-ld', [obj], ['--no-entry', '--export=run', '--allow-undefined'], reference)
            self.assertEqual(self.wasm_run(output, '{m:{x:(x)=>x}}'), '0')

    def test_f1101_command_line_location_counter(self):
        obj=self.obj('dot', '.globl _start\n_start:ret\n.data\n.quad 1\n')
        for flavor in ['bald', 'ld.lld']:
            for expression in ['.', 'ALIGN(16)', '.+1', 'ABSOLUTE(.)']:
                values=[]
                for reference in [True, False]:
                    output=self.linked(flavor, [obj], ['--defsym=x='+expression], reference)
                    line=next(line for line in self.checked(['readelf','-sW',output]).decode().splitlines() if line.endswith(' x'))
                    fields=line.split(); values.append((int(fields[1],16), fields[3], fields[6]))
                if flavor=='bald': self.assertEqual(values[0], values[1], (expression, values))
                else:
                    # The built-in layouts differ in addresses. LLD evaluates
                    # dot after the last allocatable output, not at zero.
                    self.assertGreater(values[1][0], 0)
                    self.assertEqual(values[0][1], values[1][1])
                    self.assertEqual(values[0][2]=='ABS', values[1][2]=='ABS')

    def test_f1102_lto_definitions_prevent_reextraction(self):
        start=self.source('start.c', 'extern int foo(void); void _start(void){__asm__ volatile("syscall"::"a"(60L),"D"((long)foo()):"rcx","r11","memory");__builtin_unreachable();}')
        member=self.source('member.c', 'int foo(void){return 4;} int bar(void){return 5;}')
        archive=self.root/'native.a';self.checked(['ar','rcs',archive,member])
        for thin in [False, True]:
            ir=self.source('ir.c','int foo(void){return 3;}', ['-flto=thin' if thin else '-flto'])
            for lazy in [[archive], ['--start-lib',member,'--end-lib']]:
                for reference in [True, False]:
                    output=self.linked('ld.lld',[start,ir,*lazy], [] if reference else ['-plugin',PLUGIN], reference)
                    self.assertEqual(self.tool([output]).returncode, 3)

    def test_f1102_weak_winner_stays_at_ir_position(self):
        for thin in [False, True]:
            ir=self.source('weak.c','__attribute__((weak,noinline)) int foo(void){return 3;} extern int other(void); void _start(void){long x=foo()+other(); __asm__ volatile("syscall"::"a"(60L),"D"(x):"rcx","r11","memory");__builtin_unreachable();}', ['-flto=thin' if thin else '-flto'])
            native=self.source('native.c','__attribute__((weak,noinline)) int foo(void){return 4;} int other(void){return foo();}')
            for reference in [True,False]:
                output=self.linked('ld.lld',[ir,native], [] if reference else ['-plugin',PLUGIN], reference)
                self.assertEqual(self.tool([output]).returncode,6)

    def test_f1102_native_archive_selected_for_ir_keeps_constructor(self):
        member=self.source('ctor.c','__attribute__((weak)) int v=1; extern volatile int value; __attribute__((constructor)) static void ctor(void){value=7;}')
        archive=self.root/'ctor.a'; self.checked(['ar','rcs',archive,member])
        native=self.source('later.c','int v=2; volatile int value;')
        for thin in [False,True]:
            ir=self.source('main.c','extern int v; extern volatile int value; extern void (*__init_array_start[])(void),(*__init_array_end[])(void); void _start(void){for(void(**p)(void)=__init_array_start;p<__init_array_end;p++)(*p)();long x=value+v;__asm__ volatile("syscall"::"a"(60L),"D"(x):"rcx","r11","memory");__builtin_unreachable();}', ['-flto=thin' if thin else '-flto'])
            for reference in [True,False]:
                output=self.linked('ld.lld',[ir,archive,native],[] if reference else ['-plugin',PLUGIN],reference)
                self.assertEqual(self.tool([output]).returncode,9)

    def test_f1105_gnu_dso_definition_is_ironly_exported(self):
        dsoobj=self.source('dso.cc','int inl(int x){return x*3;}', ['-fPIC'])
        dso=self.linked('ld.lld',[dsoobj], ['-shared'], True, output='libd.so')
        obj=self.source('inline.cc','inline __attribute__((noinline)) int inl(int x){return x*3;} int pub(int x){return inl(x);}', ['-flto','-fPIC'])
        for flavor in ['bald','ld.lld']:
            for reference in [True, False]:
                flags=['-shared',*(['-plugin',PLUGIN] if not reference or flavor=='bald' else [])]
                output=self.linked(flavor,[obj,dso],flags,reference)
                symbols=self.checked(['nm','-D','--defined-only',output])
                self.assertEqual(b'_Z3inli' in symbols, flavor=='ld.lld', symbols)
                self.assertIn(b'_Z3pubi',symbols)


if __name__ == '__main__':
    unittest.main()
