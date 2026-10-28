#!/usr/bin/env python3
"""Reference and runtime witnesses for the next fifty's eight Wasm findings."""
import json
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit


class Repairs(Audit):
    def source(self, name, source, flags=(), target='wasm32'):
        path = self.root / (name + '.c')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.checked(['clang-18', '--target='+target, '-O1', '-c', *flags, path, '-o', obj])
        return obj

    def linked(self, objects, flags=(), reference=False):
        result, output = self.link('wasm-ld', objects, ['--no-entry', *flags], reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return output

    def inspect(self, output, expression):
        program = 'const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));console.log(JSON.stringify('+expression+'));'
        return json.loads(self.checked(['node', '-e', program, output]))

    def test_f1135_tls_map_offsets(self):
        obj = self.source('tls', '_Thread_local int t1=5; _Thread_local int tz; int run(void){return t1+tz;}', ['-matomics','-mbulk-memory'])
        for shared in [False, True]:
            rows=[]
            for reference in [True, False]:
                mapfile=self.root/'link.map'
                self.linked([obj], ['--export=run','--export=t1','--export=tz','-Map='+str(mapfile), *(['--shared-memory','--max-memory=1048576'] if shared else [])],reference)
                symbols={m[2]:int(m[1],16) for line in mapfile.read_text().splitlines() if (m:=re.match(r'\s*([0-9a-fA-F]+)\s+.*\s(t1|tz)$',line))}
                self.assertEqual(set(symbols), {'t1','tz'})
                rows.append(symbols)
            self.assertEqual(*rows)
            self.assertEqual(rows[0]['t1'],0)

    def test_f1136_wasm64_table32_validates(self):
        obj=self.source('wide','int f(int x){return x+1;} int (*volatile p)(int)=f; int run(void){return p(41);}',target='wasm64')
        output=self.linked([obj],['-mwasm64','--export=run'])
        # V8's memory64 validator checks call_indirect's table index type.
        program='const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));console.log(new WebAssembly.Instance(m,{}).exports.run());'
        available=self.tool(['node','--v8-options']).stdout
        flags=['--experimental-wasm-memory64'] if b'--experimental-wasm-memory64' in available else []
        result=self.tool(['node',*flags,'-e',program,output])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.strip(),b'42')

    def test_f1137_tls_dwarf_once(self):
        for target in ['wasm32','wasm64']:
            obj=self.source('debug','_Thread_local int tpad[5]; _Thread_local int tv=42; int run(void){return tv+tpad[1];}', ['-g','-O0','-matomics','-mbulk-memory'],target)
            rows=[]
            for reference in [True,False]:
                output=self.linked([obj],['--export=run','--shared-memory','--max-memory=1048576', *(['-mwasm64'] if target=='wasm64' else [])],reference)
                dwarf=self.checked(['llvm-dwarfdump-18','--debug-info',output]).decode()
                rows.append(re.findall(r'DW_OP_addr (0x[0-9a-f]+)',dwarf))
                self.assertTrue(rows[-1],dwarf)
                self.assertTrue(all(int(v,16)<0x100 for v in rows[-1]),rows[-1])
            self.assertEqual(*rows)

    def test_f1149_user_defined_base_data(self):
        for name in ['__memory_base','__table_base']:
            obj=self.source('base',f'char {name}[4]={{7}}; int run(void){{return {name}[0];}}')
            for reference in [True,False]:
                output=self.linked([obj],['--export=run','--export-all'],reference)
                self.assertEqual(self.inspect(output,'new WebAssembly.Instance(m,{}).exports.run()'),7)

    def wrapped(self, extra='', flags=()):
        original=self.source('original',extra+'\n__attribute__((export_name("api_alias"),noinline)) int api(int x){return x+1;} int run(void){return api(3);}',flags)
        wrapper=self.source('wrapper','int __real_api(int); int __wrap_api(int x){return __real_api(x)*2;}',flags)
        return [original,wrapper]

    def test_f1150_wrapped_object_exports_keep_original(self):
        objects=self.wrapped()
        for all_exports in [False,True]:
            for reference in [True,False]:
                output=self.linked(objects,['--wrap=api','--export=run', *(['--export-all'] if all_exports else [])],reference)
                self.assertEqual(self.inspect(output,'(()=>{const e=new WebAssembly.Instance(m,{}).exports;return [e.api_alias(3),e.run()]})()'),[4,8])

        # --export-all also exposes the original when no export_name exists.
        objects[0]=self.source('plain_original','int api(int x){return x+1;} int run(void){return api(3);}')
        for reference in [True,False]:
            output=self.linked(objects,['--wrap=api','--export-all'],reference)
            self.assertEqual(self.inspect(output,'(()=>{const e=new WebAssembly.Instance(m,{}).exports;return [e.api(3),e.__wrap_api(3)]})()'),[4,8])

    def test_f1151_command_wrapper_export_order(self):
        obj=self.source('dtors','const int table[4]={1,2,3,4}; __attribute__((destructor)) void d1(void){} int run(int i){return table[i];}')
        rows=[]
        for reference in [True,False]:
            output=self.linked([obj],['--allow-undefined','--export=run','--export=table','--export-table'],reference)
            rows.append(self.inspect(output,'WebAssembly.Module.exports(m).map(e=>e.name)'))
        self.assertEqual(*rows)
        self.assertLess(rows[0].index('table'),rows[0].index('run'))

    def test_f1152_pic_wrap_interface_names(self):
        source='int api(int); int __real_api(int); int __wrap_api(int x){return __real_api(x)*2;} int run(int x){return api(x);} int (*take(void))(int){return __real_api;}'
        for weak in [False,True]:
            obj=self.source('side',source+ ('__attribute__((weak)) int api(int x){return x+1;}' if weak else ''),['-fPIC','-fvisibility=default'])
            rows=[]
            for reference in [True,False]:
                output=self.linked([obj],['--shared','--wrap=api','--unresolved-symbols=import-dynamic','--export=run','--export=take'],reference)
                rows.append(self.inspect(output,'({imports:WebAssembly.Module.imports(m).map(e=>e.module+"."+e.name).sort(),exports:WebAssembly.Module.exports(m).map(e=>e.name).sort()})'))
                self.assertNotIn('__real_api',json.dumps(rows[-1]))
                self.assertIn('GOT.func.api',rows[-1]['imports'])
            self.assertEqual(*rows)

    def test_f1153_wrap_stub_and_allowlist_original_name(self):
        obj=self.source('stubuser','int api(int);int __real_api(int); int __wrap_api(int x){return __real_api(x)+1;} int run(int x){return api(x);}')
        stub=self.root/'stub.so';stub.write_text('#STUB\napi\n')
        allow=self.root/'allow';allow.write_text('api\n')
        for inputs,flags in [([obj,stub],[]),([obj],['--allow-undefined-file='+str(allow)])]:
            for reference in [True,False]:
                output=self.linked(inputs,['--wrap=api','--export=run',*flags],reference)
                self.assertEqual(self.inspect(output,'new WebAssembly.Instance(m,{env:{api:x=>x+10}}).exports.run(3)'),14)
        dependency=self.source('dependency','int dep_fn(void){return 9;}')
        archive=self.root/'dependency.a';self.checked(['ar','rcs',archive,dependency])
        stub.write_text('#STUB\napi: dep_fn\n')
        for reference in [True,False]:
            output=self.linked([obj,stub,archive],['--wrap=api','--export=run'],reference)
            self.assertEqual(self.inspect(output,'new WebAssembly.Instance(m,{env:{api:x=>x+10}}).exports.dep_fn()'),9)
        allow.write_text('__real_api\n')
        for reference in [True,False]:
            result,_=self.link('wasm-ld',[obj],['--no-entry','--export=run','--wrap=api','--allow-undefined-file='+str(allow)],reference=reference)
            self.assertNotEqual(result.returncode,0)


if __name__=='__main__':
    Repairs.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
