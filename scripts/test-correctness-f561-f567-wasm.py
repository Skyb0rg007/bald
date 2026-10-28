#!/usr/bin/env python3
"""Pinned wasm-ld differentials for frozen F561–F567."""
import json
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

class Wasm(Audit):
    def cc(self,name,text,target='wasm32'):
        path=self.root/(name+'.c');path.write_text(text)
        out=path.with_suffix('.o')
        self.checked(['clang-18','--target='+target,'-O1','-c',path,'-o',out])
        return out

    def asm(self,name,text):
        path=self.root/(name+'.s');path.write_text(text)
        out=path.with_suffix('.o')
        self.checked(['llvm-mc-18','-triple=wasm32','-mattr=+reference-types,+exception-handling','-filetype=obj',path,'-o',out])
        return out

    def both(self,objects,flags=(),success=True):
        for reference in [False,True]:
            result,out=self.link('wasm-ld',objects,flags,reference=reference)
            self.assertEqual(result.returncode==0,success,result.stderr.decode(errors='replace'))
            self.assertNotIn(b'panicked at',result.stderr)
            yield out,result

    def node(self,out,expression,imports='{}'):
        return json.loads(self.checked(['node','-e','const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));const e=new WebAssembly.Instance(m,'+imports+').exports;console.log(JSON.stringify('+expression+'));',out]))

    def custom(self,out,name):
        return bytes(self.node(out,'Array.from(new Uint8Array(WebAssembly.Module.customSections(m,'+json.dumps(name)+')[0]))'))

    def test_f561_synthetic_entry_is_planned_or_rejected(self):
        obj=self.cc('entry','void _start(void){}')
        for entry in ['__stack_pointer','__wasm_call_ctors']:
            for out,_ in self.both([obj],['-e',entry]):
                self.assertIn(entry,self.node(out,'Object.keys(e)'))
                self.assertEqual(self.node(out,'typeof e['+json.dumps(entry)+']'),'object' if entry=='__stack_pointer' else 'function')
        for entry in ['__memory_base','__table_base','__tls_base','__heap_base','__heap_end','__data_end','__dso_handle','__indirect_function_table']:
            for _,result in self.both([obj],['-e',entry],success=False):
                self.assertIn(b'entry symbol not defined',result.stderr)
        real=self.asm('real','.globaltype __memory_base, i32, immutable\n.globl __memory_base\n__memory_base:\n')
        for out,_ in self.both([real],['-e','__memory_base']):
            self.assertIn('__memory_base',self.node(out,'Object.keys(e)'))

    def test_f563_no_gc_globals_and_custom_references(self):
        obj=self.asm('globals','.globaltype g1, i32\n.globl g1\ng1:\n.globaltype g3, i64, immutable\ng3:\n.globl _start\n.functype _start () -> ()\n_start:\n.functype _start () -> ()\nend_function\n.section .custom_section.cs,"",@\n.int32 g1\n.int32 g3\n')
        for flags in [['--no-gc-sections'],['--no-gc-sections','--emit-relocs'],['--no-gc-sections','-s']]:
            for out,_ in self.both([obj],flags):
                self.assertEqual(self.custom(out,'cs'),struct.pack('<II',1,2))
        for out,_ in self.both([obj],[]):
            self.assertEqual(self.custom(out,'cs'),struct.pack('<II',0,0))
        missing=self.asm('missing','.functype ext () -> ()\n.globaltype extg, i32, immutable\n.globl _start\n.functype _start () -> ()\n_start:\n.functype _start () -> ()\nend_function\n.section .custom_section.cs,"",@\n.int32 ext@FUNCINDEX\n.int32 extg\n')
        for _,result in self.both([missing],['--no-gc-sections'],success=False):
            self.assertIn(b'undefined symbol',result.stderr)
        for out,_ in self.both([missing],['--no-gc-sections','--allow-undefined']):
            self.assertEqual(self.node(out,'WebAssembly.Module.imports(m).map(x=>x.name)',imports='{env:{ext:()=>{},extg:0}}'),['ext','extg'])

    def test_f564_implicit_destructor_is_kept_without_export(self):
        caller=self.cc('caller','int n;int foo(int x){return x*2;}int get(void){return n;}')
        dtor=self.cc('dtor','extern int n;void __wasm_call_dtors(void){n++;}')
        archive=self.root/'dtors.a';self.checked(['llvm-ar-18','rcs',archive,dtor])
        for inputs in [[caller,dtor],[caller,archive]]:
            for out,_ in self.both(inputs,['--no-entry','--export=foo','--export=get']):
                self.assertNotIn('__wasm_call_dtors',self.node(out,'Object.keys(e)'))
                self.assertEqual(self.node(out,'(e.foo(6),e.foo(1),e.get())'),2)
        for out,_ in self.both([caller,archive],['--no-entry','--export=foo','--export=__wasm_call_dtors']):
            self.assertIn('__wasm_call_dtors',self.node(out,'Object.keys(e)'))

    def test_f565_option_acceptance_matches_pinned_driver(self):
        obj=self.cc('options','void _start(void){}')
        for flags in [['-w'],['--no-threads'],['-z','stack-size'],['-shared','--table-base=1'],['-pie','--table-base=1'],['--import-table','--export=__indirect_function_table']]:
            list(self.both([obj],flags,success=False))
        for flags in [['--error-limit=-1'],['-O-1'],['--Map='],['-Map',''],['--why-extract='],['--threads=1']]:
            for out,_ in self.both([obj],flags):
                self.assertIn('_start',self.node(out,'Object.keys(e)'))
        list(self.both([obj],['-pie','--table-base=0']))
        wide=self.cc('wide','void _start(void){}','wasm64')
        list(self.both([wide],success=False))
        list(self.both([wide],['-mwasm64']))
        for binary in [self.root/'wasm-ld',reference_lld('wasm-ld')]:
            result=self.tool([binary,obj]);self.assertNotEqual(result.returncode,0)
            self.assertIn(b'no output file specified',result.stderr)

    def test_f567_weak_stub_has_local_metadata_identity(self):
        obj=self.cc('weak','__attribute__((weak)) extern int wkf(int);int main(int x){return wkf(x);}void *address(void){return (void*)wkf;}')
        for out,_ in self.both([obj],['-e','main','--export=address','--emit-relocs']):
            table=self.checked(['llvm-objdump-18','-t','-r',out]).decode()
            self.assertIn('undefined_weak:wkf',table)
            self.assertNotRegex(table,r'\bw\s+F\s+CODE\s+wkf')
            self.assertRegex(table,r'l\s+F\s+CODE\s+\.hidden\s+undefined_weak:wkf')
            self.assertIn('R_WASM_FUNCTION_INDEX_LEB undefined_weak:wkf',table)
        provider=self.cc('provider','int wkf(int x){return x+7;}')
        for out,_ in self.both([obj,provider],['-e','main','--export=address','--emit-relocs']):
            table=self.checked(['llvm-objdump-18','-t','-r',out]).decode()
            self.assertNotIn('undefined_weak:wkf',table)
            self.assertIn('wkf',table)
            self.assertEqual(self.node(out,'e.main(2)'),9)

if __name__=='__main__':
    Wasm.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
