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

    def test_f562_map_distinguishes_globals_aliases_and_internal_code(self):
        obj=self.asm('map','.tabletype mytab, externref\n.globl mytab\nmytab:\n.tagtype mytag i32\n.globl mytag\nmytag:\n.globaltype myglob, i32\n.globl myglob\nmyglob:\n.globl _start\n.functype _start () -> ()\n_start:\n.functype _start () -> ()\ntable.size mytab\ndrop\ni32.const 5\nglobal.set myglob\nend_function\n')
        mapfile=self.root/'map.txt'
        for out,_ in self.both([obj],['--no-gc-sections','-Map',str(mapfile)]):
            text=mapfile.read_text()
            globals=text.split(' GLOBAL\n',1)[1].split('       - ',1)[0]
            self.assertIn('myglob',globals)
            self.assertEqual(globals.count('__stack_pointer'),1)
            self.assertNotIn('mytab',globals)
            self.assertNotIn('mytag',globals)
            self.assertIn('<internal>:(__wasm_call_ctors)',text)
            self.assertIn('CUSTOM(name)',text)
            self.assertNotIn('<linker-defined symbols>',text)
        main=self.cc('main','int main(void){return 9;}')
        for out,_ in self.both([main],['-e','main','-Map',str(mapfile)]):
            text=mapfile.read_text()
            self.assertIn('__main_void',text)
            self.assertIn('__original_main',text)
            self.assertEqual(self.node(out,'e.main()'),9)
        weak=self.cc('map-weak','__attribute__((weak)) extern int wkf(int);int main(int x){return wkf(x);}')
        for out,_ in self.both([weak],['-e','main','-Map',str(mapfile)]):
            text=mapfile.read_text()
            self.assertIn('<internal>:(wkf)',text)
            self.assertNotIn('map-weak.o:(wkf)',text)
        mismatch=self.cc('mismatch','int mism(int);int run(void){return mism(1);}')
        wide=self.cc('mism-wide','long long mism(long long x){return x+1;}')
        for out,_ in self.both([mismatch,wide],['--no-entry','--export=run','-Map',str(mapfile)]):
            self.assertIn('<internal>:(mism)',mapfile.read_text())
        left=self.cc('left','int f(int x){volatile int a[20];a[0]=x;return a[0];}void _start(void){}')
        right=self.cc('right','int g(int x){volatile int a[20];a[0]=x;return a[0];}')
        for out,_ in self.both([left,right],['--no-gc-sections','-Map',str(mapfile)]):
            text=mapfile.read_text()
            globals=text.split(' GLOBAL\n',1)[1].split('       - ',1)[0]
            self.assertEqual(globals.count('__stack_pointer'),1)

    def test_f566_trace_definition_state_and_internal_definitions(self):
        caller=self.cc('trace','int wf(void);int foo(void){return wf();}')
        one=self.cc('one','int wf(void){return 1;}')
        two=self.cc('two','int wf(void){return 2;}')
        archives=[]
        for obj in [one,two]:
            archive=obj.with_suffix('.a');self.checked(['llvm-ar-18','rcs',archive,obj]);archives.append(archive)
        for inputs in [[caller,*archives],[caller,'--start-lib',one,two,'--end-lib']]:
            traces=[]
            for _,result in self.both(inputs,['--no-entry','--export=foo','-y','wf']):
                trace=(result.stdout+result.stderr).decode()
                self.assertNotIn('two.o): lazy definition of wf',trace)
                traces.append(trace)
            self.assertEqual(traces[0],traces[1])
        for _,result in self.both([caller,one],['--no-entry','--export=foo','-y','__wasm_call_ctors','-y','__stack_pointer']):
            text=(result.stdout+result.stderr).decode()
            self.assertIn('<internal>: definition of __wasm_call_ctors',text)
            self.assertIn('<internal>: definition of __stack_pointer',text)

    def test_f566_why_extract_finishes_each_root_transitively(self):
        start=self.cc('start','void _start(void){}')
        one=self.cc('o1','int o1f(void){return 1;}')
        two=self.cc('o2','int o2f(void){return 2;}')
        three=self.cc('o3','int o2f(void);int o3f(void){return o2f()+3;}')
        archive=self.root/'roots.a';self.checked(['llvm-ar-18','rcs',archive,one,two,three])
        reports=[]
        why=self.root/'why.txt'
        for out,_ in self.both([start,archive],['-u','o1f','-u','o3f','--export=o2f','--why-extract='+str(why)]):
            text=why.read_text()
            reports.append(text)
            self.assertIn('roots.a(o3.o)\t'+str(archive)+'(o2.o)\to2f',text)
        self.assertEqual(reports[0],reports[1])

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
            for out,_ in self.both(inputs,['--no-entry','--export=foo','--export=get','-Map',str(self.root/'dtor.map')]):
                self.assertNotIn('__wasm_call_dtors',self.node(out,'Object.keys(e)'))
                self.assertIn('<internal>:(foo.command_export)',(self.root/'dtor.map').read_text())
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
