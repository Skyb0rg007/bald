#!/usr/bin/env python3
"""Reference differentials for the scoped round-2 Wasm repairs."""
import json
import os
import re
from pathlib import Path
import subprocess
import unittest
from script_support import load_script
from reference_lld import reference_lld

f = load_script('test-wasm-link-audit.py', 'round2_wasm_fixtures')
g = f.f
CANDIDATE = g.BINARY
REFERENCE = str(reference_lld('wasm-ld'))

class Round2(f.LinkingAudit):
    def tool(self, *args):
        p = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def cc(self, label, source, *flags):
        path = self.dir / (label + '.c')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool('clang', '--target=wasm32', '-O1', '-c', path, '-o', obj, *flags)
        return obj

    def asm(self, label, source, *flags):
        path = self.dir / (label + '.s')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool('llvm-mc', '-triple=wasm32', '-filetype=obj', path, '-o', obj, *flags)
        return obj

    def both(self, objects, *flags):
        for binary in (REFERENCE, CANDIDATE):
            old = g.BINARY
            try:
                g.BINARY = binary
                yield self.link(objects, *flags, output=Path(binary).name + '-out.wasm')
            finally:
                g.BINARY = old

    def info(self, out, which):
        return json.loads(self.tool('node', '-e',
            'const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));console.log(JSON.stringify(WebAssembly.Module.'+which+'(m)));', out))

    def test_F742_constructors_resolve_undefined_function_symbols(self):
        obj = self.object('ctors', types=[b'\x60\0\0'], imports=[('ext',0,'env','ext',b'\0'),('wext',0,'env','wext',b'\0')])
        self.write(obj, [(k,p + f.section(6,f.vec([f.u(100)+f.u(0),f.u(65535)+f.u(1)])) if k==0 and p.startswith(f.name('linking')) else p) for k,p in self.parts(obj)])
        definition = self.cc('definition', 'int n; void ext(void){n=n*10+1;} void wext(void){n=n*10+2;} int get(void){return n;}')
        for out in self.both([obj, definition], '--export=__wasm_call_ctors', '--export=get'):
            self.assertEqual(self.execute(out, '(e.__wasm_call_ctors(),e.get())'), 12)

    def test_F743_global_debug_name_uses_symbol_identity(self):
        obj = self.object('global-name', imports=[('xg',2,'hostmod','hostg',b'\x6f\0')])
        for out in self.both([obj], '--no-gc-sections', '--allow-undefined'):
            payload = self.custom(out, 'name')
            self.assertIn(b'\x02xg', payload)
            self.assertNotIn(b'\x05hostg', payload)

    def test_F744_signature_variants_do_not_fail_export_walk(self):
        a = self.cc('one', '__attribute__((export_name("run"))) int run(int x){return x;}')
        b = self.cc('wide', 'int run(long long x){return x+1;}')
        for inputs in ([a,b],[b,a]):
            for out in self.both(inputs):
                self.assertNotIn('run', [e['name'] for e in self.info(out,'exports')])

    def test_F793_export_names_belong_to_prevailing_definition(self):
        weak = self.cc('weak-export', '__attribute__((weak,export_name("from_weak"))) int f(void){return 1;}')
        strong = self.cc('strong-export', '__attribute__((export_name("from_strong"))) int f(void){return 3;}')
        for inputs in ([weak,strong],[strong,weak]):
            for out in self.both(inputs):
                names = [e['name'] for e in self.info(out,'exports')]
                self.assertNotIn('from_weak',names)
                self.assertIn('from_strong',names)
                self.assertEqual(self.execute(out,'e.from_strong()'),3)
            part = self.link(inputs,'-r',output='export-part.o')
            out = self.link([part])
            self.assertNotIn('from_weak',[e['name'] for e in self.info(out,'exports')])
        plain = self.cc('plain-strong', 'int f(void){return 2;}')
        for out in self.both([weak,plain]):
            self.assertEqual([e['name'] for e in self.info(out,'exports')],['memory'])
        a = self.cc('renamed-weak', '__attribute__((weak,export_name("xw"))) int w(void){return 1;}')
        b = self.cc('plain-weak', '__attribute__((weak)) int w(void){return 2;}')
        for out in self.both([a,b],'--export-all'):
            self.assertNotIn('w',[e['name'] for e in self.info(out,'exports')])

    def test_F794_import_conflicts_checked_before_later_definition(self):
        a = self.cc('import-a','__attribute__((import_module("host"),import_name("a"))) int f(int); int r1(void){return f(1);}')
        b = self.cc('import-b','__attribute__((import_module("host"),import_name("b"))) int f(int); int r2(void){return f(2);}')
        c = self.cc('import-c','int f(int x){return x*100;}')
        for binary in (REFERENCE,CANDIDATE):
            old=g.BINARY
            try:
                g.BINARY=binary
                self.assertIn('import name mismatch',self.link([a,b,c],ok=False))
                self.link([c,a,b],'--export=r1','--export=r2')
            finally: g.BINARY=old

    def test_F823_partial_export_requests_do_not_persist(self):
        a = self.cc('requested','int f(void){return 7;} __attribute__((visibility("hidden"))) int hid(void){return 3;}')
        for flags in (['--export=f'],['--export-if-defined=f'],['--export-all'],['--export-dynamic']):
            for part in self.both([a],'-r',*flags):
                out=self.link([part])
                self.assertEqual([e['name'] for e in self.info(out,'exports')],['memory'])

    def test_F824_losing_no_strip_is_not_inherited(self):
        a = self.cc('plain','__attribute__((weak)) int f(void){return 1;} __attribute__((weak)) int d=1;')
        b = self.cc('used','__attribute__((weak,used)) int f(void){return 2;} __attribute__((weak,used)) int d=2;')
        for part in (False,True):
            for out in self.both([a,b],*(['-r'] if part else [])):
                if part: out=self.link([out])
                self.assertFalse(any(k in (10,11) for k,p in self.parts(out)))

    def test_F825_no_export_memory_is_unknown(self):
        a=self.cc('data','int d=3;')
        for flags in ([],['-r']):
            self.assertIn('--no-export-memory',self.link([a],'--no-export-memory',*flags,ok=False))

    def test_F829_archive_imports_allow_missing_function(self):
        a=self.cc('archive-member','int present(void){return 1;}')
        main=self.cc('archive-main','void missing_func(void); void run(void){missing_func();}')
        archive=self.dir/'lib.a'
        self.tool('llvm-ar','rcs',archive,a)
        archive.with_suffix('.imports').write_text('missing_func\n')
        for out in self.both([archive,main],'--export=run'):
            self.assertIn({'module':'env','name':'missing_func','kind':'function'},self.info(out,'imports'))

    def test_F792_F831_one_function_got_per_symbol(self):
        a=self.cc('ptr1','extern int f(int); int (*p1)(int)=f; int run(void){return p1(1);}', '-fPIC')
        b=self.cc('ptr2','extern int f(int); int (*p2)(int)=f; int run2(void){return p2(2);}', '-fPIC')
        for flags in (['-pie','--experimental-pic','--allow-undefined'],['--unresolved-symbols=import-dynamic']):
            for out in self.both([a,b],'--export=run','--export=run2',*flags):
                imports=self.info(out,'imports')
                self.assertEqual(sum(e['module']=='GOT.func' and e['name']=='f' for e in imports),1)

    def test_F830_shared_definition_precedes_weak_regular_definition(self):
        lib=self.cc('shared-provider','int f(void){return 2;} int d=20;', '-fPIC','-fvisibility=default')
        weak=self.cc('weak-consumer','__attribute__((weak)) int f(void){return 1;} __attribute__((weak)) int d=10; int run(void){return f()+d;}', '-fPIC','-fvisibility=default')
        old=g.BINARY
        try:
            g.BINARY=REFERENCE
            library=self.link([lib],'-shared','--experimental-pic',output='lib.so')
        finally:g.BINARY=old
        archive=self.dir/'weak.a';self.tool('llvm-ar','rcs',archive,weak)
        for inputs, expected in (([library,weak],22),([weak,library],11),([library,archive],22),([archive,library],22)):
            for out in self.both(inputs,'-pie','--experimental-pic','--export=run'):
                host='{env:{f:()=>2,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:2}),__indirect_function_table:new WebAssembly.Table({initial:8,element:"anyfunc"}),__stack_pointer:new WebAssembly.Global({value:"i32",mutable:true},0)},"GOT.mem":{d:new WebAssembly.Global({value:"i32",mutable:true},60000)}}'
                expression='(e.memory.buffer.byteLength<65536&&e.memory.grow(1),new Int32Array(e.memory.buffer)[15000]=20,e.__wasm_apply_data_relocs?.(),e.run())'
                # Import/export identity independently establishes which provider won.
                imports=self.info(out,'imports')
                self.assertEqual(any(e['module']=='env' and e['name']=='f' for e in imports),expected==22)
                self.assertEqual(any(e['module']=='GOT.mem' and e['name']=='d' for e in imports),expected==22)
                self.assertEqual(self.execute(out,expression,host),expected)

    def test_F741_table_width_follows_output_abi(self):
        obj=self.object('wide-data',data=[('d','.data.d',0,b'1234',False)],memory64=True)
        for out in self.both([obj],'-mwasm64','--export-table','--export-all'):
            table=next(p for k,p in self.parts(out) if k==4)
            self.assertEqual(table[2]&4,4)
        for out in self.both([obj],'-mwasm64','-shared','--experimental-pic'):
            imports=next(p for k,p in self.parts(out) if k==2)
            self.assertNotIn(b'__table_base32',imports)

    def test_F766_address_taken_weak_function_uses_loader(self):
        obj=self.cc('weak-address','__attribute__((weak)) int wfn(int x){return x*2;} int (*fptr)(int)=wfn; int callfp(int x){return fptr(x);}', '-fPIC','-fvisibility=default')
        for out in self.both([obj],'-shared','--experimental-pic','-Bsymbolic'):
            imports=self.info(out,'imports')
            self.assertIn({'module':'env','name':'wfn','kind':'function'},imports)
            host='{env:{wfn:x=>x*1000,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:2}),__indirect_function_table:new WebAssembly.Table({initial:8,element:"anyfunc"}),__stack_pointer:new WebAssembly.Global({value:"i32",mutable:true},0)}}'
            self.assertEqual(self.execute(out,'(e.__wasm_apply_data_relocs?.(),e.callfp(3))',host),3000)

    def test_F791_synthetic_command_exports_run_constructors(self):
        obj=self.cc('synthetic-export','_Thread_local int t=5; volatile int n; __attribute__((constructor)) void c(void){n=n+1;} void _start(void){} int get(void){return n*10+t;}', '-pthread','-matomics','-mbulk-memory')
        for out in self.both([obj],'--shared-memory','--max-memory=131072','--export=get','--export=__wasm_init_tls'):
            self.assertEqual(self.execute(out,'(e.__wasm_init_tls(60000),e.get())'),25)

    def test_F791_synthetic_data_reloc_export_runs_constructors(self):
        obj=self.cc('data-command','extern int f(int); int (*p)(int)=f; volatile int n; __attribute__((constructor)) void c(void){++n;} int run(void){return p(1);} int get(void){return n;}')
        for out in self.both([obj],'--unresolved-symbols=import-dynamic','--export=run','--export=get'):
            host='{env:{f:x=>x},"GOT.func":{f:new WebAssembly.Global({value:"i32",mutable:true},37)}}'
            self.assertEqual(self.execute(out,'(e.__wasm_apply_data_relocs(),e.get())',host),2)

    def test_F822_partial_function_offsets_and_table_fields_are_relocated(self):
        a=self.cc('debug-one','int fa(int x){return x*3+1;}', '-g')
        b=self.cc('debug-two','int fb(int x){return x*5+2;}', '-g')
        pcs=[]
        for out in self.both([a,b],'-r'):
            dump=self.tool('llvm-dwarfdump','--debug-info',out)
            pcs.append(re.findall(r'DW_AT_low_pc\s+\((0x[0-9a-f]+)\)',dump))
        self.assertEqual(pcs[0],pcs[1])
        self.assertGreater(int(pcs[1][-1],16),int(pcs[1][0],16))

    def test_F822_partial_table_relocation_fields_match_element_indices(self):
        a=self.cc('table-one','int g(int); static int s1(int x){return x+1;} int(*tbl1[])(int)={s1,g};')
        b=self.cc('table-two','int g(int); static int s2(int x){return x+2;} int(*tbl2[])(int)={s2,g};')
        data=[]
        for out in self.both([a,b],'-r'):
            payload=next(p for k,p in self.parts(out) if k==11)
            count,pos=self.read_u(payload)
            contents=[]
            for _ in range(count):
                flags,pos=self.read_u(payload,pos)
                self.assertEqual(flags,0)
                self.assertEqual(payload[pos],0x41)
                _,pos=self.read_u(payload,pos+1)
                self.assertEqual(payload[pos],0x0b)
                size,pos=self.read_u(payload,pos+1)
                contents.append(payload[pos:pos+size]);pos+=size
            data.append(contents)
        self.assertEqual(data[0],data[1])

    def test_F826_ordinary_tls_relocations_use_tls_offsets(self):
        obj=self.asm('tls-offset', '.globaltype __tls_base, i32\n.globl tls1_addr\n.functype tls1_addr () -> (i32)\ntls1_addr:\n.functype tls1_addr () -> (i32)\nglobal.get __tls_base\ni32.const tls1\ni32.add\nend_function\n.section .tdata.tls1,"T",@\n.globl tls1\ntls1:\n.int32 7\n.size tls1,4\n', '-mattr=+atomics,+bulk-memory')
        for out in self.both([obj],'--shared-memory','--max-memory=131072','--no-check-features','--export=tls1_addr','--export=__wasm_init_tls'):
            self.assertEqual(self.execute(out,'(e.__wasm_init_tls(60000),e.tls1_addr())'),60000)

    def test_F827_stub_dependencies_match_explicit_import_names(self):
        obj=self.cc('stub-name','__attribute__((import_name("foo_import"))) void foo(void); void dep(void){} void run(void){foo();}')
        stub=self.dir/'stub.so';stub.write_text('#STUB\nfoo_import: dep\n')
        for out in self.both([obj,stub],'--export=run'):
            self.assertIn('dep',[e['name'] for e in self.info(out,'exports')])
        stub.write_text('#STUB\nfoo_import: missing\n')
        for binary in (REFERENCE,CANDIDATE):
            old=g.BINARY
            try:
                g.BINARY=binary
                self.assertIn('missing',self.link([obj,stub],'--export=run',ok=False))
            finally:g.BINARY=old

    def test_F831_code_got_imports_use_loader_function_address(self):
        obj=self.asm('code-got','.functype undef () -> ()\n.globl get_func_addr\n.functype get_func_addr () -> (i32)\nget_func_addr:\n.functype get_func_addr () -> (i32)\nglobal.get undef@GOT\nend_function\n')
        for out in self.both([obj],'--unresolved-symbols=import-dynamic','--export=get_func_addr'):
            self.assertIn({'module':'GOT.func','name':'undef','kind':'global'},self.info(out,'imports'))
            self.assertEqual(self.execute(out,'e.get_func_addr()', '{"GOT.func":{undef:new WebAssembly.Global({value:"i32",mutable:true},37)},env:{undef:()=>{}}}'),37)

    def test_F832_dynamic_tls_initializers_are_per_thread(self):
        obj=self.cc('tls-import','extern int ext; _Thread_local int *tp=&ext; int *get(void){return tp;}', '-matomics','-mbulk-memory')
        for out in self.both([obj],'--unresolved-symbols=import-dynamic','--shared-memory','--max-memory=131072','--export=get','--export=__wasm_init_tls'):
            host='{"GOT.mem":{ext:new WebAssembly.Global({value:"i32",mutable:true},1234)}}'
            self.assertEqual(self.execute(out,'(e.__wasm_init_tls(65536),e.get())',host),1234,str(out))
            if out.name.startswith('bald'):
                self.assertEqual(self.execute(out,'(e.__wasm_init_tls(60000),e.get())',host),1234)

    def test_F834_modern_table_symbols_do_not_need_target_features(self):
        first=self.object('external-table',imports=[('other',5,'env','other',b'\x6f\0\1')])
        indirect=self.object('indirect-table',imports=[('__indirect_function_table',5,'env','__indirect_function_table',b'\x70\0\1')])
        for out in self.both([first,indirect],'--allow-undefined','--no-gc-sections'):
            self.assertTrue(any(k==4 for k,p in self.parts(out)))

    def test_F835_implicit_table_cannot_coexist_with_unrepresented_table(self):
        obj=self.object('missing-table-symbol',imports=[('__indirect_function_table',5,'env','__indirect_function_table',b'\x70\0\1'),('other',5,'env','other',b'\x6f\0\1')])
        self.symbols(obj,[b'\5'+f.u(0x50)+b'\1'+f.name('other')])
        for binary in (REFERENCE,CANDIDATE):
            old=g.BINARY
            try:
                g.BINARY=binary
                self.assertIn('symbol',self.link([obj],'--allow-undefined','--no-gc-sections',ok=False))
            finally:g.BINARY=old

    def test_F828_runtime_stub_dependencies_survive_lto(self):
        ir=self.dir/'libcall.ll'
        ir.write_text('target datalayout = "e-m:e-p:32:32-p10:8:8-p20:8:8-i64:64-n32:64-S128-ni:1:10:20"\ntarget triple = "wasm32-unknown-unknown"\ndefine i128 @run(i128 %a,i128 %b) { %r=udiv i128 %a,%b\nret i128 %r }\n')
        run=ir.with_suffix('.o');self.tool('llvm-as',ir,'-o',run)
        dependency=self.cc('stub-dependency-ir','int foo(void){return 42;}', '-flto')
        stub=self.dir/'runtime-stub.so';stub.write_text('#STUB\n__udivti3: foo\n')
        for out in self.both([run,dependency,stub],'--export=run'):
            self.assertIn('foo',[e['name'] for e in self.info(out,'exports')],str(out))
            self.assertEqual(self.execute(out,'e.foo()', '{env:{__udivti3:()=>{}}}'),42)
            self.assertIn({'module':'env','name':'__udivti3','kind':'function'},self.info(out,'imports'))

    def test_F833_archive_comdat_ownership_follows_module_load_order(self):
        sources=['int foo(); inline int unused=foo(); int main(){return foo();}',
                 'int foo(); inline int unused=foo(); int foo(){return 42;}']
        archives=[]
        for i,source in enumerate(sources):
            path=self.dir/f'comdat{i}.cpp';path.write_text(source)
            obj=path.with_suffix('.o')
            self.tool('clang++','--target=wasm32','-std=c++17','-O1','-flto','-c',path,'-o',obj)
            archive=path.with_suffix('.a');self.tool('llvm-ar','rcs',archive,obj);archives.append(archive)
        for out in self.both(archives,'--export=main','--export=__wasm_call_ctors'):
            self.assertEqual(self.execute(out,'(e.__wasm_call_ctors(),e.main())'),42)

if __name__=='__main__':
    suite=unittest.TestSuite(Round2(name) for name in dir(Round2) if name.startswith('test_F'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
