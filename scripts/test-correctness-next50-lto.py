#!/usr/bin/env python3
"""Mixed IR/native resolution, diagnostics and reproducible LTO report witnesses."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

PLUGIN='/usr/lib/llvm-18/lib/LLVMgold.so'

class Repairs(Audit):
    def source(self,name,source,flags=()):
        path=self.root/(name+'.c');path.write_text(source);obj=path.with_suffix('.o')
        self.checked(['clang-18','-O2','-fno-stack-protector','-c',*flags,path,'-o',obj])
        return obj
    def linked(self,flavor,objects,flags=(),reference=False,output='out'):
        result,out=self.link(flavor,objects,[*flags,*(['-plugin',PLUGIN] if flavor=='bald' or not reference else [])],reference=reference,output=output)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        return out
    def test_f1140_native_wrap_extracts_archive_for_ir_defined_name(self):
        start=self.obj('start','.globl _start\n_start:call bar\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        member=self.source('wrapper','int __wrap_bar(void){return 7;}')
        archive=self.root/'wrapper.a';self.checked(['ar','rcs',archive,member])
        for thin in [False,True]:
            ir=self.source('original','int bar(void){return 1;}',['-flto=thin' if thin else '-flto'])
            for objects in [[start,archive,ir],[start,ir,archive],[start,'--start-lib',member,'--end-lib',ir]]:
                for reference in [True,False]:
                    out=self.linked('ld.lld',objects,['--wrap=bar'],reference)
                    self.assertEqual(self.tool([out]).returncode,7)
            for reference in [True,False]:
                result,_=self.link('ld.lld',[start,ir],['--wrap=bar',*(['-plugin',PLUGIN] if not reference else [])],reference=reference)
                self.assertNotEqual(result.returncode,0, (reference,thin,result.stderr))
                self.assertIn(b'__wrap_bar',result.stderr)
    def test_f1141_strong_ir_demand_survives_codegen_weakening(self):
        for thin in [False,True]:
            flags=['-flto=thin' if thin else '-flto']
            weak=self.source('weak','extern int x __attribute__((weak)); int run(void){return &x?x:-1;}',flags)
            strong=self.source('strong','extern int x; int getb(void){return x;}',flags)
            start=self.obj('start','.globl _start\n_start:call run\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
            for reference in [True,False]:
                result,_=self.link('bald',[start,weak,strong],['-plugin',PLUGIN],reference=reference)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b'x',result.stderr)
                # Waiving the diagnostic preserves the generated weak binding.
                out=self.linked('bald',[start,weak,strong],['--unresolved-symbols=ignore-all'],reference)
                self.assertEqual(self.tool([out]).returncode,255)
                nm=self.checked(['nm',out]);self.assertNotRegex(nm.decode(),r'(?m)\bU x$')
    def test_f1156_excluded_ir_symver_needs_explicit_base_match(self):
        lib=self.source('library','int impl_v1(void){return 1;} __asm__(".symver impl_v1,api@V1"); int impl_v2(void){return 2;} __asm__(".symver impl_v2,api@@V2"); int plain(void){return 3;}',['-fPIC','-flto'])
        top=self.source('top','int api(void);int plain(void);int top(void){return api()+plain();}',['-fPIC','-flto'])
        archive=self.root/'library.a';self.checked(['ar','rcs',archive,lib])
        script=self.root/'versions'
        for exported in [False,True]:
            script.write_text('V1 { global: top; local: *; }; V2 { '+('global: plain;' if exported else '')+' } V1;')
            for reference in [True,False]:
                out=self.linked('ld.lld',[top,archive],['-shared','--exclude-libs=ALL','--version-script='+str(script)],reference)
                dyn=self.checked(['readelf','--dyn-syms','-W',out])
                self.assertNotIn(b'api@',dyn)
                self.assertEqual(b'plain@@V2' in dyn,exported,(reference,dyn))
                self.assertIn(b'top@@V1',dyn)
    def test_f1182_lto_report_names_are_stable(self):
        for thin in [False,True]:
            obj=self.source('report','int answer(void){return 42;}',['-flto=thin' if thin else '-flto','-fPIC'])
            for reference in [True,False]:
                observations=[]
                for run in range(2):
                    mapfile=self.root/'link.map'
                    out=self.linked('ld.lld',[obj],['-shared','-Map='+str(mapfile)],reference)
                    text=mapfile.read_text();self.assertNotIn('/tmp/lto-',text)
                    self.assertIn(str(out)+('.lto.report.o' if thin else '.lto.o'),text)
                    observations.append(text)
                self.assertEqual(*observations)
            if thin:
                other=self.source('other','int other(void){return 3;}',['-flto=thin','-fPIC'])
                for reference in [True,False]:
                    mapfile=self.root/'two.map'
                    out=self.linked('ld.lld',[obj,other],['-shared','-Map='+str(mapfile)],reference)
                    for module in ['report','other']:
                        self.assertIn(str(out)+'.lto.'+module+'.o',mapfile.read_text())
            missing=self.source('missing','int absent(void);int use(void){return absent();}',['-flto=thin' if thin else '-flto','-fPIC'])
            for reference in [True,False]:
                result,out=self.link('ld.lld',[missing],['-shared','-z','defs',*(['-plugin',PLUGIN] if not reference else [])],reference=reference)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn(b'/tmp/lto-',result.stderr)
                self.assertIn((str(out)+('.lto.missing.o' if thin else '.lto.o')).encode(),result.stderr)

if __name__=='__main__':
    Repairs.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
