#!/usr/bin/env python3
"""Pre-codegen symbol contracts for ELF version scripts and Mach-O -ObjC."""
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit, macho

class Elf(Audit):
    def cc(self,name,text,lto=True,thin=False):
        source=self.root/(name+'.c');source.write_text(text)
        out=source.with_suffix('.o')
        self.checked(['clang-18','-O2','-fPIC',*(['-flto=thin' if thin else '-flto'] if lto else []),'-c',source,'-o',out])
        return out

    def both(self,objects,flags=(),success=True):
        for reference in [False,True]:
            result,out=self.link('ld.lld',objects,['-plugin','/usr/lib/llvm-18/lib/LLVMgold.so',*flags],reference=reference)
            self.assertEqual(result.returncode==0,success,result.stderr.decode(errors='replace'))
            yield out,result

    def test_f611_internalized_ir_names_validate_shared_and_executable_scripts(self):
        for thin in [False,True]:
            obj=self.cc('shared','int a1(void){return 1;}int a2(void){return 2;}int a3(void){return 3;}',thin=thin)
            script=self.root/'shared.map';script.write_text('V1 { a1; }; V2 { local: a2; };')
            for out,_ in self.both([obj],['-shared','--version-script='+str(script)]):
                symbols=self.checked(['readelf','--dyn-syms','-W',out]).decode()
                self.assertIn('a1@@V1',symbols);self.assertRegex(symbols,r'\ba3\b');self.assertNotRegex(symbols,r'\ba2\b')
                self.assertEqual(self.checked(['python3','-c','import ctypes,sys;d=ctypes.CDLL(sys.argv[1]);print(d.a1()+d.a3())',out]),b'4\n')
            exe=self.cc('exe','int a1(void){return 1;}void _start(void){__asm__ volatile("mov $60,%eax;xor %edi,%edi;syscall");__builtin_unreachable();}',thin=thin)
            script.write_text('V1 { global: a1; local: *; };')
            for out,_ in self.both([exe],['--version-script='+str(script)]):
                self.assertNotRegex(self.checked(['readelf','-sW',out]).decode(),r'\ba1\b')
                self.assertEqual(self.tool([out]).returncode,0)

    def test_f611_real_undefined_names_still_fail_and_lazy_names_stay_lazy(self):
        for thin in [False,True]:
            main=self.cc('entry','__attribute__((weak)) extern int missing(void);void _start(void){if(missing)missing();__asm__ volatile("mov $60,%eax;xor %edi,%edi;syscall");__builtin_unreachable();}',thin=thin)
            script=self.root/'missing.map';script.write_text('V1 { global: missing; };')
            for _,result in self.both([main],['--version-script='+str(script)],success=False):
                self.assertIn(b'defined',result.stderr)
            script.write_text('V1 { global: typo; };')
            list(self.both([main],['--version-script='+str(script)],success=False))
            dormant=self.cc('dormant','int dormant(void){return 99;}',thin=thin)
            archive=self.root/'dormant.a';self.checked(['llvm-ar-18','rcs',archive,dormant])
            script.write_text('V1 { local: dormant; };')
            for out,_ in self.both([main,archive],['--version-script='+str(script)]):
                self.assertNotIn(b'dormant',self.checked(['readelf','-sW',out]))
                self.assertEqual(self.tool([out]).returncode,0)

class Macho(Audit):
    def setUp(self):
        super().setUp()
        for name,install,symbols in [('System','/usr/lib/libSystem.B.dylib',['dyld_stub_binder']),('objc','/usr/lib/libobjc.A.dylib',['__objc_empty_cache'])]:
            (self.root/('lib'+name+'.tbd')).write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '+install+'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ '+', '.join(symbols)+' ]\n...\n')

    def cc(self,name,text,arch,lto=None,objc=False):
        source=self.root/(name+('.m' if objc else '.c'));source.write_text(text)
        out=source.with_suffix('.o')
        self.checked(['clang-18','-target',arch+'-apple-macos11','-O2',*(['-flto=thin' if lto=='thin' else '-flto'] if lto else []),'-c',source,'-o',out])
        return out

    def both(self,arch,objects,flags=(),success=True):
        for reference in [False,True]:
            extra=[] if reference else ['--lto-library','/usr/lib/llvm-18/lib/libLTO.so']
            result,out=self.link('ld64.lld',objects,['-arch',arch,'-platform_version','macos','11.0','11.0','-L',str(self.root),'-lSystem','-lobjc',*extra,*flags],reference=reference)
            self.assertEqual(result.returncode==0,success,result.stderr.decode(errors='replace'))
            yield out,result

    def test_f612_class_symbol_marker_and_nonobjc_metaclass_control(self):
        for arch in ['arm64','x86_64']:
            entry=self.cc('entry','int main(void){return 0;}',arch)
            for prefix,expected in [('OBJC_CLASS_$_',True),('OBJC_METACLASS_$_',False)]:
                source=self.root/'marker.ll'
                source.write_text('target datalayout = "e-m:o-i64:64-i128:128-n32:64-S128"\ntarget triple = "'+arch+'-apple-macosx11.0.0"\n@"'+prefix+'Ghost" = global i8 0\n')
                bc=self.root/'marker.bc';self.checked(['llvm-as-18',source,'-o',bc])
                archive=self.root/'marker.a';self.checked(['llvm-ar-18','rcs',archive,bc])
                for out,_ in self.both(arch,[entry,archive],['-dylib','-ObjC']):
                    self.assertEqual(('_'+prefix+'Ghost') in macho(out)['symbols'],expected)

    def category_graph(self,out):
        image=macho(out)
        def field(address,width=8,signed=False):
            for base,size,_,data in image['sections'].values():
                if base<=address and address+width<=base+size:
                    return int.from_bytes(data[address-base:address-base+width],'little',signed=signed)
            self.fail('unbacked ObjC address '+hex(address))
        lists=[section for key,section in image['sections'].items() if key[1]=='__objc_catlist']
        self.assertEqual(sum(section[1] for section in lists),8)
        category=field(lists[0][0])
        self.assertEqual(field(category+8),image['symbols']['_OBJC_CLASS_$_Base'][3])
        methods=field(category+24)
        flags,count=field(methods,4),field(methods+4,4)
        self.assertEqual(count,1)
        imp=methods+16+field(methods+16,4,True) if flags&0x80000000 else field(methods+24)
        self.assertEqual(imp,image['symbols']['+[Base(Cat) categoryValue]'][3])

    def test_f612_objc_class_and_category_bitcode_members(self):
        base='__attribute__((objc_root_class)) @interface Base @end @implementation Base +(int)value{return 3;} @end'
        category='@interface Base @end @implementation Base(Cat) +(int)categoryValue{return 9;} @end'
        for arch in ['arm64','x86_64']:
            entry=self.cc('entry','int main(void){return 0;}',arch)
            native=self.cc('base',base,arch,objc=True)
            for mode in ['full','thin']:
                cls=self.cc('class',base,arch,lto=mode,objc=True)
                cat=self.cc('category',category,arch,lto=mode,objc=True)
                ordinary=self.cc('ordinary','const char*description="__objc_catlist";int unrelated(void){return 11;}',arch,lto=mode)
                classes=self.root/'classes.a';categories=self.root/'categories.a'
                self.checked(['llvm-ar-18','rcs',classes,cls,ordinary])
                self.checked(['llvm-ar-18','rcs',categories,cat,ordinary])
                for out,_ in self.both(arch,[entry,classes],['-ObjC']):
                    symbols=self.checked(['llvm-nm-18','-a',out]).decode()
                    self.assertIn('_OBJC_CLASS_$_Base',symbols)
                    self.assertIn('+[Base value]',symbols)
                    self.assertNotIn('_unrelated',symbols)
                for out,_ in self.both(arch,[entry,native,categories],['-ObjC','-no_fixup_chains']):
                    symbols=self.checked(['llvm-nm-18','-a',out]).decode()
                    self.assertIn('+[Base(Cat) categoryValue]',symbols)
                    self.category_graph(out)
                    self.assertNotIn('_unrelated',symbols)
                    self.assertIn('__objc_catlist',self.checked(['llvm-readobj-18','--sections',out]).decode())
                for out,_ in self.both(arch,[entry,native,categories]):
                    self.assertNotIn(b'categoryValue',self.checked(['llvm-nm-18','-a',out]))
                for out,_ in self.both(arch,[entry,native,categories],['-ObjC','-dead_strip']):
                    self.assertIn(b'categoryValue',self.checked(['llvm-nm-18','-a',out]))
                needed=self.cc('need','int unrelated(void);int main(void){return unrelated();}',arch)
                for out,_ in self.both(arch,[needed,classes]):
                    self.assertIn(b'_unrelated',self.checked(['llvm-nm-18','-a',out]))
                    self.assertNotIn(b'_OBJC_CLASS_$_Base',self.checked(['llvm-nm-18','-a',out]))
                # -ObjC forces each matching member even if its class exists.
                list(self.both(arch,[entry,native,classes],['-ObjC'],success=False))

if __name__=='__main__':
    Elf.binary=Path(sys.argv.pop(1)).resolve()
    Macho.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
