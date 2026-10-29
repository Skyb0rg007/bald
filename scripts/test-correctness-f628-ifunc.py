#!/usr/bin/env python3
"""F628: LLD canonical IFUNC addresses across all relocation consumers."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

class Ifunc(Audit):
    def source(self,binding='local',direct=True):
        policy=('.globl f\n' if binding!='local' else '')+('.hidden f\n' if binding=='hidden' else '')
        comparisons='lea f(%rip),%r12\nmov gp(%rip),%r13\nmov f@GOTPCREL(%rip),%r14\ncmp %r12,%r13\nsetne %r15b\ncmp %r12,%r14\nsetne %al\nmovzbl %al,%eax\nlea (%r15,%rax,2),%r15d\n' if direct else 'mov f@GOTPCREL(%rip),%r13\n'
        return '.text\n.globl _start\n_start: xor %r15d,%r15d\n'+comparisons+'call *%r13\ncmp $42,%eax\nje 1f\nor $4,%r15d\n1: mov %r15d,%edi\nmov $60,%eax\nsyscall\nresolve: lea impl(%rip),%rax\nret\nimpl: mov $42,%eax\nret\n.type f,@gnu_indirect_function\n.set f,resolve\n'+policy+('.data\ngp: .quad f\n' if direct else '')

    def test_local_global_hidden_canonical_relative_got_and_symtab(self):
        for binding in ['local','global','hidden']:
            obj=self.obj('ifunc',self.source(binding))
            for flags in [[],['--pack-dyn-relocs=relr'],['--no-apply-dynamic-relocs'],['--pack-dyn-relocs=relr','--no-apply-dynamic-relocs'],['--gc-sections','--icf=all','-z','now'],['-z','retpolineplt']]:
                for reference in [False,True]:
                    result,out=self.link('ld.lld',[obj],['-pie','--dynamic-linker','/lib64/ld-linux-x86-64.so.2',*flags],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                    self.assertEqual(self.tool([out]).returncode,0,(binding,flags,reference))
                    image=elf(out); symbols=self.checked(['readelf','-sW',out]).decode()
                    row=re.search(r'([0-9a-f]+)\s+\d+\s+FUNC\s+\S+\s+\S+\s+(\d+) f\n',symbols)
                    self.assertIsNotNone(row,(binding,flags,reference,symbols))
                    address=int(row[1],16); section=list(image['sections'])[int(row[2])]
                    self.assertIn(section,['.iplt','.plt'])
                    header,payload=image['sections'][section]
                    self.assertLessEqual(header[3],address);self.assertLess(address,header[3]+len(payload))
                    relocations=self.checked(['readelf','-rW',out]).decode()
                    self.assertEqual(relocations.count('R_X86_64_IRELATIVE'),1,(flags,relocations))

    def test_gnu_and_no_direct_reference_controls(self):
        for direct in [False,True]:
            obj=self.obj('gnu',self.source(direct=direct))
            for flavor in ['bald','ld.lld']:
                for reference in [False,True]:
                    result,out=self.link(flavor,[obj],['-pie','--dynamic-linker','/lib64/ld-linux-x86-64.so.2'],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                    self.assertEqual(self.tool([out]).returncode,3 if direct and flavor=='bald' else 0,(flavor,direct,reference))
                    if not direct or flavor=='bald':
                        self.assertRegex(self.checked(['readelf','-sW',out]).decode(),r'IFUNC\s+LOCAL\s+DEFAULT\s+\d+ f\n')

    def test_clang_static_pie_and_dynamic_runtime(self):
        source=self.root/'main.c'
        source.write_text('static int impl(int x){return x+41;} static void*r(void){return (void*)impl;} static int f(int) __attribute__((ifunc("r"))); int(*volatile gp)(int)=f; int main(void){int(*p)(int); __asm__("mov f@GOTPCREL(%%rip),%0":"=r"(p)); return gp!=f || p!=f || gp(1)!=42 || p(1)!=42;}')
        obj=self.root/'main.o';self.checked(['clang-18','-O2','-fPIE','-c',source,'-o',obj])
        self.checked(['objcopy','--localize-symbol=f',obj])
        for static in [False,True]:
            for reference in [False,True]:
                binary=reference_lld('ld.lld') if reference else self.root/'ld.lld'
                output=self.root/'runtime'
                self.checked(['clang-18','--ld-path='+str(binary),'-static-pie' if static else '-pie',*([] if reference else ['-Wl,--no-fork']),obj,'-o',output])
                self.assertEqual(self.tool([output]).returncode,0,(static,reference))

    def test_local_shared_ifunc_runtime_and_gnu_policy(self):
        source=self.root/'library.c'
        source.write_text('static int impl(int x){return x+41;} static void*r(void){return (void*)impl;} static int f(int) __attribute__((ifunc("r"))); int(*volatile gp)(int)=f; int probe(void){int(*p)(int),(*q)(int); __asm__("mov f@GOTPCREL(%%rip),%0; lea f(%%rip),%1":"=r"(p),"=r"(q)); return (gp!=q) | ((p!=q)<<1) | ((gp(1)!=42 || p(1)!=42)<<2);}')
        obj=self.root/'library.o';self.checked(['clang-18','-O2','-fPIC','-c',source,'-o',obj])
        self.checked(['objcopy','--localize-symbol=f',obj])
        main=self.root/'caller.c';main.write_text('extern int probe(void);int main(void){return probe();}')
        for flavor in ['bald','ld.lld']:
            for reference in [False,True]:
                result,library=self.link(flavor,[obj],['-shared','-soname','libifunc.so'],reference=reference,output='libifunc.so')
                self.assertEqual(result.returncode,0,result.stderr.decode())
                output=self.root/'caller'
                self.checked(['clang-18',main,'-L'+str(self.root),'-lifunc','-Wl,-rpath,'+str(self.root),'-o',output])
                self.assertEqual(self.tool([output]).returncode,0 if flavor=='ld.lld' else 3,(flavor,reference))

    def test_ordinary_relative_words_do_not_allocate_ifunc_state(self):
        source=self.source().replace('.type f,@gnu_indirect_function\n.set f,resolve','.type f,@function\n.set f,impl')
        obj=self.obj('ordinary',source)
        for flavor in ['bald','ld.lld']:
            for flags in [[],['-z','pack-relative-relocs']]:
                for reference in [False,True]:
                    result,out=self.link(flavor,[obj],['-pie','--dynamic-linker','/lib64/ld-linux-x86-64.so.2',*flags],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                    self.assertEqual(self.tool([out]).returncode,0)
                    self.assertNotIn('.iplt',elf(out)['sections'])
                    self.assertNotIn('R_X86_64_IRELATIVE',self.checked(['readelf','-rW',out]).decode())

if __name__=='__main__':
    Ifunc.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
