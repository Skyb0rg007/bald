#!/usr/bin/env python3
"""ARM EHABI sorting, equal-address functions, and emitted relocation ownership."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

Audit.binary=Path(sys.argv.pop(1)).resolve()

class ArmUnwind(Audit):
    def compile(self,name,source,thumb=False):
        path=self.root/(name+'.cc');path.write_text(source)
        obj=path.with_suffix('.o')
        self.checked(['clang++','--target=arm-linux-gnueabihf','-march=armv7-a','-O2','-mthumb' if thumb else '-marm','-c',path,'-o',obj])
        return obj

    def runtime(self,objects,expected):
        for reference in [False,True]:
            for flavor in ['bald','ld.lld']:
                if reference and flavor=='bald':continue
                binary=reference_lld('ld.lld') if reference else self.root/flavor
                command=['clang++','--target=arm-linux-gnueabihf','--ld-path='+str(binary),'-no-pie','-Wl,--emit-relocs',*objects,'-o',self.root/'run']
                self.checked(command)
                self.assertEqual(self.checked(['qemu-arm-static','-L','/usr/arm-linux-gnueabihf',self.root/'run']).decode().strip(),expected)

    def test_empty_function_before_real_and_across_objects(self):
        for thumb in [False,True]:
            u=self.compile('u','extern "C" void unr(){__builtin_unreachable();} extern "C" int h(int); extern "C" int g(int x){return h(x)*2+h(x+1);}',thumb)
            m=self.compile('m','#include <cstdio>\nextern "C" int g(int); extern "C" int h(int x){if(x==7)throw 5;return x;} int main(){int r=0;try{g(6);}catch(int e){r=e;}printf("%d %d\\n",g(2),r);}',thumb)
            self.runtime([u,m],'7 5')
            e1=self.compile('e1','extern "C" int h(int); extern "C" int g(int x){return h(x)*2+h(x+1);} extern "C" void unr(){__builtin_unreachable();}',thumb)
            e2=self.compile('e2','extern "C" int h(int); extern "C" int k(int x){return h(x)+1;}',thumb)
            m=self.compile('m','#include <cstdio>\nextern "C" int g(int); extern "C" int k(int); extern "C" int h(int x){if(x==7)throw 5;return x;} int main(){int r=0;try{k(7);}catch(int e){r=e;}printf("%d %d %d\\n",g(2),r,k(5));}',thumb)
            self.runtime([e1,e2,m],'7 5 6')

    def test_dynamic_got_binding_policy_and_retained_writes(self):
        def prove(image, now):
            parsed=elf(image)
            protected=[(p[3],p[3]+p[6]) for p in parsed['programs'] if p[0]==0x6474e552]
            self.assertTrue(protected, 'preserve RELRO for the image')
            _,records=parsed['sections']['.rel.plt']
            slots=[address for address,info in struct.iter_unpack(parsed['endian']+'II',records)
                   if info & 255 == 22]
            self.assertGreaterEqual(len(slots),2)
            for address in slots:
                self.assertEqual(any(lo<=address and address+4<=hi for lo,hi in protected),now,
                                 (now,hex(address),protected))
                self.assertTrue(any(p[0]==1 and p[1]&2 and p[3]<=address and address+4<=p[3]+p[6]
                                    for p in parsed['programs']))
        for thumb in [False,True]:
            u=self.compile('binding-u','extern "C" int h(int); extern "C" int g(int x){return h(x)*2+h(x+1);}',thumb)
            m=self.compile('binding-m','#include <cstdio>\nextern "C" int g(int); extern "C" int h(int x){if(x==7)throw 5;return x;} int main(){int r=0;try{g(6);}catch(int e){r=e;}printf("%d %d\\n",g(2),r);}',thumb)
            for now in [False,True]:
                binding='now' if now else 'lazy'
                for flavor in ['bald','ld.lld']:
                    for threads in [1,4]:
                        with self.subTest(thumb=thumb,now=now,flavor=flavor,threads=threads):
                            flags=['-Wl,--emit-relocs,-z,'+binding+',--threads='+str(threads)+',--incremental,--stats']
                            prefix=['clang++','--target=arm-linux-gnueabihf','--ld-path='+str(self.root/flavor),'-no-pie',*flags,u,m]
                            output=self.root/'binding-run'
                            # Fill and reuse the cache with the same multiwriter layout.
                            for _ in range(2):
                                result=self.tool([*prefix,'-o',output],cache=True)
                                self.assertEqual(result.returncode,0,result.stderr.decode())
                                prove(output,now)
                                self.assertEqual(self.checked(['qemu-arm-static','-L','/usr/arm-linux-gnueabihf',output]).decode().strip(),'7 5')
                            previous=output.read_bytes()
                            fresh=self.root/'fresh'/'binding-run'
                            self.checked([*prefix,'-o',fresh])
                            self.assertEqual(previous,fresh.read_bytes())
                for linker in [reference_lld('ld.lld'),'/usr/bin/arm-linux-gnueabihf-ld']:
                    with self.subTest(thumb=thumb,now=now,reference=str(linker)):
                        output=self.root/'binding-reference'
                        self.checked(['clang++','--target=arm-linux-gnueabihf','--ld-path='+str(linker),'-no-pie',
                                      '-Wl,--emit-relocs,-z,'+binding,u,m,'-o',output])
                        prove(output,now)
                        self.assertEqual(self.checked(['qemu-arm-static','-L','/usr/arm-linux-gnueabihf',output]).decode().strip(),'7 5')

    def test_emitted_relocations_follow_sorted_entries_and_lld_omits_them(self):
        source='.syntax unified\n.arm\n'
        for name,kind in [('_start','cant'),('b1','save'),('nounw','none'),('c1','different'),('d1','save'),('e1','save'),('far','different')]:
            source+=f'.section .text.{name},"ax",%progbits\n.globl {name}\n.type {name},%function\n{name}:\n'
            if kind!='none':source+='.fnstart\n'
            if kind=='cant':source+='.cantunwind\n'
            if kind=='save':source+='.save {r4,lr}\n'
            if kind=='different':source+='.save {r4,r5,lr}\n'
            source+='bx lr\n'
            if kind!='none':source+='.fnend\n'
        source+='.globl __aeabi_unwind_cpp_pr0\n__aeabi_unwind_cpp_pr0: bx lr\n'
        obj=self.obj('tables',source,'armv7a-linux-gnueabihf')
        for merge in [False,True]:
            flags=['--emit-relocs']+([] if merge else ['--no-merge-exidx-entries'])
            for flavor in ['bald','ld.lld']:
                result,image=self.link(flavor,[obj],flags)
                self.assertEqual(result.returncode,0,result.stderr)
                parsed=elf(image)
                if flavor=='ld.lld':
                    self.assertNotIn('.rel.ARM.exidx',parsed['sections'])
                    continue
                section,data=parsed['sections']['.ARM.exidx'];base=section[3]
                functions=[]
                for index in range(0,len(data),8):
                    word=struct.unpack_from('<I',data,index)[0]
                    delta=((word&0x7fffffff)^0x40000000)-0x40000000
                    functions.append((base+index,base+index+delta,struct.unpack_from('<I',data,index+4)[0]))
                relocations=self.checked(['llvm-readelf','-r',image]).decode().split("Relocation section '.rel.ARM.exidx'")[1]
                symbols=self.checked(['llvm-nm',image]).decode()
                expected=iter(['_start','b1','c1','d1','e1','far'])
                for row in relocations.splitlines():
                    match=re.match(r'([0-9a-f]+)\s+[0-9a-f]+\s+R_ARM_PREL31\s+[0-9a-f]+\s+(\S+)',row)
                    if not match:continue
                    offset=int(match[1],16);name=next(expected)
                    # Input section symbols remain the names in these records.
                    symbol = re.search(r'(?m)^([0-9a-f]+) [tT] '+re.escape(name.removeprefix('.text.'))+r'$',symbols)
                    self.assertIsNotNone(symbol,(row,symbols))
                    address=int(symbol[1],16)
                    entry=next(e for e in functions if e[0]==offset)
                    if not merge:self.assertEqual(entry[1],address,(name,hex(offset),functions))
                    self.assertLessEqual(entry[1],address)

    def test_conflicting_same_address_table_and_inline_entries(self):
        obj=self.obj('duplicates','.syntax unified\n.arm\n.globl _start\n_start: bx lr\n.section .ARM.extab,"a",%progbits\nextab: .word 0x80b0b0b0\n.section .ARM.exidx,"ao",%0x70000001,.text\n.word 0\n.reloc .-4,R_ARM_PREL31,_start\n.word 0\n.reloc .-4,R_ARM_PREL31,extab\n.word 0\n.reloc .-4,R_ARM_PREL31,_start\n.word 0x80a8b0b0\n','armv7a-linux-gnueabihf')
        for flavor in ['bald','ld.lld']:
            result,image=self.link(flavor,[obj])
            self.assertEqual(result.returncode,0,result.stderr)
            section,data=elf(image)['sections']['.ARM.exidx']
            for at in range(0,len(data)-8,8):
                self.assertNotEqual(struct.unpack_from('<I',data,at+4)[0]&0x80000000,0)

if __name__=='__main__':unittest.main()
