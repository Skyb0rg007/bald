#!/usr/bin/env python3
"""GNU ELF narrow relocations, property-stack and page-size differentials."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

class Elf(Audit):
    def both(self,objects,flags=(),success=True):
        for reference in [False,True]:
            result,out=self.link('bald',objects,flags,reference=reference)
            self.assertEqual(result.returncode==0,success,result.stderr.decode(errors='replace'))
            yield out,result

    def runtime(self,library,body):
        source=self.root/'check.c';source.write_text('#include <dlfcn.h>\n#include <stdint.h>\n#include <stdio.h>\nint sym=77;int main(int argc,char**argv){void*h=dlopen(argv[1],RTLD_NOW);if(!h){puts(dlerror());return 2;}'+body+'}\n')
        exe=self.root/'check'
        self.checked(['gcc','-no-pie','-rdynamic',source,'-ldl','-o',exe])
        result=self.tool([exe,library]);self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_f568_preemptible_narrow_dynamic_records_and_addends(self):
        for own in [False,True]:
            for addend in [0,4,-4]:
                obj=self.obj('symbolic',('.globl sym\n.data\nsym: .long 11\n' if own else '')+'.data\n.balign 8\n.globl val\nval: .long sym'+str(addend if addend<0 else '+'+str(addend))+'\n.long 0x11223344\n'+('.section .debug_info,"",@progbits\n.long sym+4\n' if own else '')+'.section .note.GNU-stack,"",@progbits\n')
                for out,_ in self.both([obj],['-shared','-z','noreloc-overflow']):
                    relocs=self.checked(['readelf','-rW',out]).decode()
                    self.assertIn('R_X86_64_32 ',relocs)
                    self.assertNotIn('R_X86_64_64 ',relocs)
                    if own:
                        symbols=self.checked(['readelf','-sW',out]).decode()
                        value=int(re.search(r'([0-9a-f]+)\s+0\s+NOTYPE\s+GLOBAL\s+\S+\s+\d+ sym',symbols)[1],16)
                        self.assertEqual(struct.unpack_from('<I',elf(out)['sections']['.debug_info'][1])[0],value+4)
                    self.runtime(out,'unsigned*p=dlsym(h,"val");return !p||p[0]!=(uint32_t)((uintptr_t)&sym'+str(addend if addend<0 else '+'+str(addend))+')||p[1]!=0x11223344;')
                list(self.both([obj],['-shared'],success=False))

    def test_f568_signed_narrow_fields_follow_gnu_link_time_binding(self):
        # GNU reserves an R_NONE slot for these; it does not emit R_32S.
        for hidden in [False,True]:
            obj=self.obj('signed','.globl sym\n'+('.hidden sym\n' if hidden else '')+'.text\nsym: ret\n.data\n.globl val\nval: .long 0\n.reloc val,R_X86_64_32S,sym+4\n.section .note.GNU-stack,"",@progbits\n')
            for mode in ['-shared','-pie']:
                for out,_ in self.both([obj],[mode,'-e','sym','-z','noreloc-overflow']):
                    image=elf(out)
                    symbols=self.checked(['readelf','-sW',out]).decode()
                    value=int(re.search(r'([0-9a-f]+)\s+0\s+NOTYPE\s+(?:GLOBAL|LOCAL)\s+\S+\s+\d+ sym',symbols)[1],16)
                    self.assertEqual(struct.unpack_from('<I',image['sections']['.data'][1])[0],value+4)
                    relocs=self.checked(['readelf','-rW',out]).decode()
                    self.assertNotIn('R_X86_64_32S',relocs)
                    self.assertNotIn('R_X86_64_RELATIVE',relocs)
                list(self.both([obj],[mode,'-e','sym'],success=False))

    def test_f569_relr_keeps_narrow_and_unaligned_fields_in_rela(self):
        simple=self.obj('empty','.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n')
        list(self.both([simple],['-pie','-z','noreloc-overflow','-z','pack-relative-relocs']))
        obj=self.obj('relative','.text\n.globl get\n.type get,@function\nget: lea local(%rip),%rax\nret\n.data\n.balign 8\nlocal: .long 77\n.balign 8\n.globl val\nval: .long local\n.long 0x11223344\n.globl wide\nwide: .quad local\n.byte 0\n.quad local\n.section .note.GNU-stack,"",@progbits\n')
        for out,_ in self.both([obj],['-shared','-z','noreloc-overflow','-z','pack-relative-relocs']):
            image=elf(out)
            self.assertIn('.relr.dyn',image['sections'])
            rela=image['sections']['.rela.dyn'][1]
            self.assertIn(len(rela)//24,[1,2])
            self.assertTrue(all(struct.unpack_from('<Q',rela,at+8)[0]==8 for at in range(0,len(rela),24)))
            self.runtime(out,'uintptr_t*p=dlsym(h,"val");uintptr_t(*get)(void)=dlsym(h,"get");uintptr_t*q=dlsym(h,"wide");return !p||!q||!get||*p!=get()||*q!=get();')

    def note(self,kind,value,bits=64):
        width=8 if kind==1 and bits==64 else 4
        padding='\n.long 0' if width==4 else ''
        return '.section .note.gnu.property,"a",@note\n.p2align '+('3' if bits==64 else '2')+'\n.long 4\n.long '+str(8+width+(4 if width==4 and bits==64 else 0))+'\n.long 5\n.asciz "GNU"\n.long '+str(kind)+'\n.long '+str(width)+'\n'+('.quad ' if width==8 else '.long ')+str(value)+(padding if bits==64 else '')+'\n'

    def test_f570_stack_property_created_raised_and_kept_sorted(self):
        code='.text\n.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .note.GNU-stack,"",@progbits\n'
        for property in [self.note(1,0x800000),self.note(0xc0000002,3),self.note(1,0x180000000)]:
            obj=self.obj('property',code+property)
            for shared in [False,True]:
                for requested in [0x200000,0x900000,0x200000000]:
                    notes=[]
                    for out,_ in self.both([obj],[*(['-shared'] if shared else []),'-z','stack-size='+hex(requested)]):
                        image=elf(out)
                        payload=image['sections']['.note.gnu.property'][1]
                        # Notes are little-endian GNU program properties.
                        desc=struct.unpack_from('<I',payload,4)[0];at=16;kinds=[];stack=None
                        while at<16+desc:
                            kind,size=struct.unpack_from('<II',payload,at);kinds.append(kind)
                            if kind==1: stack=int.from_bytes(payload[at+8:at+8+size],'little')
                            at+=8+(size+7)//8*8
                        self.assertEqual(kinds,sorted(kinds))
                        notes.append(stack)
                        if not shared: self.assertEqual(self.tool([out]).returncode,0)
                    self.assertEqual(notes[0],notes[1])
        empty=self.obj('no-property',code)
        for out,_ in self.both([empty],['-z','stack-size=0x900000']):
            self.assertNotIn('.note.gnu.property',elf(out)['sections'])
        # Suppressing PT_GNU_STACK does not suppress the independent property.
        obj=self.obj('property',code+self.note(1,0x800000))
        for out,_ in self.both([obj],['-z','nognustack','-z','stack-size=0x900000']):
            self.assertIn(b'\x00\x00\x90\x00\x00\x00\x00\x00',elf(out)['sections']['.note.gnu.property'][1])

    def test_f570_i386_stack_property_keeps_elf32_width(self):
        obj=self.obj('stack32','.text\n.globl _start\n_start: mov $1,%eax\nxor %ebx,%ebx\nint $0x80\n.section .note.GNU-stack,"",@progbits\n'+self.note(1,0x800000,bits=32),target='i386-linux-gnu')
        for shared in [False,True]:
            for out,_ in self.both([obj],['-m','elf_i386',*(['-shared'] if shared else []),'-z','stack-size=0x900000']):
                payload=elf(out)['sections']['.note.gnu.property'][1]
                self.assertEqual(struct.unpack_from('<III',payload,16),(1,4,0x900000))
                if not shared: self.assertEqual(self.tool([out]).returncode,0)

    def test_f571_common_page_size_reconciles_only_default_maximum(self):
        obj=self.obj('pages','.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.data\n.long 7\n.section .note.GNU-stack,"",@progbits\n')
        for flags in [['-pie','--no-dynamic-linker'],[]]:
            for out,_ in self.both([obj],[*flags,'-z','common-page-size=0x10000']):
                loads=[p for p in elf(out)['programs'] if p[0]==1]
                self.assertTrue(any(p[3]>=0x10000 for p in loads[1:]),loads)
                self.assertEqual(elf(out)['sections']['.text'][0][3]%0x10000,0)
                self.assertTrue(all(p[7]==0x1000 for p in loads))
                self.assertEqual(self.tool([out]).returncode,0)
            for order in [["common-page-size=0x10000","max-page-size=0x1000"],["max-page-size=0x1000","common-page-size=0x10000"]]:
                for _,result in self.both([obj],[*flags,'-z',order[0],'-z',order[1]],success=False):
                    self.assertIn(b'common page size',result.stderr)
        for out,_ in self.both([obj],['-z','common-page-size=0x1000','-z','max-page-size=0x10000']):
            self.assertTrue(all(p[7]==0x10000 for p in elf(out)['programs'] if p[0]==1))

    def test_f571_implicit_alignment_is_separate_from_placement(self):
        obj=self.obj('load-pages','.globl _start\n_start: ret\n.data\n.long 7\n')
        script=self.root/'load-pages.ld'
        for mode in ['builtin','script','phdr','phdr-nobits','noseparate']:
            if mode=='script':
                script.write_text('SECTIONS { . = 0x10000; .text : {*(.text)} .data : {*(.data)} }')
            elif mode=='phdr-nobits':
                script.write_text('PHDRS { t PT_LOAD FLAGS(5); d PT_LOAD FLAGS(6); } '
                                  'SECTIONS { .text 0x10000 : {*(.text)} :t '
                                  '.bss 0x28000 (NOLOAD) : { . += 32; } :d /DISCARD/ : {*(.data)} }')
            elif mode=='phdr':
                script.write_text('PHDRS { t PT_LOAD FLAGS(5); d PT_LOAD FLAGS(6); } '
                                  'SECTIONS { .text 0x10000 : {*(.text)} :t .data : {*(.data)} :d }')
            flags=['-T',script] if mode in ['script','phdr','phdr-nobits'] else ['-z','noseparate-code'] if mode=='noseparate' else []
            for maximum in [[],['-z','max-page-size=0x10000']]:
                facts=[]
                for out,_ in self.both([obj],[*flags,'-z','common-page-size=0x10000',*maximum]):
                    facts.append([(p[2],p[3],p[7]) for p in elf(out)['programs'] if p[0]==1])
                self.assertEqual(facts[0],facts[1],(mode,maximum,facts))

    def test_f571_natural_alignment_keeps_the_runtime_load_promise(self):
        for power in [13,15,17]:
            align=1<<power
            obj=self.obj('natural-pages','.globl _start\n_start: lea marker(%rip),%rax\n'
                         f'and ${align-1},%eax\nsetne %dil\nmovzbl %dil,%edi\nmov $60,%eax\nsyscall\n'
                         f'.data\n.p2align {power}\nmarker: .long 7\n.section .note.GNU-stack,"",@progbits\n')
            for maximum in [[],['-z','max-page-size=0x10000']]:
                facts=[]
                for out,_ in self.both([obj],['-pie','--no-dynamic-linker','-z','common-page-size=0x10000',*maximum]):
                    image=elf(out);loads=[p for p in image['programs'] if p[0]==1]
                    data_addr=image['sections']['.data'][0][3]
                    facts.append((sorted({p[7] for p in loads}),data_addr))
                    data_load=next(p for p in loads if p[3]<=data_addr<p[3]+p[6])
                    self.assertEqual(data_load[7],max(0x10000,align))
                    self.assertEqual(max(p[7] for p in loads),max(0x10000,align))
                    for repeat in range(8): self.assertEqual(self.tool([out]).returncode,0,(power,maximum,repeat))
                self.assertEqual(facts[0],facts[1],(power,maximum,facts))

    def test_f571_explicit_valid_maximum_preserves_both_option_orders(self):
        obj=self.obj('ordered-pages','.globl _start\n_start: ret\n.data\n.long 7\n')
        for flavor in ['bald','ld.lld']:
            for maximum in ([0x10000,0x20000] if flavor=='bald' else [0x1000,0x10000,0x20000]):
                values=('common-page-size=0x10000',f'max-page-size={maximum:#x}')
                for order in [values,values[::-1]]:
                    for reference in [True,False]:
                        result,out=self.link(flavor,[obj],['-z',order[0],'-z',order[1]],reference=reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        loads=[p for p in elf(out)['programs'] if p[0]==1]
                        self.assertTrue(loads)
                        self.assertTrue(all(p[7]==maximum for p in loads))

    def test_f571_common_page_geometry_preserves_raw_and_script_policies(self):
        obj=self.obj('page-controls','.globl _start\n_start: .quad _start\n.byte 0xaa\n.data\n.fill 32,1,0xbb\n')
        script=self.root/'page-controls.ld'
        for flavor in ['bald','ld.lld']:
            for mode in ['raw','script']:
                if mode=='raw':
                    flags=['--oformat=binary']
                else:
                    script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
                                      '.data : { LONG(CONSTANT(MAXPAGESIZE)); LONG(CONSTANT(COMMONPAGESIZE)); *(.data) } }')
                    flags=['-T',script]
                maxima=[[],['-z','max-page-size=0x20000']]
                # The independent LLD implicit-COMMONPAGESIZE script issue is
                # present in frozen0c95 too; keep this control explicitly valid.
                if flavor=='ld.lld' and mode=='script': maxima=maxima[1:]
                for maximum in maxima:
                    expected=None
                    for reference in [True,False]:
                        result,out=self.link(flavor,[obj],[*flags,'-z','common-page-size=0x10000',*maximum],reference=reference)
                        self.assertEqual(result.returncode,0,(flavor,mode,maximum,result.stderr))
                        actual=out.read_bytes() if mode=='raw' else elf(out)['sections']['.data'][1]
                        if reference: expected=actual
                        self.assertEqual(actual,expected,(flavor,mode,maximum))

if __name__=='__main__':
    Elf.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
