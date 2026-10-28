#!/usr/bin/env python3
"""Frozen GNU stabs/EH symbols and LLD nonallocated relocation policies."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

class Elf(Audit):
    def both(self,flavor,objects,flags=(),success=True):
        for reference in [False,True]:
            result,out=self.link(flavor,objects,flags,reference=reference)
            self.assertEqual(result.returncode==0,success,(flavor,reference,flags,result.stderr.decode(errors='replace')))
            yield out,result

    def test_f526_icf_tombstones_only_debug_or_explicit_rules(self):
        sections=['.foo','.stab','.debug_info','.debug_line','.debug_ranges','.debugfoo']
        obj=self.obj('folded','.text\n.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n'+''.join('.section .text.'+name+',"ax",@progbits\n.globl '+name+'\n.type '+name+',@function\n'+name+': ret\n' for name in ['a','b'])+''.join('.section '+name+',"",@progbits\n.quad a,b,b+1\n' for name in sections))
        for rules in [[],['-z','dead-reloc-in-nonalloc=.foo=42'],['-z','dead-reloc-in-nonalloc=.debug_line=42'],['-z','dead-reloc-in-nonalloc=.foo=21','-z','dead-reloc-in-nonalloc=.foo=42']]:
            for out,_ in self.both('ld.lld',[obj],['--icf=all',*rules]):
                image=elf(out)
                symbols=self.checked(['readelf','-sW',out]).decode()
                address=int(re.search(r'([0-9a-f]+)\s+0\s+FUNC\s+GLOBAL\s+\S+\s+\d+ a',symbols)[1],16)
                for name in sections:
                    values=struct.unpack('<QQQ',image['sections'][name][1])
                    dead=42 if name=='.foo' and rules and '.foo=' in ' '.join(rules) else 1 if name=='.debug_ranges' else 0
                    expected=(address,dead,dead) if name in ['.debug_info','.debug_ranges','.debugfoo'] or (name=='.foo' and dead==42) else (address,address,address+1)
                    self.assertEqual(values,expected,(name,rules))
                self.assertEqual(self.tool([out]).returncode,0)

    def test_f526_gc_addends_and_custom_rules_across_appliers(self):
        targets=[('x86_64-linux-gnu','mov $60,%eax\nxor %edi,%edi\nsyscall','ret',8),('i386-linux-gnu','mov $1,%eax\nxor %ebx,%ebx\nint $0x80','ret',4),('aarch64-linux-gnu','ret','ret',8),('riscv64-linux-gnu','ret','ret',8),('powerpc64le-linux-gnu','blr','blr',8)]
        for triple,start,dead,width in targets:
            directive='.quad' if width==8 else '.long'
            sections=['.foo','.stab','.debug_info','.debug_line','.debug_ranges','.debugfoo']
            obj=self.obj('gc','.text\n.globl _start\n_start: '+start+'\n.section .text.dead,"ax",@progbits\n.globl dead\ndead: '+dead+'\n.weak absent\n'+''.join('.section '+name+',"",@progbits\n'+directive+' dead+5,absent+7\n' for name in sections),target=triple)
            for rule in [[],['-z','dead-reloc-in-nonalloc=.foo=42']]:
                for out,_ in self.both('ld.lld',[obj],['--gc-sections',*rule]):
                    image=elf(out)
                    for name in sections:
                        values=struct.unpack('<'+('QQ' if width==8 else 'II'),image['sections'][name][1])
                        expected=(1,1) if name=='.debug_ranges' else (0,0) if name.startswith('.debug') else (42,42) if rule and name=='.foo' else (5,7)
                        self.assertEqual(values,expected,(triple,name,rule))
                    if triple.startswith(('x86','i386')):self.assertEqual(self.tool([out]).returncode,0)

    def test_f629_gnu_header_marker_live_and_empty_cfi(self):
        start = '.text\n.globl _start\n_start: movabs $__GNU_EH_FRAME_HDR,%rax\nmovzbl (%rax),%edi\nmov $60,%eax\nsyscall\n'
        cfi = '.section .text.cfi,"ax",@progbits\n.globl f\nf: .cfi_startproc\nret\n.cfi_endproc\n'
        for weak in [False,True]:
            obj=self.obj('marker',('.weak __GNU_EH_FRAME_HDR\n' if weak else '')+start+cfi)
            for flags in [['--eh-frame-hdr'],['--eh-frame-hdr','-static'],['--eh-frame-hdr','--gc-sections']]:
                for out,_ in self.both('bald',[obj],flags):
                    image=elf(out); hdr=image['sections']['.eh_frame_hdr']
                    self.assertEqual(hdr[1][0],1)
                    row=re.search(r'([0-9a-f]+)\s+0\s+NOTYPE\s+LOCAL\s+DEFAULT\s+(\d+) __GNU_EH_FRAME_HDR',self.checked(['readelf','-sW',out]).decode())
                    self.assertIsNotNone(row)
                    self.assertEqual(int(row[1],16),hdr[0][3])
                    self.assertEqual(list(image['sections']).index('.eh_frame_hdr'),int(row[2]))
                    if '--gc-sections' in flags:self.assertEqual(len(hdr[1]),12)
                    self.assertEqual(self.tool([out]).returncode,1)

    def test_f629_header_marker_gates_and_input_definitions(self):
        start='.text\n.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .data,"aw",@progbits\n.quad __GNU_EH_FRAME_HDR\n'
        cfi='.text\nf: .cfi_startproc\nret\n.cfi_endproc\n'
        for flavor,flags,frame in [('bald',[],True),('bald',['--eh-frame-hdr'],False),('ld.lld',['--eh-frame-hdr'],True)]:
            obj=self.obj('gated',start+(cfi if frame else ''))
            list(self.both(flavor,[obj],flags,success=False))
        obj=self.obj('pic',start+cfi)
        for flags in [['--eh-frame-hdr','-pie','--no-undefined'],['--eh-frame-hdr','-shared','--no-undefined']]:
            for out,_ in self.both('bald',[obj],flags):
                image=elf(out)
                self.assertIn('.eh_frame_hdr',image['sections'])
                self.assertRegex(self.checked(['readelf','-sW',out]).decode(),r'NOTYPE\s+LOCAL\s+DEFAULT\s+\d+ __GNU_EH_FRAME_HDR')
                self.assertNotIn('__GNU_EH_FRAME_HDR',self.checked(['readelf','--dyn-syms','-W',out]).decode())
        for out,_ in self.both('bald',[obj],['--eh-frame-hdr','-r']):
            self.assertNotIn('.eh_frame_hdr',elf(out)['sections'])
            self.assertRegex(self.checked(['readelf','-sW',out]).decode(),r'GLOBAL\s+DEFAULT\s+UND __GNU_EH_FRAME_HDR')
        for binding in ['.weak','.globl']:
            obj=self.obj('defined',binding+' __GNU_EH_FRAME_HDR\n'+start+cfi+'.section .rodata\n__GNU_EH_FRAME_HDR: .byte 9\n')
            for out,_ in self.both('bald',[obj],['--eh-frame-hdr'],success=binding=='.weak'):
                if binding=='.weak':
                    image=elf(out); row=self.checked(['readelf','-sW',out]).decode()
                    self.assertRegex(row,r'NOTYPE\s+LOCAL\s+DEFAULT\s+\d+ __GNU_EH_FRAME_HDR')
        obj=self.obj('weak-no-header','.weak __GNU_EH_FRAME_HDR\n'+start)
        for out,_ in self.both('bald',[obj],['--eh-frame-hdr']):
            self.assertNotIn('.eh_frame_hdr',elf(out)['sections'])
            self.assertEqual(self.tool([out]).returncode,0)

    def stabs(self,out):
        image=elf(out); sections=image['sections']; header,records=sections['.stab']; strings=sections['.stabstr'][1]
        self.assertEqual(sections['.stabstr'][0][1],3)
        self.assertEqual(header[6],list(sections).index('.stabstr'))
        self.assertEqual(header[9],12)
        self.assertEqual(len(records)%12,0)
        base=extent=remaining=0; rows=[]
        for offset in range(0,len(records),12):
            index,kind,other,desc,value=struct.unpack_from(image['endian']+'IBBHI',records,offset)
            if kind==0:
                self.assertEqual(remaining,0)
                base+=extent; extent=value; remaining=desc
                self.assertLessEqual(base+extent,len(strings))
            else:
                self.assertGreater(remaining,0); remaining-=1
                self.assertLess(index,extent)
                end=strings.index(0,base+index,base+extent)
                rows.append((kind,desc,strings[base+index:end].decode(),value))
        self.assertEqual(remaining,0)
        self.assertEqual(base+extent,len(strings))
        # An independent native debugger reader must accept each object's bases.
        dump=self.checked(['objdump','-G',out]).decode()
        for _,_,name,_ in rows:self.assertIn(name,dump)
        return rows

    def test_f524_multiobject_stabs_headers_strings_and_partial_links(self):
        for bits in [32,64]:
            objects=[]
            for index,name in enumerate(['alpha','longer_beta']):
                path=self.root/(name+'.s')
                code=('mov $1,%eax\nxor %ebx,%ebx\nint $0x80' if bits==32 else 'mov $60,%eax\nxor %edi,%edi\nsyscall') if index==0 else 'ret'
                path.write_text('.stabs "'+name+'.c",100,0,0,'+name+'\n.text\n.globl '+name+'\n'+name+': '+code+'\n.stabs "'+name+':F1",36,0,0,'+name+'\n.stabs "shared:t1",128,0,0,0\n')
                obj=path.with_suffix('.o'); self.checked(['as','--'+str(bits),path,'-o',obj]);objects.append(obj)
                # Legal oversized input alignment must not insert gaps between HdrSym groups.
                self.checked(['objcopy','--set-section-alignment','.stab=16','--set-section-alignment','.stabstr=16',obj])
            flags=['-m','elf_i386'] if bits==32 else []
            script=self.root/'stabs.ld';script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } .stab : { *(.stab) } .stabstr : { *(.stabstr) } }')
            for placement in [[],['-T',script]]:
                for out,_ in self.both('bald',objects,[*flags,'-e','alpha',*placement]):
                    rows=self.stabs(out)
                    self.assertEqual([(kind,name) for kind,_,name,_ in rows],[(kind,name) for source in ['alpha','longer_beta'] for kind,name in [(100,source+'.c'),(36,source+':F1'),(128,'shared:t1')]])
                    for kind,_,_,value in rows:
                        if kind in [100,36]:self.assertGreater(value,0)
                    self.assertEqual(self.tool([out]).returncode,0)
            for reference in [False,True]:
                result,partial=self.link('bald',objects,[*flags,'-r'],reference=reference,output='partial.o')
                self.assertEqual(result.returncode,0,result.stderr.decode())
                self.assertEqual(len(self.stabs(partial)),6)
                for out,_ in self.both('bald',[partial],[*flags,'-e','alpha']):
                    self.assertEqual(len(self.stabs(out)),6)
                    self.assertEqual(self.tool([out]).returncode,0)
            for out,_ in self.both('bald',objects,[*flags,'-e','alpha','--strip-debug']):
                self.assertNotIn('.stabstr',elf(out)['sections'])
                self.assertNotIn('.stab',elf(out)['sections'])
            for out,_ in self.both('ld.lld',objects,[*flags,'-e','alpha']):
                self.assertNotIn('.stabstr',elf(out)['sections'])
                self.assertEqual(elf(out)['sections']['.stab'][0][6],0)

if __name__=='__main__':
    Elf.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
