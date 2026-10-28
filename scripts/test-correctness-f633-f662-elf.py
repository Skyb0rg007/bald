#!/usr/bin/env python3
"""Focused architectural and personality differential regressions F633–F662."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class ArchitectureRepairs(Audit):
    def good(self, flavor, objects, flags=(), reference=False):
        result, path = self.link(flavor, objects, flags, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr)
        return elf(path)

    def test_f637_cmse_does_not_request_execstack(self):
        source = self.root/'secure.c'
        source.write_text('int __attribute__((cmse_nonsecure_entry)) e1(int x){return x+1;} void _start(void){e1(0);}')
        obj = self.root/'secure.o'
        self.checked(['clang','--target=thumbv8m.main-none-eabi','-mcmse','-O1','-c',source,'-o',obj])
        result = self.good('bald',[obj],['--section-start=.gnu.sgstubs=0x80000','-z','max-page-size=4096'])
        self.assertEqual([p[1] for p in result['programs'] if p[0]==0x6474e551], [6])

    def test_f640_noncanonical_import_debug_value_is_zero(self):
        for arch, call in [('riscv64','call u'),('aarch64','bl u'),('x86_64','call u')]:
            obj = self.obj('plt-'+arch,'.text\n.globl h\nh: '+call+'\nret\n.section .debug_info,"",@progbits\n.quad u\n',arch+'-linux-gnu')
            for reference in [True,False]:
                result=self.good('ld.lld',[obj],['-shared'],reference)
                self.assertEqual(result['sections']['.debug_info'][1],bytes(8),(arch,reference))

    def test_f643_pie_does_not_gp_relax(self):
        obj=self.obj('gp','''.option norelax
.globl _start
_start: la gp,__global_pointer$
.option relax
lla a0,value
lw a0,0(a0)
ret
.data
value: .word 7
''','riscv64-linux-gnu')
        result=self.good('bald',[obj],['-pie'])
        text=result['sections']['.text'][1]
        # Only the explicit gp initialization may write/read gp. The data
        # address/load after its two instructions cannot use gp as rs1.
        for offset in range(8,len(text)-3,4):
            instruction=struct.unpack_from('<I',text,offset)[0]
            self.assertNotEqual((instruction>>15)&31,3)

    def test_f644_riscv_property_and_and_missing_input(self):
        def prop(name,bits):
            note='' if bits is None else '.section .note.gnu.property,"a",@note\n.p2align 3\n.word 4,16,5\n.asciz "GNU"\n.word 0xc0000000,4,'+str(bits)+',0\n'
            return self.obj(name,note+'.text\n.globl '+name+'\n'+name+': ret\n','riscv64-linux-gnu')
        for bits in [1,2,None,5]:
            objects=[prop('p3',3),prop('other',bits)]
            for reference in [True,False]:
                r,p=self.link('ld.lld',objects,['-e','0'],reference=reference)
                self.assertEqual(r.returncode==0,bits!=5,r.stderr)
                if bits!=5:
                    notes=elf(p)['sections'].get('.note.gnu.property')
                    if bits is None:self.assertIsNone(notes)
                    else:self.assertEqual(struct.unpack_from('<I',notes[1],24)[0],bits)

    def test_f647_misaligned_branch_truncation(self):
        for instruction in ['b T','bl T','tbz x0,1,T']:
            obj=self.obj('branch','.globl _start\n_start: '+instruction+'\n','aarch64-linux-gnu')
            outputs=[self.good('ld.lld',[obj],['--defsym','T=0x10000006','-Ttext=0x10000000'],r) for r in [True,False]]
            self.assertEqual(outputs[0]['sections']['.text'][1],outputs[1]['sections']['.text'][1])

    def test_f648_zero_pages_are_gnu_defaults_only(self):
        obj=self.obj('page','.globl _start\n_start: ret\n')
        for option in ['max-page-size','common-page-size']:
            for flavor in ['bald','ld.lld']:
                for reference in [True,False]:
                    r,_=self.link(flavor,[obj],['-z',option+'=0'],reference=reference)
                    self.assertEqual(r.returncode==0,flavor=='bald',r.stderr)

    def test_f649_pauth_property_is_rejected_instead_of_lost(self):
        obj=self.obj('pauth','.section .note.gnu.property,"a",@note\n.p2align 3\n.word 4,24,5\n.asciz "GNU"\n.word 0xc0000001,16\n.quad 0x10000002,1\n.text\n.globl _start\n_start: ret\n','aarch64-linux-gnu')
        r,_=self.link('ld.lld',[obj])
        self.assertNotEqual(r.returncode,0)
        self.assertIn(b'PAuth',r.stderr)

    def test_f650_ignored_undefined_relative_sites(self):
        for instruction in ['bl und','b und','adr x0,und','ldr x0,und']:
            obj=self.obj('undefined','.globl _start\n_start: '+instruction+'\n','aarch64-linux-gnu')
            outputs=[self.good('ld.lld',[obj],['-z','undefs'],r) for r in [True,False]]
            self.assertEqual(outputs[0]['sections']['.text'][1],outputs[1]['sections']['.text'][1])
        for instruction in ['b.eq weak','cbz x0,weak','tbz x0,1,weak']:
            obj=self.obj('weak-branch','.globl _start\n.weak weak\n_start: '+instruction+'\n','aarch64-linux-gnu')
            data=self.good('bald',[obj])['sections']['.text'][1]
            word=struct.unpack_from('<I',data)[0]
            self.assertEqual((word>>5)&(0x3fff if instruction.startswith('tbz') else 0x7ffff),0)

    def test_f652_static_dtprel_debug_word(self):
        obj=self.obj('dtprel','.text\n.globl _start\n_start: ret\n.section .tdata,"awT",@progbits\n.quad 1,2\n.type tv,@tls_object\ntv: .quad 3\n.section .debug_info,"",@progbits\n.xword tv+7\n.reloc 0,R_AARCH64_TLS_DTPREL64,tv+7\n','aarch64-linux-gnu')
        for reference in [True,False]:
            output=self.good('ld.lld',[obj],reference=reference)
            self.assertEqual(struct.unpack_from('<Q',output['sections']['.debug_info'][1])[0],23)

    def test_f653_nonpie_undefined_weak_words(self):
        for arch,ret,word in [('aarch64','ret','.quad'),('armv7','bx lr','.word'),('i386','ret','.long'),('powerpc64le','blr','.quad'),('s390x','br %r14','.quad')]:
            obj=self.obj('weak-'+arch,'.text\n.globl _start\n_start: '+ret+'\n.data\n'+word+' wk\n'+word+' wk+8\n.weak wk\n',arch+'-linux-gnu')
            provider=self.obj('dso-'+arch,'.text\n.globl other\nother: '+ret+'\n',arch+'-linux-gnu')
            r,dso=self.link('ld.lld',[provider],['-shared'],output='libother.so',reference=True)
            self.assertEqual(r.returncode,0,r.stderr)
            for reference in [True,False]:
                output=self.good('ld.lld',[obj,dso],['-no-pie'],reference)
                size=4 if word!='.quad' else 8
                byteorder='big' if output['endian']=='>' else 'little'
                self.assertEqual(int.from_bytes(output['sections']['.data'][1][:size],byteorder),0)
                self.assertEqual(int.from_bytes(output['sections']['.data'][1][size:2*size],byteorder),8)
                self.assertFalse(any(name in output['sections'] for name in ['.rela.dyn','.rel.dyn']))

    def test_f654_tls_initial_exec_relaxes_despite_no_relax(self):
        obj=self.obj('ie','.globl _start\n_start: adrp x2,:gottprel:tv+16\nldr x2,[x2,:gottprel_lo12:tv+16]\n.section .tbss,"awT",@nobits\n.space 32\ntv: .space 32\n','aarch64-linux-gnu')
        outputs=[self.good('ld.lld',[obj],['--no-relax'],r) for r in [True,False]]
        self.assertEqual(outputs[0]['sections']['.text'][1],outputs[1]['sections']['.text'][1])


if __name__=='__main__':unittest.main()
