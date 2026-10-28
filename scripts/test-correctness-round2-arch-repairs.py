#!/usr/bin/env python3
"""Focused cross-target ELF differentials for the round-2 architecture repairs."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1) if len(sys.argv)>1 else 'target/ci-test/bald-elf').resolve()
REFERENCE=reference_lld('ld.lld')

class ArchRepairs(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='bald-round2-arch-');self.addCleanup(temp.cleanup);self.dir=Path(temp.name)

    def tool(self,*args):
        p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=30)
        self.assertEqual(p.returncode,0,p.stderr)
        return p.stdout

    def asm(self,label,target,source,*flags):
        path=self.dir/(label+'.s');path.write_text(source);obj=path.with_suffix('.o')
        self.tool('llvm-mc','-triple='+target,'-filetype=obj',path,'-o',obj,*flags)
        return obj

    def link(self,tool,objects,*flags,ok=True,gnu=False,label='out'):
        out=self.dir/(label+('.candidate' if tool==BINARY else '.reference'))
        invocation='ld' if gnu else 'ld.lld'
        p=subprocess.run([invocation,*flags,*map(str,objects),'-o',str(out)],executable=str(tool),
            capture_output=True,text=True,timeout=30,env={**os.environ,'BALD_CACHE':'off'})
        if ok:self.assertEqual(p.returncode,0,p.stderr)
        else:self.assertNotEqual(p.returncode,0,p.stderr)
        self.assertNotIn('panicked',p.stderr)
        return out if ok else p.stderr

    def both(self,objects,*flags):
        for tool in (REFERENCE,BINARY):yield self.link(tool,objects,*flags)

    def sections(self,path):
        data=path.read_bytes();wide=data[4]==2;order='<' if data[5]==1 else '>'
        shoff=struct.unpack_from(order+('Q' if wide else 'I'),data,40 if wide else 32)[0]
        entsize,count,names=struct.unpack_from(order+'HHH',data,58 if wide else 46)
        headers=[struct.unpack_from(order+('IIQQQQIIQQ' if wide else 'IIIIIIIIII'),data,shoff+i*entsize) for i in range(count)]
        strings=data[headers[names][4]:headers[names][4]+headers[names][5]]
        return {strings[h[0]:].split(b'\0',1)[0].decode():{'addr':h[3],'data':data[h[4]:h[4]+h[5]],'type':h[1]} for h in headers}

    def test_F851_unbound_riscv_branches_use_their_sites(self):
        obj=self.asm('rv-weak','riscv64','.option norelax\n.option rvc\n.weak w\n.globl _start\n_start: jal w\nbeq a0,a1,w\nc.j w\nc.beqz a0,w\ncall w\nret\n','-mattr=+c')
        texts=[self.sections(out)['.text']['data'] for out in self.both([obj],'-static','-Ttext=0x80000000')]
        self.assertEqual(texts[0],texts[1])

    def test_F869_rv32_branch_displacement_wraps(self):
        obj=self.asm('rv-wrap','riscv32','.option norelax\n.globl _start\n_start: jal far\nret\n')
        texts=[self.sections(out)['.text']['data'] for out in self.both([obj],'-static','-Ttext=0x1000','--image-base=0','--defsym=far=_start+4-0x100000')]
        self.assertEqual(texts[0],texts[1])

    def test_F911_loongarch32_branch_displacement_wraps(self):
        obj=self.asm('la-wrap','loongarch32','.globl _start\n_start: bl far\nbeq $zero,$zero,far\n')
        texts=[self.sections(out)['.text']['data'] for out in self.both([obj],'-static','-Ttext=0x1000','--image-base=0','--defsym=far=0xfffff000')]
        self.assertEqual(texts[0],texts[1])

    def test_F912_lone_got_low_half_demands_its_slot(self):
        obj=self.asm('lone-low','loongarch64','.hidden x\nx: nop\n.globl _start\n_start: ld.d $a0,$a0,%got_pc_lo12(x)\n')
        for out in self.both([obj],'-static'):
            self.assertIn('.got',self.sections(out))
            self.assertTrue(any(self.sections(out)['.got']['data']))

    def test_F849_F850_preemptible_weak_local_exec_policy(self):
        targets=[('x64','x86_64','movq %fs:wt@tpoff,%rax\nret'),('x86','i386','movl %gs:wt@ntpoff,%eax\nret'),
            ('a64','aarch64','movz x3,#:tprel_g1:wt\nret'),('arm','armv7a',' .word wt(TPOFF)\n'),
            ('rv','riscv64','lui a0,%tprel_hi(wt)\nret'),('ppc','powerpc','addis 4,2,wt@tprel@ha\naddi 4,4,wt@tprel@l\nblr'),
            ('ppc64','powerpc64le','addis 4,13,wt@tprel@ha\naddi 4,4,wt@tprel@l\nblr'),('s390','s390x','.quad wt@NTPOFF\n'),
            ('sparc','sparcv9','sethi %tle_hix22(wt),%g1\nxor %g1,%tle_lox10(wt),%g1\nretl\nnop'),
            ('la','loongarch64','lu12i.w $a0,%le_hi20(wt)\nori $a0,$a0,%le_lo12(wt)\njr $ra')]
        for label,target,body in targets:
            with self.subTest(target=target):
                obj=self.asm(label,target,'.weak wt\n.type wt,'+('%' if target=='armv7a' else '@')+'tls_object\n.globl _start\n.text\n_start:\n'+body+'\n.section .tbss,"awT",'+('%' if target=='armv7a' else '@')+'nobits\nmarker: .space 8\n')
                libobj=self.asm(label+'-lib',target,'.globl dummy\n.text\ndummy: .byte 0\n')
                lib=self.link(REFERENCE,[libobj],'-shared',label=label+'-lib')
                for tool in (REFERENCE,BINARY):
                    self.assertIn('recompile with -fPIC',self.link(tool,[obj,lib],'-pie',ok=False,label=label+'-pie'))
                    self.link(tool,[obj,lib],'-no-pie',label=label+'-nopie')
                    self.link(tool,[obj],'-pie',label=label+'-staticpie')

    def test_F852_explicit_dynamic_weak_without_interpreter(self):
        obj=self.asm('dynamic-weak','x86_64','.weak wd\n.globl _start\n_start: movq wd@GOTPCREL(%rip),%rax\nret\n.data\n.quad wd\n')
        for out in self.both([obj],'-pie','-z','dynamic-undefined-weak'):
            dump=self.tool('llvm-readelf','-r','--dyn-syms',out)
            self.assertIn('R_X86_64_GLOB_DAT',dump);self.assertIn('R_X86_64_64',dump)
            self.assertRegex(dump,r'WEAK\s+DEFAULT\s+UND\s+wd')

    def test_F853_GNU_x86_weak_IE_is_local_exec_zero(self):
        for target,body in [('x86_64','movq wt@gottpoff(%rip),%rcx\nret'),('i386','movl wt@indntpoff,%eax\nret')]:
            obj=self.asm('gnu-ie-'+target,target,'.weak wt\n.type wt,@tls_object\n.globl _start\n_start: '+body+'\n')
            libobj=self.asm('gnu-ie-lib-'+target,target,'.globl dummy\ndummy: .byte 0\n')
            lib=self.link(REFERENCE,[libobj],'-shared',label='ie-lib-'+target)
            for mode in ('-pie','-no-pie'):
                out=self.link(BINARY,[obj,lib],mode,gnu=True,label='gnu-ie-'+target+mode)
                dump=self.tool('llvm-readelf','-r','--dyn-syms',out)
                self.assertNotIn('wt',dump)
                if target=='x86_64':self.assertIn('movq\t$0x0',self.tool('llvm-objdump','-d',out))

    def test_F854_i386_weak_GD_relaxes_away_tls_get_addr(self):
        obj=self.asm('i386-gd','i386','.weak wt\n.type wt,@tls_object\n.globl _start\n_start: leal wt@tlsgd(,%ebx,1),%eax\ncall ___tls_get_addr@PLT\nret\n.section .tbss,"awT",@nobits\nmarker: .space 8\n')
        libobj=self.asm('i386-gd-lib','i386','.globl dummy\ndummy: ret\n');lib=self.link(REFERENCE,[libobj],'-shared',label='gd-lib')
        for mode in ('-pie','-no-pie'):
            for out in self.both([obj,lib],mode):
                dump=self.tool('llvm-readelf','-r',out)
                self.assertNotIn('___tls_get_addr',dump);self.assertIn('R_386_TLS_TPOFF',dump)
            out=self.link(BINARY,[obj,lib],mode,gnu=True,label='gnu-gd')
            self.assertNotIn('wt',self.tool('llvm-readelf','-r',out))
            self.assertIn('addl\t$0x0',self.tool('llvm-objdump','-d',out))

    def test_F866_shared_weak_dtpoff_is_zero(self):
        obj=self.asm('dtpoff','x86_64','.weak wt\n.type wt,@tls_object\n.data\n.quad wt@DTPOFF\n.long wt@DTPOFF\n.section .tdata,"awT",@progbits\nmarker: .quad 1\n')
        for out in self.both([obj],'-shared'):
            self.assertEqual(self.sections(out)['.data']['data'],bytes(12))
        provider=self.asm('dtpoff-provider','x86_64','.weak wt\n.type wt,@tls_object\n.section .tdata,"awT",@progbits\nwt: .quad 1\n')
        dso=self.link(REFERENCE,[provider],'-shared',label='dtpoff-provider')
        self.link(BINARY,[obj,dso],'-shared',ok=False)

    def test_F848_LoongArch_weak_IE_really_returns_zero(self):
        obj=self.asm('la-ie','loongarch64','.weak wt\n.type wt,@tls_object\n.globl _start\n_start: pcalau12i $a0,%ie_pc_hi20(wt)\nld.d $a0,$a0,%ie_pc_lo12(wt)\nandi $a0,$a0,255\nli.w $a7,93\nsyscall 0\n.section .tbss,"awT",@nobits\nm: .space 8\n')
        for flags in (('-static',),('-pie','--no-dynamic-linker')):
            for out in self.both([obj],*flags):
                p=subprocess.run(['qemu-loongarch64-static',str(out)],capture_output=True,timeout=10)
                self.assertEqual(p.returncode,0,p.stderr)
            out=self.link(BINARY,[obj],*flags,gnu=True,label='gnu-la-ie')
            self.assertEqual(subprocess.run(['qemu-loongarch64-static',str(out)],timeout=10).returncode,0)

    def test_F848_PPC32_weak_IE_is_relocated(self):
        obj=self.asm('ppc-ie','powerpc','.weak wt\n.type wt,@tls_object\n.globl _start\n_start: lwz 9,wt@got@tprel(30)\nadd 9,9,wt@tls\nblr\n.section .tbss,"awT",@nobits\nm: .space 8\n')
        texts=[self.sections(out)['.text']['data'] for out in self.both([obj],'-pie','--no-dynamic-linker')]
        self.assertEqual(texts[0],texts[1])

    def test_F848_SPARC_weak_IE_loads_its_zero_slot(self):
        obj=self.asm('sparc-ie','sparcv9','.weak wt\n.type wt,@tls_object\n.globl _start\n_start: sethi %pc22(_GLOBAL_OFFSET_TABLE_-4),%l7\ncall .+8\nadd %l7,%pc10(_GLOBAL_OFFSET_TABLE_+4),%l7\nadd %l7,%o7,%l7\nsethi %tie_hi22(wt),%l1\nadd %l1,%tie_lo10(wt),%l1\nldx [%l7+%l1],%o0,%tie_ldx(wt)\ncmp %o0,0\nmovne %xcc,1,%o0\nmov 1,%g1\nta 0x6d\n.section .tbss,"awT",@nobits\nm: .space 8\n')
        for mode in ('-static','-pie'):
            for gnu in (False,True):
                out=self.link(BINARY,[obj],mode,'--no-dynamic-linker',gnu=gnu,label='sparc-ie-'+mode+str(gnu))
                self.assertEqual(subprocess.run(['qemu-sparc64-static',str(out)],timeout=10).returncode,0)

    def test_F848_LoongArch_weak_GD_and_absolute_IE_slots_are_valid(self):
        forms=(('gd','pcalau12i $a0,%gd_pc_hi20(wt)\naddi.d $a0,$a0,%got_pc_lo12(wt)\nld.d $a0,$a0,8\n'),
            ('absolute-ie','lu12i.w $a0,%ie_hi20(wt)\nori $a0,$a0,%ie_lo12(wt)\nld.d $a0,$a0,0\n'))
        for label,body in forms:
            obj=self.asm('la-'+label,'loongarch64','.weak wt\n.type wt,@tls_object\n.globl _start\n_start:\n'+body+'sltu $a0,$zero,$a0\nli.w $a7,93\nsyscall 0\n.section .tbss,"awT",@nobits\nm: .space 8\n')
            for out in self.both([obj],'-static','--image-base=0x10000'):
                self.assertEqual(subprocess.run(['qemu-loongarch64-static',str(out)],timeout=10,capture_output=True).returncode,0)
            out=self.link(BINARY,[obj],'-static','--image-base=0x10000',gnu=True,label='gnu-la-'+label)
            self.assertEqual(subprocess.run(['qemu-loongarch64-static',str(out)],timeout=10,capture_output=True).returncode,0)

    def test_F872_PPC64_calls_that_need_TOC_restore_require_nop(self):
        for triple in ('powerpc64le','powerpc64'):
            local=self.asm('local-call-'+triple,triple,'.abiversion 2\n.globl _start\n.type _start,@function\n_start: bl target\nblr\n.size _start,.-_start\n.globl target\n.type target,@function\ntarget: .localentry target,1\nblr\n.size target,.-target\n')
            for tool in (REFERENCE,BINARY):self.assertIn('nop',self.link(tool,[local],ok=False))
            provider=self.asm('provider-'+triple,triple,'.abiversion 2\n.globl target\n.type target,@function\ntarget: blr\n')
            dso=self.link(REFERENCE,[provider],'-shared',label='provider-'+triple)
            caller=self.asm('tail-'+triple,triple,'.abiversion 2\n.globl _start\n.type _start,@function\n_start: b target\n')
            for tool in (REFERENCE,BINARY):self.assertIn('nop',self.link(tool,[caller,dso],ok=False))
            recursive=self.asm('recursive-'+triple,triple,'.abiversion 2\n.globl recur\n.type recur,@function\nrecur: bl recur\nblr\n.size recur,.-recur\n')
            for out in self.both([recursive],'-shared'):self.assertIn('.text',self.sections(out))

    def test_F878_PPC32_emitted_PLT_addends_follow_each_got2(self):
        obj=self.asm('got2','powerpc','.section .adjust,"ax",@progbits\nbl foo+0x8000@plt\n.section .got2,"aw",@progbits\n.long 0\n')
        for out in self.both([obj,obj],'-shared','--emit-relocs'):
            rows=self.tool('llvm-readelf','-r',out)
            self.assertRegex(rows,r'R_PPC_PLTREL24\s+\S+\s+foo \+ 8000')
            self.assertRegex(rows,r'R_PPC_PLTREL24\s+\S+\s+foo \+ 8004')

    def test_F881_PPC64_ignores_32bit_only_GNU_attributes(self):
        for triple in ('powerpc64le','powerpc64','powerpc'):
            objects=[self.asm('attr-'+triple+str(i),triple,'.text\n.globl f'+str(i)+'\nf'+str(i)+': nop\n.gnu_attribute 12,'+str(i)+'\n.gnu_attribute 8,'+str(i)+'\n') for i in (1,2)]
            if triple=='powerpc':self.assertIn('small-struct',self.link(BINARY,objects,gnu=True,ok=False))
            else:
                out=self.link(BINARY,objects,gnu=True)
                attrs=self.tool('llvm-readelf','-A',out)
                self.assertNotIn('Struct_Return',attrs);self.assertNotIn('Vector',attrs)

    def test_F913_ARM_weak_PLT_branch_gets_range_thunk(self):
        obj=self.asm('arm-weak','armv7a','.weak w\n.globl _start\n_start: b w\nbl bar\n')
        provider=self.asm('arm-provider','armv7a','.globl bar\n.type bar,%function\nbar: bx lr\n')
        dso=self.link(REFERENCE,[provider],'-shared',label='arm-provider')
        script=self.dir/'arm.ld';script.write_text('PHDRS { all PT_LOAD FILEHDR PHDRS; } SECTIONS { .text 0x2000000 : { *(.text) } :all .plt 0x4000100 : { *(.plt) } :all }\n')
        for out in self.both([obj,dso],'-T',script,'--no-check-sections'):
            dump=self.tool('llvm-objdump','-d',out)
            self.assertGreater(len(self.sections(out)['.text']['data']),16)

    def test_F867_s390_absolute_IE_uses_relative_got_address(self):
        obj=self.asm('s390-ie','s390x','.data\nsite: .quad 0\n.reloc site,R_390_TLS_IE64,a\n.section .tdata,"awT",@progbits\n.globl a\na: .quad 1\n')
        for mode in ('-shared','-pie'):
            for out in self.both([obj],mode):
                dump=self.tool('llvm-readelf','-r',out)
                self.assertIn('R_390_RELATIVE',dump)
                relative=int(re.search(r'R_390_RELATIVE\s+([0-9a-f]+)',dump)[1],16)
                got=self.sections(out)['.got']
                self.assertTrue(got['addr']<=relative<got['addr']+len(got['data']))
                if mode=='-shared':
                    slot=int(re.search(r'^([0-9a-f]+)\s+[0-9a-f]+\s+R_390_TLS_TPOFF',dump,re.M)[1],16)
                    self.assertEqual(relative,slot)

    def test_F870_ppc_toc_follows_got_under_script(self):
        obj=self.asm('toc','powerpc64le','.text\n.globl _start\n_start: addis 2,12,.TOC.-_start@ha\naddi 2,2,.TOC.-_start@l\nld 3,.LC0@toc(2)\nblr\n.data\nv: .quad 1\n.section .toc,"aw",@progbits\n.LC0: .tc v[TC],v\n')
        script=self.dir/'toc.ld';script.write_text('SECTIONS { .text : { *(.text*) } }\n')
        for out in self.both([obj],'-T',script):
            sections=self.sections(out);self.assertLessEqual(sections['.got']['addr'],sections['.toc']['addr'])

    def test_F882_ARM_first_explicit_VFP_args_decides_float_header(self):
        for first,second,expected in ((1,None,0x400),(1,3,0x400),(None,2,0),(0,None,0x200)):
            inputs=[]
            for i,value in enumerate((first,second)):
                inputs.append(self.asm('float'+str(i),'armv7a','.text\n.globl f'+str(i)+'\nf'+str(i)+': bx lr\n'+('' if value is None else '.eabi_attribute 28,'+str(value)+'\n')))
            for out in self.both(inputs,'-shared'):
                flags=struct.unpack_from('<I',out.read_bytes(),36)[0]
                self.assertEqual(flags&0x600,expected)

    def test_F883_LLD_rejects_old_LoongArch_object_ABI(self):
        obj=self.asm('abi','loongarch64','.globl _start\n_start: nop\n')
        old=self.dir/'old.o';data=bytearray(obj.read_bytes());struct.pack_into('<I',data,48,3);old.write_bytes(data)
        for tool in (REFERENCE,BINARY):self.assertIn('ABI version',self.link(tool,[old],ok=False))
        self.link(BINARY,[old],gnu=True)

    def test_F914_Thumb_weak_relative_operands_use_the_site(self):
        obj=self.asm('thumb-relative','thumbv7a','.syntax unified\n.weak t\n.type t,%function\n.text\n.globl _start\n_start:\n.inst.w 0xf85f0004\n.reloc 0,R_ARM_THM_PC12,t\nmovw r0,:lower16:t-.\nmovt r0,:upper16:t-.\n.word t-.\n')
        texts=[self.sections(out)['.text']['data'] for out in self.both([obj])]
        self.assertEqual(texts[0],texts[1])

if __name__=='__main__':unittest.main()
