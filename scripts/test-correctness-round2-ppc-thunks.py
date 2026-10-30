#!/usr/bin/env python3
"""PPC64 TOC-overflow and pre-Power10 thunk/stub regression witnesses."""
import os
from pathlib import Path
import struct
import shutil
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1) if len(sys.argv)>1 else 'target/release/bald').resolve()
ENV={**os.environ,'BALD_CACHE':'off'}

class PpcThunks(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-round2-ppc-thunks-');self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name)
        for mode in ['ld','ld.lld']:(self.d/mode).symlink_to(BINARY)

    def tool(self,args):
        p=subprocess.run(list(map(str,args)),cwd=self.d,env=ENV,capture_output=True,text=True,timeout=60)
        self.assertEqual(p.returncode,0,f'{args}\n{p.stderr}');return p.stdout

    def asm(self,name,source,triple):
        path=self.d/(name+'.s');path.write_text(source);out=path.with_suffix('.o')
        self.tool(['llvm-mc','-triple='+triple,'-mcpu=pwr10','-filetype=obj',path,'-o',out]);return out

    def sections(self,path):
        data=path.read_bytes();order='<' if data[5]==1 else '>'
        off=struct.unpack_from(order+'Q',data,40)[0];size,count,names=struct.unpack_from(order+'HHH',data,58)
        headers=[struct.unpack_from(order+'IIQQQQIIQQ',data,off+i*size) for i in range(count)]
        strings=data[headers[names][4]:headers[names][4]+headers[names][5]]
        return {strings[h[0]:].split(b'\0',1)[0].decode():(h[3],data[h[4]:h[4]+h[5]],order) for h in headers if h[1]!=8}

    def run_power9(self,path):
        name='qemu-ppc64le' if path.read_bytes()[5]==1 else 'qemu-ppc64'
        qemu=shutil.which(name+'-static') or shutil.which(name)
        self.assertIsNotNone(qemu, f'{name} is required; install qemu-user or qemu-user-static')
        p=subprocess.run([qemu,'-cpu','power9',str(path)],capture_output=True,timeout=10)
        self.assertEqual(p.returncode,7,p.stderr)

    def test_F871_TOC_overflow_sizes_and_emits_full_64bit_thunks(self):
        source='''.abiversion 2
.section .text.callee,"ax",@progbits
.globl callee
.type callee,@function
callee:
.localentry callee,1
blr
.section .text.caller1,"ax",@progbits
.globl _start
_start: bl callee
nop
blr
.section .text.caller2,"ax",@progbits
.globl caller2
caller2: bl callee
nop
blr
.section .got,"aw",@progbits
.quad .TOC.
'''
        script=self.d/'layout.ld';script.write_text('PHDRS { callee PT_LOAD FLAGS(5); caller1 PT_LOAD FLAGS(5); caller2 PT_LOAD FLAGS(5); got PT_LOAD FLAGS(6); } SECTIONS { .text.callee 0x10010000 : { *(.text.callee) } :callee .text.caller1 0x20020000 : { *(.text.caller1) } :caller1 .text.caller2 0x520020000 : { *(.text.caller2) } :caller2 .got 0x520020040 : { *(.got) } :got }')
        for triple in ['powerpc64le','powerpc64']:
            obj=self.asm('toc'+triple,source,triple)
            for linker,label in [(self.d/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]:
                out=self.d/(label+triple);self.tool([linker,'-T',script,obj,'-o',out])
                self.assertLess(out.stat().st_size,1<<20)
                if label=='candidate':
                    found=0
                    for name,(addr,data,order) in self.sections(out).items():
                        if not name.startswith('.text.caller'):continue
                        words=list(struct.unpack(order+str(len(data)//4)+'I',data[:len(data)//4*4]))
                        for i in range(len(words)-6):
                            if words[i]==0xf8410018 and words[i+1]&0xffff0000==0x3d800000:
                                w=words[i+1:i+7]
                                delta=((w[0]&0xffff)<<48)|((w[1]&0xffff)<<32)|((w[3]&0xffff)<<16)|(w[4]&0xffff)
                                self.assertEqual((delta+0x520028040)&((1<<64)-1),0x10010000)
                                self.assertEqual(w[5],0x7d8c1214);found+=1
                    self.assertEqual(found,2)

    def notoc_object(self,triple,extra=''):
        return self.asm('notoc'+triple,'''.abiversion 2
.text
.globl _start
.type _start,@function
_start:
.localentry _start,1
bl t@notoc
li 0,1
sc
.globl t
.type t,@function
t: addis 2,12,.TOC.-t@ha
addi 2,2,.TOC.-t@l
.localentry t,.-t
addis 4,2,v@toc@ha
lwz 3,v@toc@l(4)
blr
.data
v: .long 7
'''+extra,triple)

    def test_F879_explicit_legacy_local_thunks_run_on_Power9(self):
        for triple in ['powerpc64le','powerpc64']:
            obj=self.notoc_object(triple)
            for flag in ['--power10-stubs=no','--no-power10-stubs']:
                for linker,label in [(self.d/'ld.lld','candidate-lld'),(self.d/'ld','candidate-gnu'),(reference_lld('ld.lld'),'reference')]:
                    out=self.d/(label+triple+flag[2:]);self.tool([linker,obj,flag,'-o',out]);self.run_power9(out)
            out=self.d/('gnu-auto'+triple);self.tool([self.d/'ld',obj,'-o',out]);self.run_power9(out)
            # Default LLD auto and explicit yes still use the compact Power10 path.
            for flag in [[],['--power10-stubs=yes']]:
                out=self.d/('lld-auto'+triple);self.tool([self.d/'ld.lld',obj,*flag,'-o',out])
                self.assertRegex(self.tool(['llvm-objdump','-d','--mcpu=pwr10',out]),r'paddi\s+12, 0, .*1')

    def test_F879_GNU_auto_tracks_input_Power10_relocations(self):
        obj=self.notoc_object('powerpc64le', '.text\nunused: pla 3,v@pcrel\nblr\n')
        out=self.d/'gnu-auto-p10';self.tool([self.d/'ld',obj,'-o',out])
        dump=self.tool(['llvm-objdump','-d','--mcpu=pwr10',out])
        self.assertGreaterEqual(dump.count('paddi'),2)

    def test_F879_legacy_IFUNC_call_and_address_stubs_run_on_Power9(self):
        for triple in ['powerpc64le','powerpc64']:
            obj=self.asm('ifunc'+triple,''' .abiversion 2
.text
.globl _start
.type _start,@function
_start:
.localentry _start,1
lis 9,__rela_iplt_start@ha
addi 9,9,__rela_iplt_start@l
ld 10,0(9)
ld 12,16(9)
mtctr 12
bctrl
std 3,0(10)
bl f@notoc
li 0,1
sc
.globl f
.type f,@gnu_indirect_function
f: lis 3,t@ha
addi 3,3,t@l
blr
.type t,@function
t: addis 2,12,.TOC.-t@ha
addi 2,2,.TOC.-t@l
.localentry t,.-t
addis 4,2,v@toc@ha
lwz 3,v@toc@l(4)
blr
.data
v: .long 7
''',triple)
            for linker,label in [(self.d/'ld','candidate-gnu'),(self.d/'ld.lld','candidate-lld')]:
                out=self.d/(label+triple+'-ifunc');self.tool([linker,obj,'--power10-stubs=no','-o',out]);self.run_power9(out)

    def test_F879_legacy_PLT_twins_use_shared_capture_tail(self):
        for triple in ['powerpc64le','powerpc64']:
            obj=self.asm('import'+triple,'.abiversion 2\n.globl _start\n_start: bl f@notoc\nli 0,1\nsc\n',triple)
            libobj=self.asm('provider'+triple,'.abiversion 2\n.globl f\n.type f,@function\nf: li 3,7\nblr\n',triple)
            lib=self.d/('lib'+triple+'.so');self.tool([reference_lld('ld.lld'),'-shared',libobj,'-o',lib])
            for mode in ['ld','ld.lld']:
                out=self.d/(mode+triple+'-plt');self.tool([self.d/mode,obj,lib,'--power10-stubs=no','-o',out])
                sections=self.sections(out);addr,data,order=sections['.glink']
                words=list(struct.unpack(order+str(len(data)//4)+'I',data))
                self.assertNotIn(0x04100000,[w&0xffff0000 for w in words])
                # Last32 bytes are the shared helper: captured PC -> literal -> slot.
                self.assertEqual(words[-8:-2],[0x7d8802a6,0x7c0803a6,0xe96c0000,0x7d8c582a,0x7d8903a6,0x4e800420])
                # The twin occupies16 bytes, calls that tail, and embeds slot-PC.
                twin=len(data)-32-16;here=addr+twin
                a,b=struct.unpack_from(order+'II',data,twin)
                self.assertEqual(a,0x7c0802a6)
                disp=(b&0x03fffffc);disp-=0x04000000 if disp&0x02000000 else 0
                self.assertEqual(here+4+disp,addr+len(data)-32)
                literal=struct.unpack_from(order+'Q',data,twin+8)[0]
                self.assertEqual((here+8+literal)&((1<<64)-1),sections['.plt'][0]+16)

if __name__=='__main__':unittest.main()
