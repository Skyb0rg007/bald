#!/usr/bin/env python3
"""F860: malformed ELF inputs and valid controls against the pinned LLD."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1) if len(sys.argv)>1 else 'target/ci-test/bald-elf').resolve()
REFERENCE=reference_lld('ld.lld')


class MalformedElf(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='bald-f860-');self.addCleanup(temp.cleanup);self.dir=Path(temp.name)

    def asm(self,name,source,target='x86_64'):
        src=self.dir/(name+'.s');src.write_text(source);obj=src.with_suffix('.o')
        p=subprocess.run(['llvm-mc','-triple='+target,'-filetype=obj',str(src),'-o',str(obj)],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);return obj

    def link(self,tool,inputs,*flags,ok=True,gnu=False,label='out'):
        out=self.dir/(label+('.bald' if tool==BINARY else '.lld'))
        p=subprocess.run(['ld' if gnu else 'ld.lld',*flags,*map(str,inputs),'-o',str(out)],executable=str(tool),capture_output=True,text=True,timeout=30,env={**os.environ,'BALD_CACHE':'off'})
        self.assertNotIn('panicked',p.stderr)
        if ok:self.assertEqual(p.returncode,0,p.stderr)
        else:self.assertNotEqual(p.returncode,0,p.stderr)
        return out

    def sections(self,data):
        shoff=struct.unpack_from('<Q',data,40)[0];stride,count=struct.unpack_from('<HH',data,58)
        return [(shoff+i*stride,struct.unpack_from('<IIQQQQIIQQ',data,shoff+i*stride)) for i in range(count)]

    def section(self,data,kind):return next((at,h) for at,h in self.sections(data) if h[1]==kind)

    def patched(self,path,label,mutate):
        data=bytearray(path.read_bytes());mutate(data);out=self.dir/label;out.write_bytes(data);return out

    def bad(self,inputs,*flags):
        for tool in (REFERENCE,BINARY):self.link(tool,inputs,*flags,ok=False)

    def test_link_order_link_must_name_an_input_section(self):
        obj=self.asm('linkorder','.globl _start\n_start: ret\n.section .ordered,"ao",@progbits,.text\n.quad 0\n')
        def corrupt(data):
            at,_=next((at,h) for at,h in self.sections(data) if h[2]&0x80)
            struct.pack_into('<I',data,at+40,0xffffffff)
        self.bad([self.patched(obj,'bad-link.o',corrupt)])
        for tool in (REFERENCE,BINARY):self.link(tool,[obj])

    def test_symbol_binding_rejects_reserved_values_and_keeps_GNU_unique(self):
        obj=self.asm('binding','.globl _start\n_start: ret\n.data\n.globl x\n.type x,@object\nx: .quad 1\n')
        def binding(value):
            def edit(data):
                _,h=self.section(data,2);index=h[7];data[h[4]+index*24+4]=(value<<4)|(data[h[4]+index*24+4]&15)
            return edit
        self.bad([self.patched(obj,'bad-binding.o',binding(9))])
        for value in (1,2,10):
            control=self.patched(obj,'binding'+str(value)+'.o',binding(value))
            for tool in (REFERENCE,BINARY):self.link(tool,[control])

    def test_common_alignment_has_LLD_bounds_and_GNU_control(self):
        obj=self.asm('common','.globl _start\n_start: ret\n.comm x,4,8\n')
        def alignment(value):
            def edit(data):
                _,h=self.section(data,2)
                for i in range(h[5]//24):
                    offset=h[4]+i*24
                    if struct.unpack_from('<H',data,offset+6)[0]==0xfff2:struct.pack_into('<Q',data,offset+8,value)
            return edit
        for value in (0,3,1<<32,1<<33):
            self.bad([self.patched(obj,'common'+str(value)+'.o',alignment(value))])
        for tool in (REFERENCE,BINARY):self.link(tool,[obj])
        control=self.patched(obj,'gnu-common.o',alignment(0));self.link(BINARY,[control],gnu=True)

    def plain_dso(self):
        obj=self.asm('provider','.globl f\n.type f,@function\nf: ret\n')
        return self.link(REFERENCE,[obj],'-shared',label='provider')

    def test_dso_local_symbol_must_precede_sh_info(self):
        dso=self.plain_dso();obj=self.asm('empty','.globl _start\n_start: ret\n')
        def corrupt(data):
            _,h=self.section(data,11);offset=h[4]+h[7]*24+4;data[offset]&=15
        self.bad([obj,self.patched(dso,'bad-local.so',corrupt)])
        for tool in (REFERENCE,BINARY):self.link(tool,[obj,dso])

    def test_version_symbols_require_their_symbol_table(self):
        obj=self.asm('versym','.section .gnu.version,"a",@progbits\n.short 0\n')
        def corrupt(data):
            for at,h in self.sections(data):
                if h[1]==2:struct.pack_into('<I',data,at+4,1)
                if h[1]==1 and h[5]==2:struct.pack_into('<I',data,at+4,0x6fffffff)
        self.bad([self.patched(obj,'no-symtab.o',corrupt)])

    def versioned_dso(self):
        provider=self.asm('version-provider','.globl f\n.type f,@function\nf: ret\n')
        script=self.dir/'version.map';script.write_text('V { global: f; };\n')
        lib=self.link(REFERENCE,[provider],'-shared','--version-script='+str(script),label='version-provider')
        consumer=self.asm('version-consumer','.globl g\ng: call f@PLT\nret\n')
        return self.link(REFERENCE,[consumer,lib],'-shared',label='version-consumer')

    def test_verneed_ranges_and_names_are_checked_before_symbol_lookup(self):
        dso=self.versioned_dso();obj=self.asm('main','.globl _start\n_start: ret\n')
        for field in ('section','aux','name'):
            def corrupt(data):
                at,h=self.section(data,0x6ffffffe)
                if field=='section':struct.pack_into('<Q',data,at+24,0xffffffff)
                elif field=='aux':struct.pack_into('<I',data,h[4]+8,0xffffffff)
                else:
                    aux=struct.unpack_from('<I',data,h[4]+8)[0];struct.pack_into('<I',data,h[4]+aux+8,0xffffffff)
            self.bad([obj,self.patched(dso,'bad-'+field+'.so',corrupt)])
        for tool in (REFERENCE,BINARY):self.link(tool,[obj,dso])

    def test_i386_TLSDESC_relaxation_requires_eax(self):
        for reg,ok in (('ecx',False),('eax',True)):
            obj=self.asm('tls-'+reg,'.globl _start\n_start: leal x@tlsdesc(%ebx),%'+reg+'\ncall *x@tlscall(%eax)\nret\n.section .tbss,"awT",@nobits\n.globl x\n.type x,@tls_object\nx: .space 4\n','i386')
            for tool in (REFERENCE,BINARY):self.link(tool,[obj],ok=ok)
            for tool in (REFERENCE,BINARY):self.link(tool,[obj],'-shared')
            self.link(BINARY,[obj],gnu=True)


if __name__=='__main__':unittest.main()
