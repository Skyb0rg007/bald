#!/usr/bin/env python3
"""Independent metadata decoding and reference comparisons."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64
from correctness_elf_support import Elf
from reference_lld import reference_lld
BALD=str(Path(sys.argv.pop(1)).resolve())


class Contracts(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        t=tempfile.TemporaryDirectory(prefix='bald-sixth-');self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        for name in ('ld','ld.bfd','ld.lld'):(self.root/name).symlink_to(BALD)
        self.linkers=[self.root/'ld',Path('ld'),self.root/'ld.lld',reference_lld('ld.lld')]
    def tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,env=dict(os.environ,BALD_CACHE=str(self.root/'link-cache')),timeout=60)
        if ok:self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return r
    def assemble(self,name,source,wide=True):
        src=self.root/(name+'.s');src.write_text(source)
        out=src.with_suffix('.o');self.tool(['as','--64' if wide else '--32',src,'-o',out]);return out
    def test_reader_exposes_file_bytes_without_materializing_nobits(self):
        obj=self.assemble('reader','.text\nnop\nret\n.bss\n.zero 64\n')
        elf=Elf(obj)
        self.assertEqual(struct.unpack_from('<H',elf.data,16)[0],1)
        text=elf.sections['.text'];bss=elf.sections['.bss']
        self.assertTrue(text[2]&2)
        self.assertEqual(elf.section_bytes(text),b'\x90\xc3')
        self.assertEqual((bss[1],bss[5]),(8,64))
        self.assertEqual(elf.section_bytes(bss),b'')
    def test_f146_invalid_group_members(self):
        obj=self.assemble('group','.section .text.f,"axG",@progbits,sig\n.globl f\nf:ret\n')
        elf=Elf(obj);group=next(h for h in elf.headers if h[1]==17)
        for index in (0,len(elf.headers),0xffffffff):
            data=bytearray(elf.data);struct.pack_into('<I',data,group[4]+4,index)
            bad=self.root/'bad.o';bad.write_bytes(data)
            for linker in (self.linkers[0],self.linkers[2]):
                out=self.root/'bad-out';out.write_bytes(b'previous')
                result=self.tool([linker,'-r',bad,'-o',out],False)
                self.assertNotEqual(result.returncode,0,(index,str(linker),result.stderr))
                self.assertNotIn(b'panicked',result.stderr)
                if linker.name=='ld.lld':self.assertEqual(out.read_bytes(),b'previous')
                else:self.assertFalse(out.exists())

    def test_f147_split_template_rejects_before_publish(self):
        obj=self.assemble('split','.section .t1,"awT",@progbits\n.long 42\n.section .gap,"aw",@progbits\n.long 99\n.section .t2,"awT",@progbits\n.long 43\n')
        script=self.root/'split.ld';script.write_text('SECTIONS { . = 0x400000; .t1 : { *(.t1) } .gap : { *(.gap) } .t2 : { *(.t2) } }')
        for linker in (self.linkers[0],self.linkers[2]):
            out=self.root/'split';out.write_bytes(b'previous')
            r=self.tool([linker,'-T',script,obj,'-o',out],False)
            if linker.name=='ld.lld':
                # LLD permits separated TLS outputs; GNU rejects the template.
                self.assertEqual(r.returncode,0,r.stderr)
                self.assertNotEqual(out.read_bytes(),b'previous')
            else:
                self.assertNotEqual(r.returncode,0,r.stderr)
                self.assertFalse(out.exists())

if __name__=='__main__':unittest.main()
