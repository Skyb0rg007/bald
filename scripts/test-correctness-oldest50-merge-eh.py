#!/usr/bin/env python3
"""Keep oldest50 unwind/recovery contracts across incoming partial-ELF policies."""
from pathlib import Path
import struct
import sys
import unittest
import zlib
from correctness_completion_support import Audit, elf, elf_object

Audit.binary=Path(sys.argv.pop(1)).resolve()


class MergeEh(Audit):
    def frames(self,path):
        data=elf(path)['sections']['.eh_frame'][1]
        at=0;fdes=0
        while at+4<=len(data):
            size=struct.unpack_from('<I',data,at)[0]
            if not size:
                self.assertFalse(any(data[at:]),'interior unwind terminator hides a later FDE')
                break
            self.assertGreaterEqual(size,4)
            self.assertLessEqual(at+4+size,len(data))
            fdes+=struct.unpack_from('<I',data,at+4)[0]!=0
            at+=4+size
        return fdes

    def frame_object(self,name,compressed,first,range_size=1):
        cie=struct.pack('<II',16,0)+b'\1zR\0\1\x78\x10\1\x1b'+bytes(3)
        data=bytearray(cie);relocations=[];symbols=[];sections=[]
        for index,symbol in enumerate(['f0','fkeep'] if first else ['f1'],1):
            section='.text.'+symbol
            sections.append({'name':section,'type':1,'flags':6,'data':b'\xc3'})
            symbols.append({'name':symbol,'section':section,'type':2})
            at=len(data);padding=128 if first and index==1 else 0
            data+=struct.pack('<IIii',16+padding,at+4,0,range_size)+bytes(4+padding)
            relocations.append(struct.pack('<QQq',at+8,(index<<32)|2,0))
        data+=bytes(4);raw=bytes(data)
        wire=struct.pack('<IIQQ',1,0,len(raw),4)+zlib.compress(raw) if compressed else raw
        sections.extend([{'name':'.eh_frame','type':1,'flags':0x800 if compressed else 0,'align':8,'data':wire},
                         {'name':'.rela.eh_frame','type':4,'align':8,'entsize':24,'link':'.symtab','info':'.eh_frame','data':b''.join(relocations)}])
        return elf_object(self.root/(name+'.o'),sections,symbols)

    def test_compressed_partial_unwind_uses_logical_extent_after_deletions(self):
        plain=self.frame_object('plain',False,True)
        packed=self.frame_object('packed',True,True)
        later=self.frame_object('later',False,False)
        for collect in [False,True]:
            flags=['-r',*(['--gc-sections','-u','fkeep','-u','f1'] if collect else [])]
            count=2 if collect else 3
            # GNU 2.42 reports an error and emits empty EH for compressed EH.
            # Its equivalent decompressed input proves the intended record stream.
            reference,oracle=self.link('bald',[plain,later],flags,reference=True)
            self.assertEqual(reference.returncode,0,reference.stderr)
            self.assertEqual(self.frames(oracle),count)
            # Pinned LLD independently accepts the compressed input. Its -r
            # presentation keeps interior terminators, unlike GNU's bridge.
            reference,oracle=self.link('ld.lld',[packed,later],flags,reference=True)
            self.assertEqual(reference.returncode,0,reference.stderr)
            decoded=self.checked(['readelf','-wf',oracle]);self.assertEqual(decoded.count(b' FDE '),3)
            image,_=self.compare('bald',[packed,later],flags)
            self.assertEqual(self.frames(image),count)
            image,route=self.compare('bald',[packed,later],flags)
            self.assertIn('null-link:',route);self.assertEqual(self.frames(image),count)

    def test_gnu_ignored_metadata_is_silent_with_noinhibit_exec(self):
        first=self.obj('first','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:ret\n')
        for holder,allocated in [('.gcc_except_table',True),('.debug_info',False),('.mymeta',False)]:
            second=self.obj('second','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:ret\nlocal:nop\n.section '+holder+',"'+('a' if allocated else '')+'"\n.quad local\n')
            for reference in [True,False]:
                for policy in [[],['--noinhibit-exec'],['--noinhibit-exec','--fatal-warnings']]:
                    result,_=self.link('bald',[first,second],['-e','foo',*policy],reference=reference)
                    if holder=='.mymeta':
                        self.assertEqual(result.returncode==0,bool(policy),result.stderr)
                    else:
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertNotIn(b'discarded section',result.stderr)


if __name__=='__main__':unittest.main()
