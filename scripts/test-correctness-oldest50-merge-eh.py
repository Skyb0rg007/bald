#!/usr/bin/env python3
"""Keep oldest50 unwind/recovery contracts across incoming partial-ELF policies."""
from pathlib import Path
import struct
import sys
import unittest
import zlib
from correctness_completion_support import Audit, elf, elf_object
from correctness_elf_support import Elf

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

    def discarded_objects(self,holder,attributes,addend=7,none=False):
        # Equal COMDAT bytes make an available twin an explicit negative control.
        first=self.obj('first','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:ret\nnop\n')
        word=('.quad 0\n.reloc slot,R_X86_64_NONE,local' if none else '.quad local+'+str(addend))
        second=self.obj('second','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:ret\nlocal:nop\n.section '+holder+',"'+attributes+'"\n.globl slot\nslot:'+word+'\n.data\n.local local_live\nlocal_live:.quad 0\n.globl live\nlive:.quad local_live+3\n')
        return [first,second]

    def slot(self,path,expected):
        image=Elf(path);symbol=image.symbols()['slot'];header=image.headers[symbol[4]]
        at=header[4]+symbol[0]-header[3]
        self.assertEqual(int.from_bytes(image.data[at:at+8],'little'),expected)
        target=image.symbols()['local_live'][0]
        live=image.symbols()['live'][0]
        live_value=int.from_bytes(image.bytes_at(live,8),'little')
        live_relative=0
        # A zero backing word must also remain zero after the loader runs.
        for header in image.headers:
            if header[1]!=4 or not header[2]&2:continue
            for at in range(header[4],header[4]+header[5],header[9]):
                offset,info,addend=struct.unpack_from('<QQq',image.data,at)
                if offset==live and info&0xffffffff:
                    self.assertEqual(info&0xffffffff,8);live_relative+=1;live_value=addend
                self.assertFalse(offset==symbol[0] and info&0xffffffff,
                                 'a dynamic relocation would replace the recovered null pointer')
        for header in image.headers:
            if header[1]!=19:continue
            address=0
            for at in range(header[4],header[4]+header[5],8):
                word=struct.unpack_from('<Q',image.data,at)[0]
                if not word&1:
                    sites=[word];address=word+8
                else:
                    sites=[address+(bit-1)*8 for bit in range(1,64) if word&(1<<bit)]
                    address+=63*8
                self.assertNotIn(symbol[0],sites,'RELR must not replace a recovered pointer')
                live_relative+=sites.count(live)
        self.assertEqual(live_value,target+3)
        if struct.unpack_from('<H',image.data,16)[0]==3:
            self.assertEqual(live_relative,1,'the live local pointer must retain its dynamic relocation')

    def test_gnu_ignored_metadata_and_recovered_custom_values(self):
        policies=[[],['--noinhibit-exec'],['--noinhibit-exec','--fatal-warnings'],
                  ['--noinhibit-exec','--no-warnings']]
        for holder,attributes,ignored in [('.gcc_except_table','a',True),('.debug_info','',True),
                ('.mymeta','',False),('.data.slot','aw',False),('.text.slot','ax',False)]:
            objects=self.discarded_objects(holder,attributes)
            for pie in [False,True]:
                flags=['-e','foo',*(['-pie','--no-dynamic-linker','-z','notext'] if pie else [])]
                for policy in policies:
                    for reference in [True,False]:
                        with self.subTest(holder=holder,pie=pie,policy=policy,reference=reference):
                            result,image=self.link('bald',objects,[*flags,*policy],reference=reference)
                            success=ignored or bool(policy)
                            self.assertEqual(result.returncode==0,success,result.stderr)
                            diagnostic=not ignored and '--no-warnings' not in policy
                            self.assertEqual(b'discarded section' in result.stderr,diagnostic,result.stderr)
                            # Existing GNU kept-twin DWARF value policy is separate;
                            # this debug case checks ignored diagnostics only.
                            if success and holder!='.debug_info':self.slot(image,0)

    def test_gnu_recovery_replays_the_same_error_and_preserves_none(self):
        for holder,attributes in [('.mymeta',''),('.data.slot','aw'),('.text.slot','ax')]:
            for pie in [False,True]:
                for policy in [[],['--fatal-warnings'],['--no-warnings']]:
                    objects=self.discarded_objects(holder,attributes)
                    flags=['-e','foo','--noinhibit-exec',*policy,
                           *(['-pie','--no-dynamic-linker','-z','notext'] if pie else [])]
                    image,_=self.compare('bald',objects,flags);self.slot(image,0)
                    image,route=self.compare('bald',objects,flags)
                    self.assertIn('null-link:',route);self.slot(image,0)
                    self.assertEqual('discarded section' in route,'--no-warnings' not in policy,route)
                    objects=self.discarded_objects(holder,attributes,addend=13)
                    image,_=self.compare('bald',objects,flags);self.slot(image,0)
                objects=self.discarded_objects(holder,attributes,none=True)
                for policy in [[],['--noinhibit-exec'],['--noinhibit-exec','--fatal-warnings'],
                               ['--noinhibit-exec','--no-warnings']]:
                    for reference in [True,False]:
                        flags=['-e','foo',*policy,*(['-pie','--no-dynamic-linker'] if pie else [])]
                        result,image=self.link('bald',objects,flags,reference=reference)
                        self.assertEqual(result.returncode==0,bool(policy),result.stderr)
                        self.assertEqual(b'discarded section' in result.stderr,'--no-warnings' not in policy,result.stderr)
                        if policy:self.slot(image,0)

    def test_lld_nondebug_discarded_locals_keep_plain_symbol_plus_addend(self):
        for holder in ['.mymeta','.stab']:
            objects=self.discarded_objects(holder,'')
            for policy in [[],['--noinhibit-exec'],['--noinhibit-exec','--fatal-warnings']]:
                for reference in [True,False]:
                    result,image=self.link('ld.lld',objects,['-e','foo',*policy],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertNotIn(b'discarded section',result.stderr);self.slot(image,8)

    def test_lld_allocated_recovery_keeps_addend_without_a_loader_fixup(self):
        for holder,attributes in [('.data.slot','aw'),('.text.slot','ax'),('.gcc_except_table','a')]:
            objects=self.discarded_objects(holder,attributes)
            for mode in [[],['-pie','--no-dynamic-linker','-z','notext'],
                         ['-pie','--no-dynamic-linker','-z','notext','--pack-dyn-relocs=relr']]:
                flags=['-e','foo',*mode]
                for policy in [[],['--noinhibit-exec'],['--noinhibit-exec','--fatal-warnings'],
                               ['--noinhibit-exec','--no-warnings']]:
                    for reference in [True,False]:
                        result,image=self.link('ld.lld',objects,[*flags,*policy],reference=reference)
                        success=bool(policy) and '--fatal-warnings' not in policy
                        self.assertEqual(result.returncode==0,success,result.stderr)
                        self.assertEqual(b'discarded section' in result.stderr,'--no-warnings' not in policy,result.stderr)
                        if success:self.slot(image,8)
                image,_=self.compare('ld.lld',objects,[*flags,'--noinhibit-exec']);self.slot(image,8)
                image,route=self.compare('ld.lld',objects,[*flags,'--noinhibit-exec'])
                self.assertIn('null-link:',route);self.slot(image,8)


if __name__=='__main__':unittest.main()
