#!/usr/bin/env python3
"""Frozen oldest50 architecture/resolution contracts, using independent ELF readers."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


def got_addresses(image):
    header,code=image['sections']['.text']
    first,second,literal=struct.unpack_from('<III',code)
    def signed(value,bits): return value-(1<<bits) if value&(1<<(bits-1)) else value
    if first==0xd503201f and second&0x9f000000==0x10000000:
        pair=header[3]+4+signed(((second>>29)&3)|(((second>>5)&0x7ffff)<<2),21)
    else:
        pair=(header[3]&~4095)+(signed(((first>>29)&3)|(((first>>5)&0x7ffff)<<2),21)<<12)+(((second>>10)&0xfff)*8)
    return [pair,header[3]+8+(signed((literal>>5)&0x7ffff,19)<<2)], first==0xd503201f


class Architecture(Audit):
    def test_f1053_aarch64_got_load_addends_follow_the_selected_dialect(self):
        for big in [False,True]:
            for addend in [0,8,-8,4096]:
                expression='sym'+str(addend) if addend<0 else 'sym+'+str(addend)
                source=('.text\n.globl _start\n_start: adrp x0,:got:'+expression+
                        '\nldr x0,[x0,:got_lo12:'+expression+']\nldr x1,:got:'+expression+
                        '\nret\n.data\n.p2align 3\nsym:.quad 0,1\n')
                obj=self.obj('got-addend',source,'aarch64_be-linux-gnu' if big else 'aarch64-linux-gnu')
                for flavor in ['bald','ld.lld']:
                    for relax in [[],['--no-relax']]:
                        flags=['-static',*relax]
                        result,path=self.link(flavor,[obj],flags)
                        self.assertEqual(result.returncode,0,result.stderr)
                        image=elf(path)
                        text,code=image['sections']['.text']
                        got,data=image['sections']['.got']
                        slots=[got[3]+offset for offset in range(0,len(data),8)
                               if struct.unpack_from(image['endian']+'Q',data,offset)[0]==image['sections']['.data'][0][3]]
                        self.assertEqual(len(slots),1)
                        addresses,relaxed=got_addresses(image)
                        expected=slots[0]+(addend if flavor=='ld.lld' else 0)
                        self.assertEqual(addresses,[image['sections']['.data'][0][3] if relaxed else expected,expected])
                        if flavor=='ld.lld':
                            reference,other=self.link(flavor,[obj],flags,reference=True,output='reference')
                        else:
                            other=self.root/'gnu-reference'
                            reference=self.tool(['aarch64-linux-gnu-ld',*(['-EB'] if big else []),*flags,obj,'-o',other])
                        self.assertEqual(reference.returncode,0,reference.stderr)
                        # Different default VMAs/GOT headers are expected; the same
                        # dialect-relative slot selection is independently decoded.
                        ref=elf(other);th,code=ref['sections']['.text'];gh,words=ref['sections']['.got']
                        slot=next(gh[3]+offset for offset in range(0,len(words),8)
                                  if struct.unpack_from(ref['endian']+'Q',words,offset)[0]==ref['sections']['.data'][0][3])
                        addresses,relaxed=got_addresses(ref)
                        expected=slot+(addend if flavor=='ld.lld' else 0)
                        self.assertEqual(addresses,[ref['sections']['.data'][0][3] if relaxed else expected,expected])

    def test_f1058_malformed_fde_patch_declines_without_mutating_the_output(self):
        main=self.obj('main','extern int g(int); void _start(void){g(1);}',
                      flags=['-x','c','-O1','-fno-pie'])
        obj=self.obj('changed','int g(int x){return x*2;} int h(int x){return x+1;}',
                     flags=['-x','c','-O1','-fno-pie'])
        original=obj.read_bytes()
        section=elf(obj)['sections']['.eh_frame'][0]
        begin,stop=section[4],section[4]+section[5]
        records=[]
        at=begin
        while at+8<=stop:
            length,identity=struct.unpack_from('<II',original,at)
            if not length: break
            if identity: records.append(at)
            at+=length+4
        self.assertGreaterEqual(len(records),2)
        for flavor in ['bald','ld.lld']:
            for length in [1,3,4,7,8,11]:
                obj.write_bytes(original)
                first,path=self.link(flavor,[main,obj],warm=True)
                self.assertEqual(first.returncode,0,first.stderr)
                frozen=path.read_bytes()
                corrupt=bytearray(original)
                struct.pack_into('<I',corrupt,records[-1],length)
                obj.write_bytes(corrupt)
                retained,_=self.link(flavor,[main,obj],warm=True)
                self.assertNotEqual(retained.returncode,101,retained.stderr)
                self.assertNotIn(b'panicked at',retained.stderr)
                fresh,cold=self.link(flavor,[main,obj],['--incremental'],output='fresh-malformed')
                self.assertEqual(retained.returncode,fresh.returncode,(flavor,length,retained.stderr,fresh.stderr))
                if fresh.returncode:
                    if path.exists(): self.assertEqual(path.read_bytes(),frozen)
                    self.assertIn(b'eh_frame',fresh.stderr)
                else:
                    # A short range that the full GNU reader tolerates must
                    # still decline the stricter re-place proof, then agree
                    # with the full writer instead of copying past a record.
                    self.assertIn(b're-place declined:',retained.stderr)
                    self.assertEqual(path.read_bytes(),cold.read_bytes())
                reference,_=self.link(flavor,[main,obj],['--eh-frame-hdr'],reference=True)
                if flavor=='ld.lld': self.assertEqual(reference.returncode==0,length==11,(length,reference.stderr))
                else: self.assertIn(b'eh_frame',reference.stderr)
                obj.write_bytes(original)
                recovered,_=self.link(flavor,[main,obj],warm=True)
                self.assertEqual(recovered.returncode,0,recovered.stderr)
                clean,cold=self.link(flavor,[main,obj],['--incremental'],output='recovered-fresh')
                self.assertEqual(clean.returncode,0,clean.stderr)
                self.assertEqual(path.read_bytes(),cold.read_bytes())


if __name__=='__main__':
    unittest.main()
