#!/usr/bin/env python3
"""Frozen oldest50 architecture/resolution contracts, using independent ELF readers."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Architecture(Audit):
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
                self.assertNotEqual(retained.returncode,0)
                self.assertNotEqual(retained.returncode,101,retained.stderr)
                self.assertNotIn(b'panicked at',retained.stderr)
                self.assertEqual(path.read_bytes(),frozen)
                fresh,_=self.link(flavor,[main,obj],['--incremental'],output='fresh-malformed')
                self.assertNotEqual(fresh.returncode,0)
                self.assertIn(b'eh_frame',fresh.stderr)
                reference,_=self.link(flavor,[main,obj],['--eh-frame-hdr'],reference=True)
                if flavor=='ld.lld': self.assertNotEqual(reference.returncode,0,reference.stderr)
                else: self.assertIn(b'eh_frame',reference.stderr)
                obj.write_bytes(original)


if __name__=='__main__':
    unittest.main()
