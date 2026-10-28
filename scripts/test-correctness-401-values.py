#!/usr/bin/env python3
"""Full-width symbol values stay distinct from deferred undefined state."""
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf

class Values(Audit):
    def test_f469_every_u64_value_is_a_valid_absolute_symbol(self):
        value=0x8000000000000001
        script=self.root/'absolute.ld'
        script.write_text(f'big = {value:#x};')
        for source,flags in [('.globl big\n.set big,0x8000000000000001\n',[]),('',[f'--defsym=big={value:#x}']),('',[script])]:
            obj=self.obj('value','.globl _start\n_start: ret\n.data\n.quad big\n'+source)
            for flavor in ['bald','ld.lld']:
                for reference in [True,False]:
                    result,image=self.link(flavor,[obj],flags,reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(struct.unpack('<Q',elf(image)['sections']['.data'][1])[0],value)
                    symbols=self.checked(['readelf','-sW',image]).decode()
                    self.assertTrue(any('8000000000000001' in line and 'ABS' in line and line.split()[-1]=='big' for line in symbols.splitlines()),symbols)

    def test_deferred_tls_call_still_diagnoses_surviving_references(self):
        obj=self.obj('deferred','.section .text.start,"ax"\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ncall __tls_get_addr\n')
        for flavor in ['bald','ld.lld']:
            result,_=self.link(flavor,[obj])
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b'undefined symbol',result.stderr)
            result,_=self.link(flavor,[obj],['--gc-sections'])
            self.assertEqual(result.returncode,0,result.stderr)

if __name__=='__main__':
    Values.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
