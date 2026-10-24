#!/usr/bin/env python3
"""F170: independently decode cross-function offsets through warm body edits."""
import os
from pathlib import Path
import subprocess
import unittest
from script_support import load_script
f = load_script('test-wasm.py', 'offset_fixtures')

class Offsets(f.WasmTests):
    def test_warm_code_offset_boundaries(self):
        for wide in [False, True]:
            width, kind = (8,22) if wide else (4,8)
            for compressed in [False, True]:
                for partial in [False, True]:
                    obj = self.dir/'edit.o'
                    for padding in [0, 120, 128, 16380, 16384, 0]:
                        body = bytes([0])+bytes([1])*padding+bytes([0x41,42,0x0b])
                        helper = bytes([0,0x41,0,0x0b])
                        symbols = bytes([2,0,0,0])+f.blob(b'result')+bytes([0,0,1])+f.blob(b'helper')
                        obj.write_bytes(b'\0asm\1\0\0\0'+f.section(1,bytes([1,0x60,0,1,0x7f]))+
                            f.section(2,bytes([1])+f.blob(b'env')+f.blob(b'__linear_memory')+bytes([2,4 if wide else 0,0]))+
                            f.section(3,bytes([2,0,0]))+f.section(10,bytes([2])+f.blob(body)+f.blob(helper))+
                            f.section(0,f.blob(b'anchors')+bytes(width*2))+
                            f.section(0,f.blob(b'linking')+bytes([2])+f.section(8,symbols))+
                            f.section(0,f.blob(b'reloc.anchors')+bytes([4,2,kind,0,1,0x7f,kind,width,1,0])))
                        inputs = [self.partial([obj], *(['-mwasm64'] if wide else []))] if partial else [obj]
                        flags = ['--no-entry','--export=result','--export=helper','--stats',
                                 *(['-mwasm64'] if wide else []),
                                 *(['--compress-relocations','--strip-debug'] if compressed else ['--emit-relocs'])]
                        out = self.dir/'warm.wasm'
                        def link(cache):
                            result = subprocess.run([f.BINARY,*flags,*map(str,inputs),'-o',str(out)],
                                env=dict(os.environ,BALD_CACHE=cache),capture_output=True,timeout=60)
                            self.assertEqual(result.returncode,0,result.stderr)
                            return out.read_bytes()
                        actual = link(str(self.dir/'offset.cache'))
                        self.assertEqual(actual, link('0'))
                        sections = list(f.wasm_sections(actual))
                        code = next(b for k,b in sections if k==10)
                        count, at = f.read_leb(code,0)
                        self.assertEqual(count,2)
                        size, at = f.read_leb(code,at)
                        size, helper_at = f.read_leb(code,at+size)
                        anchors = next(b[len(f.blob(b'anchors')):] for k,b in sections if k==0 and b.startswith(f.blob(b'anchors')))
                        self.assertEqual([int.from_bytes(anchors[i:i+width],'little') for i in [0,width]], [helper_at-1,helper_at])
                        self.assertEqual(link(str(self.dir/'offset.cache')), actual)
        print('48 warm/cold code-offset boundary transitions passed')

if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Offsets('test_warm_code_offset_boundaries')]))
    raise SystemExit(not result.wasSuccessful())
