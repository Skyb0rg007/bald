#!/usr/bin/env python3
"""F170: unchanged function-offset consumers across CODE body/LEB edits."""
import os
import json
from pathlib import Path
import subprocess
import unittest
from script_support import load_script

f = load_script('test-wasm-link-audit.py', 'fourth_offset_fixtures')
g = f.f
BINARY = g.BINARY
ROWS = []

class Offsets(f.LinkingAudit):
    def test_F170_independent_code_boundaries_after_chained_edits(self):
        for wide in (False, True):
            for partial in (0, 2):
                for mode in ('plain', 'retained', 'compressed'):
                    compressed = mode == 'compressed'
                    with self.subTest(wide=wide,partial=partial,mode=mode):
                        kind,width=(22,8) if wide else (8,4)
                        refs=self.object('refs',types=[g.I32_RESULT],
                            imports=[('target',0,'env','target',b'\0')],
                            custom=[('metadata',bytes(width)),('.debug_test',bytes(width))],memory64=wide,features=['memory64'] if wide else [])
                        self.relocate(refs,'metadata',[bytes([kind,0,0,0])])
                        self.relocate(refs,'.debug_test',[bytes([kind,0,0,0])])
                        target=self.object('target',types=[g.I32_RESULT],
                            functions=[('target',0,b'\0\x41\x2a\x0b')],memory64=wide,features=['memory64'] if wide else [])
                        for size in (4,124,125,126,127,128,255,0,4):
                            prefix=self.object('prefix',types=[g.I32_RESULT],
                                functions=[('prefix',0,b'\0'+b'\x01'*size+b'\x41\0\x0b')],memory64=wide,features=['memory64'] if wide else [])
                            inputs=[prefix,target,refs] if size else [target,refs]
                            for step in range(partial):
                                inputs=[self.link(inputs,'-r',*(['-mwasm64'] if wide else []),output=f'partial-{step}.o')]
                            flags=['--export=target','--incremental','--stats']
                            if size: flags+=['--export=prefix']
                            if mode=='retained': flags+=['--emit-relocs']
                            if wide: flags+=['-mwasm64']
                            if compressed: flags+=['--compress-relocations','--strip-debug']
                            output=self.dir/f'warm-{wide}-{partial}-{mode}.wasm'
                            def link(out,cache):
                                p=subprocess.run([BINARY,'--no-entry',*flags,*map(str,inputs),'-o',str(out)],
                                    capture_output=True,text=True,timeout=30,
                                    env=dict(os.environ,BALD_CACHE=str(cache)))
                                self.assertEqual(p.returncode,0,p.stderr)
                                return p.stderr
                            log=link(output,self.dir/('cache-'+output.name))
                            fresh=self.dir/'scratch'/output.name
                            fresh.parent.mkdir(exist_ok=True)
                            link(fresh,'0')
                            self.assertEqual(output.read_bytes(),fresh.read_bytes())
                            code=next(payload for tag,payload in self.parts(output) if tag==10)
                            count,at=self.read_u(code,0)
                            self.assertEqual(count,2 if size else 1)
                            first_size,at=self.read_u(code,at)
                            second_size,start=self.read_u(code,at+first_size) if size else (first_size,at)
                            self.assertTrue(code[start:start+second_size].startswith(b'\0\x41\x2a'))
                            self.assertEqual(code[start+second_size-1],0x0b)
                            self.assertEqual(int.from_bytes(self.custom(output,'metadata'),'little'),start)
                            if not compressed:
                                self.assertEqual(int.from_bytes(self.custom(output,'.debug_test'),'little'),start)
                            self.assertIn('null-link:',link(output,self.dir/('cache-'+output.name)))
                            ROWS.append(dict(wide=wide,partial=partial,mode=mode,size=size,offset=start,log=log))
                            # Module validation also covers memory64 when no memory is required.
                            self.assertEqual(self.execute(output,'e.target()'),42)

def load_tests(loader, tests, pattern):
    return unittest.TestSuite([Offsets('test_F170_independent_code_boundaries_after_chained_edits')])

if __name__=='__main__':
    try: unittest.main()
    finally:
        if os.environ.get('BALD_FOURTH_WASM_RESULTS'):
            Path(os.environ['BALD_FOURTH_WASM_RESULTS']).write_text(json.dumps(ROWS,indent=2)+'\n')
