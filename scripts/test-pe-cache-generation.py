#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = []
# ///
"""A byte-identical full image does not certify another cache's binding proofs."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY=str(Path(sys.argv.pop(1)).resolve())
class Generations(unittest.TestCase):
    def test_restored_old_state_cannot_follow_a_new_full_record(self):
        for target in ['i686','x86_64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-pe-generation-') as directory:
                d=Path(directory)
                def run(args,**env):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',**env),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                def compile(name,code):
                    (d/(name+'.c')).write_text(code)
                    run(['clang','-target',target+'-pc-windows-msvc','-O0','-ffunction-sections','-fdata-sections','-c',name+'.c','-o',name+'.obj'])
                flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/opt:ref','/safeseh:no','/timestamp:0','entry.obj','dead.obj','/out:out.exe']
                compile('entry','int entry(void){return 7;}')
                compile('dead','int dead_one(void){return 1;}')
                run(flags)
                image=(d/'out.exe').read_bytes();old=(d/'cache.pe-incr').read_bytes()
                generation=(d/'cache').read_bytes()[44:60]
                self.assertNotEqual(generation,b'\0'*16)
                # Force a complete recording without changing any input or
                # output bytes. With no side outputs, their proof is empty;
                # invalidate the required warning record instead.
                (d/'cache.pe-warnings').write_bytes(b'force fresh warning metadata')
                log=run(flags)
                self.assertNotIn('null-link:',log)
                self.assertNotIn('patch-link:',log)
                same_input_generation=(d/'cache').read_bytes()[44:60]
                self.assertNotEqual(generation,same_input_generation)
                self.assertEqual(image,(d/'out.exe').read_bytes())
                compile('dead','int dead_two(void){return 1;}')
                log=run(flags,BALD_INTERNAL_TEST_PE_REPLACE='0')
                self.assertNotIn('patch-link:',log)
                self.assertEqual(image,(d/'out.exe').read_bytes())
                self.assertNotEqual(same_input_generation,(d/'cache').read_bytes()[44:60])
                (d/'cache.pe-incr').write_bytes(old)
                compile('entry','int entry(void){__asm__ __volatile__(".rept 800\\n nop\\n.endr");return 9;}')
                log=run(flags)
                self.assertIn('generation',log)
                self.assertNotIn('patch-link:',log)
                self.assertIn('null-link:',run(flags))

if __name__=='__main__':unittest.main()
