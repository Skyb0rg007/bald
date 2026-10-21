#!/usr/bin/env python3
"""First weak declarations, mixed users and conservative import retirement."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script

BINARY = str(Path(sys.argv.pop(1)).resolve())
saved = sys.argv
sys.argv = [__file__, BINARY]
oracle = load_script('test-incremental-macho-import-strength.py')
sys.argv = saved
checks = oracle.checks


class Transitions(unittest.TestCase):
    def test_first_weak_declaration_and_mixed_users(self):
        for arch in ['x86_64', 'arm64', 'arm64e']:
            for chained in [False, True]:
                with self.subTest(arch=arch, chained=chained):
                    self.exercise(arch, chained)

    def test_no_weak_imports_still_rejects_weakening(self):
        self.exercise('arm64', True, forbid=True)

    def exercise(self, arch, chained, forbid=False):
        with tempfile.TemporaryDirectory(prefix='bald-strength-generations-') as directory:
            root = Path(directory)
            def run(arguments, fresh=False):
                return subprocess.run(arguments, cwd=root, capture_output=True, timeout=60,
                    env=dict(os.environ, BALD_CACHE='0' if fresh else str(root/'cache')))
            def assemble(name, weak, step, present=True):
                source = ('.weak_reference _foreign\n' if weak and present else '')
                source += f'.data\n.p2align 3\n.globl _{name}_ptr\n_{name}_ptr:.quad '
                source += '_foreign+7\n' if present else '0\n'
                source += f'.long {step}\n.subsections_via_symbols\n'
                (root/f'{name}.s').write_text(source)
                result = run(['clang','-target',arch+'-apple-macos14','-c',name+'.s','-o',name+'.o'])
                self.assertEqual(result.returncode, 0, result.stderr)
            (root/'stable.s').write_text('.text\n.globl _entry\n_entry:ret\n.section __TEXT,__const\n.space 1048576\n.subsections_via_symbols\n')
            result = run(['clang','-target',arch+'-apple-macos14','-c','stable.s','-o','stable.o'])
            self.assertEqual(result.returncode, 0, result.stderr)
            (root/'provider.tbd').write_text(f"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, arm64e-macos, x86_64-macos ]\ninstall-name: '/strength.dylib'\nexports:\n  - targets: [ arm64-macos, arm64e-macos, x86_64-macos ]\n    symbols: [ _foreign ]\n...\n")
            flags = [BINARY,'--no-fork','--threads=1','--stats','--incremental','-dylib','-arch',arch,
                '-platform_version','macos','14','14','-install_name','/out.dylib',
                '-fixup_chains' if chained else '-no_fixup_chains',
                *(['-no_weak_imports'] if forbid else []),'provider.tbd','stable.o','one.o','two.o']
            generations = [(False,False),(True,True)] if forbid else [
                (False,False),(True,False),(True,True),(False,True),(True,True),(False,False)]
            for step, (one,two) in enumerate(generations):
                assemble('one',one,step);assemble('two',two,step)
                result = run([*flags,'-o','warm.dylib'])
                log = result.stderr.decode(errors='replace')
                if forbid and step:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('weak',log.lower())
                    return
                self.assertEqual(result.returncode, 0, log)
                if step: self.assertIn('patch-link:',log)
                self.assertEqual(run([*flags,'-o','fresh.dylib'],True).returncode, 0)
                for file in ['warm.dylib','fresh.dylib']:
                    image = (root/file).read_bytes();checks.verify_signature(image)
                    actual_chains = chained or arch=='arm64e'
                    pointers = checks.decoded_chains(image)[0] if actual_chains else oracle.classic(image)
                    syms = checks.symbols(image)
                    for name in ['_one_ptr','_two_ptr']:
                        self.assertEqual(pointers[syms[name]],('bind','_foreign',1,one and two,7,None))
                self.assertIn('null-link:',run([*flags,'-o','warm.dylib']).stderr.decode())
            # Retiring the last user continues to use the full-link fallback.
            assemble('one',False,10,False);assemble('two',False,10,False)
            result = run([*flags,'-o','warm.dylib'])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('nothing uses _foreign any more',result.stderr.decode())
            self.assertNotIn('patch-link:',result.stderr.decode())
            self.assertIn('null-link:',run([*flags,'-o','warm.dylib']).stderr.decode())


if __name__ == '__main__':
    unittest.main()
