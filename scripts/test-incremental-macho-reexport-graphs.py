#!/usr/bin/env python3
"""Deep/wide cyclic re-export graphs must preserve complete provider proofs."""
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


class Graphs(unittest.TestCase):
    def test_providers_beyond_sixty_four_libraries(self):
        for arch in ['x86_64', 'arm64']:
            for chained in [False, True]:
                for shape in ['deep', 'wide']:
                    for count in [65, 129]:
                        with self.subTest(arch=arch, chained=chained, shape=shape, count=count):
                            self.exercise(arch, chained, shape, count)

    def exercise(self, arch, chained, shape, count):
        with tempfile.TemporaryDirectory(prefix='bald-reexport-graph-') as directory:
            root = Path(directory)
            def run(arguments, fresh=False):
                result = subprocess.run(arguments, cwd=root, capture_output=True, timeout=60,
                    env=dict(os.environ, BALD_CACHE='0' if fresh else str(root/'cache'), RAYON_NUM_THREADS='1'))
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                return result.stderr.decode(errors='replace')
            paths = [root/f'library-{index}.tbd' for index in range(count+1)]
            far = count if shape=='deep' else 1
            for index, path in enumerate(paths):
                exports = '_keep' if index==0 else f'_unused_{index}'
                if index==far:
                    exports += ', _far'
                children = ([index+1] if index<count else [1]) if shape=='deep' else (list(range(1,count+1)) if index==0 else [0])
                libraries = ', '.join(f"'{paths[child]}'" for child in children)
                path.write_text(f"--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: '{path}'\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {exports} ]\nreexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ {libraries} ]\n...\n")
            def assemble(name, source):
                (root/f'{name}.s').write_text(source+'\n.subsections_via_symbols\n')
                run(['clang','-target',arch+'-apple-macos14','-c',name+'.s','-o',name+'.o'])
            assemble('stable', '.text\n.globl _entry\n_entry:ret\n.data\n.p2align 3\n_stable_keep:.quad _keep\n.section __TEXT,__const\n.space 1048576\n')
            flags = [BINARY,'--no-fork','--threads=1','--stats','--incremental','-dylib','-arch',arch,
                '-platform_version','macos','14','14','-install_name','/graph.dylib',
                '-fixup_chains' if chained else '-no_fixup_chains']
            for path in paths:
                flags += ['-dylib_file',f'{path}:{path}']
            flags += [str(paths[0]),'stable.o','edit.o']
            for step, target in enumerate(['_keep', '_far', '_keep', '_far']):
                assemble('edit', '.data\n.p2align 3\n.globl _pointer\n_pointer:.quad '+target+'+7\n')
                log = run([*flags,'-o','out.dylib'])
                if step == 2:
                    # Import retirement is a separate, still guarded capability.
                    self.assertIn('fast relink declined:', log, log)
                    self.assertNotIn('patch-link:', log, log)
                elif step:
                    self.assertIn('patch-link:',log,log)
                run([*flags,'-o','fresh.dylib'],True)
                observed = []
                for name in ['out.dylib','fresh.dylib']:
                    image = (root/name).read_bytes()
                    checks.verify_signature(image)
                    at = checks.symbols(image)['_pointer']
                    if chained:
                        bind = checks.decoded_chains(image)[0][at]
                        self.assertEqual(bind[0], 'bind')
                        observed.append(bind)
                    else:
                        observed.append(oracle.classic(image)[at])
                self.assertEqual(observed[0],observed[1],log)
                self.assertIn('null-link:',run([*flags,'-o','out.dylib']))


if __name__=='__main__':
    unittest.main()
