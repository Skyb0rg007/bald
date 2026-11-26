#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["unicorn==2.1.4"]
# ///
"""Emulated runs of warm and fresh TLS-callback images through growth edits.

The Rust test pe_coff_links::tls_callbacks_and_debug_directory_growth checks
these images' file, RVA, debug and TLS coordinates; this harness runs them,
at their preferred base and rebased, under scripts/pe-emulate.py.
"""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from script_support import load_script

emulator = load_script('pe-emulate.py', 'coordinate_emulator')
Audit.binary = Path(sys.argv.pop(1)).resolve()


class Coordinates(Audit):
    def runs(self, path):
        for rebased in [False, True]:
            result = emulator.run(path, relocate=rebased)
            self.assertIsNone(result.fault, result)
            self.assertEqual(result.exit_code, 42, result)

    def test_f69_tls_callback_images_run_across_alignment_domains(self):
        for arch in ['x86_64', 'i686', 'aarch64']:
            with self.subTest(arch=arch):
                self.exercise(arch)

    def exercise(self, arch):
        prefix = '_' if arch == 'i686' else ''
        word = '.long' if arch == 'i686' else '.quad'
        code = 'mov w0,#42' if arch == 'aarch64' else 'mov $42,%eax'
        callback_return = 'retl $12' if arch == 'i686' else 'ret'
        fixed = self.obj('fixed', f'.text\n.globl {prefix}entry\n{prefix}entry:{code}\nret\n.data\nindex:.long 0\n{word} {prefix}entry\n'
            '.section .tls$AAA,"dw"\nstart:\n.section .tls$ZZZ,"dw"\nend:\n'
            f'.section .CRT$XLA,"bw"\ncallbacks:.zero {4 if prefix else 8}\n.section .CRT$XLZ,"bw"\n.zero {4 if prefix else 8}\n'
            f'.section .rdata$tls,"dr"\n.p2align 3\n.globl {prefix}_tls_used\n{prefix}_tls_used:{word} start,end,index,callbacks+{4 if prefix else 8}\n.long 0,0\n', arch+'-windows-msvc')
        for align in [16, 512, 4096, 8192]:
            for merge in [False, True]:
                with self.subTest(align=align, merge=merge):
                    flags = ['/entry:entry','/subsystem:console','/safeseh:no','/nodefaultlib','/opt:noref,noicf','/timestamp:0',
                             '/debug:full','/pdb:'+str(self.root/'image.pdb'),'/pdbaltpath:image.pdb',
                             f'/align:{align}',f'/filealign:{min(512,align)}',
                             *(['/merge:.CRT=.rdata'] if merge else [])]
                    for step, count in enumerate([0, 8, 80, 600, 0]):
                        source = f'.section .tls$M,"dw"\n.fill {max(1,count)},1,{step+1}\n'
                        if count:
                            source += f'.text\ncb:{callback_return}\n.section .CRT$XLC,"dr"\n.rept {count}\n{word} cb\n.endr\n'
                            source += '.data\n' + f'{word} cb\n'*count
                        else:
                            source += f'.section .CRT$XLC,"bw"\n.zero {4 if prefix else 8}\n'
                        edit = self.obj('edit', source, arch+'-windows-msvc')
                        result, warm = self.link('lld-link', [fixed,edit], flags, warm=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        fresh_flags = [f if not f.startswith('/pdb:') else '/pdb:'+str(self.root/'fresh'/'image.pdb') for f in flags]
                        result, fresh = self.link('lld-link', [fixed,edit], [*fresh_flags,'/incremental'], output='fresh/out')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.runs(warm)
                        self.runs(fresh)


if __name__ == '__main__':
    unittest.main()
