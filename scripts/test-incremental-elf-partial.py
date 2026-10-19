#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""ELF partial links: edit loops, sparse contribution writes, and fresh byte oracles."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())
TARGETS = ['x86_64-linux-gnu', 'i386-linux-gnu', 'aarch64-linux-gnu', 'aarch64_be-linux-gnu']

class PartialTests(unittest.TestCase):
    def test_structural_edits(self):
        for triple in TARGETS:
            with self.subTest(target=triple), tempfile.TemporaryDirectory(prefix='bald-partial-') as directory:
                d = Path(directory)
                env = dict(os.environ, DEBUGINFOD_URLS='', BALD_CACHE=str(d/'cache'))
                def run(command, fresh=False):
                    result = subprocess.run(command, cwd=d, env=dict(env, BALD_CACHE='0') if fresh else env,
                                            capture_output=True, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                    return result.stderr.decode(errors='replace')
                def compile_unit(name, source):
                    (d/f'{name}.c').write_text(source)
                    run(['clang', '-target', triple, '-O1', '-ffunction-sections', '-fdata-sections',
                         '-c', f'{name}.c', '-o', f'{name}.o'])
                compile_unit('fixed', 'extern int edit(int); const unsigned char stable[131072]={1,2,3}; '
                                     'int fixed(int x){return edit(x)+stable[x&131071];}')
                flags = ['--no-fork', '--threads=1', '--stats', '--incremental', '-r', '--build-id=sha1']
                # Change code size, relocation positions, section membership,
                # symbol sizes, data sizes/alignment, and undefined bindings.
                variants = [(0, 7, 4, 16, False), (1, 8, 4, 16, False), (64, 9, 8, 64, True),
                            (2, 10, 32, 16, True), (0, 11, 4, 16, False), (64, 9, 8, 64, True)]
                for step, (nops, value, count, alignment, extra) in enumerate(variants):
                    compile_unit('edit', f'extern int external(int); int data[{count}] '
                                 f'__attribute__((aligned({alignment})))={{{value}}}; '
                                 f'int edit(int x){{__asm__ volatile(".rept {nops}\\n nop\\n.endr");'
                                 f'return external(x)+data[x%{count}]+{value};}} '
                                 + ('int added(int x){return x+data[0];}' if extra else ''))
                    log = run([BINARY, *flags, 'fixed.o', 'edit.o', '-o', 'out.o'])
                    run([BINARY, *flags, 'fixed.o', 'edit.o', '-o', 'fresh.o'], fresh=True)
                    self.assertTrue((d/'out.o').read_bytes() == (d/'fresh.o').read_bytes(),
                                    f'{triple} step {step}: differs from fresh partial output')
                    if step:
                        stats = re.search(r'ELF partial copies: retained (\d+) bytes, wrote (\d+) bytes, cleared (\d+) bytes', log)
                        self.assertIsNotNone(stats, log)
                        self.assertGreaterEqual(int(stats[1]), 131072, log)
                    log = run([BINARY, *flags, 'fixed.o', 'edit.o', '-o', 'out.o'])
                    self.assertIn('null-link:', log)
                # A damaged output is still rebuilt to canonical bytes; sparse
                # writes must not trust an old manifest after outside mutation.
                damaged = bytearray((d/'out.o').read_bytes())
                damaged[len(damaged)//2] ^= 0x7f
                (d/'out.o').write_bytes(damaged)
                run([BINARY, *flags, 'fixed.o', 'edit.o', '-o', 'out.o'])
                self.assertTrue((d/'out.o').read_bytes() == (d/'fresh.o').read_bytes())

if __name__ == '__main__':
    unittest.main()
