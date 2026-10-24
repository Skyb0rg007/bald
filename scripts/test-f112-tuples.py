#!/usr/bin/env python3
"""Structured relocation edits exercise warm proofs and match fresh Wasm."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
BALD = str(Path(sys.argv.pop(1)).resolve())

class Tuples(unittest.TestCase):
    def test_successive_tuple_and_offset_edits(self):
        for width in [32, 64]:
            with self.subTest(width=width), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d/'fresh').mkdir()
                def tool(args, cache='0'):
                    p = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=90)
                    self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
                    return p.stderr.decode(errors='replace')
                flags = [BALD, '--wasm', '--no-entry', '--threads=1', '--stats', '--incremental', '--export=run', 'edit.o']
                if width == 64:
                    flags += ['-mwasm64']
                pairs = [(1, 2), (2, 1), (3, 0), (1, 2)]
                if width == 64:
                    pairs += [(81985529216486895, -8579784930418972955), (1, 2)]
                logs = []
                for index, (a,b) in enumerate(pairs):
                    for nops in ['', 'nop\nnop\n']:
                        # Swap symbol indices, addends, positions and multiplicity independently.
                        first, second = ('datum', 'other') if index % 2 else ('other', 'datum')
                        source = f'.text\n.globl run\n.functype run () -> (i{width})\nrun:\n.functype run () -> (i{width})\n'
                        source += f'i{width}.const {first}{a:+}\n{nops}i{width}.const {second}{b:+}\ni{width}.add\n'
                        if index == 2:
                            source += f'i{width}.const {second}{b:+}\ni{width}.add\n'
                        source += 'end_function\n.section .data.datum,"",@\n.globl datum\ndatum:\n.int64 42\n.size datum,8\n.globl other\nother:\n.int64 43\n.size other,8\n'
                        (d/'edit.s').write_text(source)
                        tool(['clang', '-target', f'wasm{width}', '-c', 'edit.s', '-o', 'edit.o'])
                        log = tool([*flags, '-o', 'out'], str(d/'cache'))
                        logs.append(log)
                        tool([*flags, '-o', 'fresh/out'])
                        self.assertEqual((d/'out').read_bytes(), (d/'fresh/out').read_bytes())
                        self.assertIn('null-link:', tool([*flags, '-o', 'out'], str(d/'cache')))
                self.assertTrue(any('patch-link:' in log for log in logs), '\n'.join(logs))
                print(f'wasm{width}: '+str([next((line for line in log.splitlines() if 'patch-link:' in line or 'fell back' in line or 'declined:' in line), 'full') for log in logs]))

if __name__ == '__main__': unittest.main()
