#!/usr/bin/env python3
"""Adversarial on-disk cache records must rebuild or preserve cold semantics."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64
BALD = str(Path(sys.argv.pop(1)).resolve())


class Records(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)

    def test_splices_and_interrupted_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            def tool(args, cache='0', ok=True):
                p = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=90)
                self.assertEqual(p.returncode == 0, ok, p.stderr.decode(errors='replace'))
                return p.stderr.decode(errors='replace')
            def compile(value):
                (d/'a.s').write_text(f'.globl _start\n_start: mov ${value},%edi\nmov $60,%eax\nsyscall\n.globl label{value}\nlabel{value}: .quad {value}\n')
                tool(['clang', '-c', 'a.s', '-o', 'a.o'])
            (d/'b.s').write_text('.globl other\nother: .quad 123\n')
            tool(['clang', '-c', 'b.s', '-o', 'b.o'])
            flags = [BALD, '--no-fork', '--threads=1', '--stats', '--incremental', 'a.o', 'b.o']
            cache = str(d/'cache')
            compile(17)
            tool([*flags, '-o', 'out'], cache)
            old = (d/'cache').read_bytes()
            compile(23)
            tool([*flags, '-o', 'out'], cache)
            new = (d/'cache').read_bytes()
            tool([*flags, '-o', 'fresh'])
            expected = (d/'fresh').read_bytes()
            self.assertIn('null-link:', tool([*flags, '-o', 'out'], cache))
            # Current format: prefix, name-hash keys, then 152-byte descriptors.
            # Wire-format geometry is intentionally pinned by this mutation test.
            first = 216 + 1026 * 8
            self.assertEqual(new[struct.unpack_from('<Q', new, first)[0]:][:3], b'a.o')
            mutations = []
            for cut in [0, 8, 44, 52, 60, 120, 160, 200, 216, first, first+76, len(new)-1]:
                mutations.append((f'truncate-{cut}', new[:cut]))
            for end in [44, 52, 60, 120, 160, 200, 216, first, first+152, len(new)//2]:
                mutations.append((f'old-prefix-{end}', old[:end]+new[end:]))
                mutations.append((f'new-prefix-{end}', new[:end]+old[end:]))
            for field in [0, 8, 16, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144]:
                data = bytearray(new)
                data[first+field:first+field+4] = new[first+152+field:first+152+field+4]
                mutations.append((f'descriptor-field-{field}', data))
            data = bytearray(new)
            data[first:first+152], data[first+152:first+304] = data[first+152:first+304], data[first:first+152]
            mutations.append(('ordered-descriptor-swap', data))
            for name, damaged in mutations:
                with self.subTest(mutation=name):
                    (d/'cache').write_bytes(damaged)
                    log = tool([*flags, '-o', 'out'], cache)
                    print(name, next((line for line in log.splitlines() if 'fell back' in line or 'declined:' in line or 'null-link:' in line or 'patch-link:' in line), 'full'))
                    self.assertEqual((d/'out').read_bytes(), expected)
                    self.assertEqual(subprocess.run([d/'out']).returncode, 23)
            # Repeated positional renames retain descriptor/path bindings.
            for name in ['c.o', 'd.o', 'a.o']:
                previous = flags[-2]
                (d/previous).rename(d/name)
                flags[-2] = name
                tool([*flags, '-o', 'out'], cache)
                tool([*flags, '-o', 'fresh'])
                self.assertEqual((d/'out').read_bytes(), (d/'fresh').read_bytes())
                self.assertIn('null-link:', tool([*flags, '-o', 'out'], cache))
            # Malformed-cache recovery must retain duplicate-symbol diagnostics.
            (d/'b.s').write_text('.globl _start\n_start: ret\n')
            tool(['clang', '-c', 'b.s', '-o', 'b.o'])
            (d/'cache').write_bytes(old[:200] + new[200:])
            warm = tool([*flags, '-o', 'out'], cache, False)
            fresh = tool([*flags, '-o', 'fresh'], ok=False)
            for log in [warm, fresh]:
                self.assertIn('duplicate', log)
                self.assertIn('_start', log)

if __name__ == '__main__': unittest.main()
