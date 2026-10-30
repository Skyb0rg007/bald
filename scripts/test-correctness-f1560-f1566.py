#!/usr/bin/env python3
"""Real-object regressions for F1560--F1566; run with the configured toolchain."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf

parser = argparse.ArgumentParser()
parser.add_argument('--bald', type=Path, required=True)
args, rest = parser.parse_known_args()
BALD = args.bald.resolve()

class Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-f1560-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ['ld', 'ld.lld', 'lld-link', 'x86_64-w64-mingw32-ld']:
            (self.root / name).symlink_to(BALD)

    def run_cmd(self, argv, ok=True):
        p = subprocess.run(list(map(str, argv)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': '0'})
        if ok:
            self.assertEqual(p.returncode, 0, (argv, p.stderr.decode(errors='replace')))
        return p

    def source(self, name, text):
        p = self.root / name
        p.write_text(text)
        return p

    def asm(self, name, text, triple='x86_64-linux-gnu'):
        src = self.source(name + '.s', text)
        self.run_cmd(['llvm-mc', '-triple', triple, '-mattr=+relax' if triple.startswith('riscv') else '-mattr=', '-filetype=obj', src, '-o', name + '.o'])
        return name + '.o'

    def link(self, inputs, flags=(), flavor='ld', ok=True):
        return self.run_cmd([self.root / flavor, *flags, *inputs, '-o', 'out'], ok)


    def test_f1562_tls_modular_offset(self):
        for triple in ['x86_64-linux-gnu', 'riscv64-linux-gnu', 'aarch64-linux-gnu', 'powerpc64-linux-gnu']:
            obj = self.asm('tls', '.globl tv\n.type tv,@tls_object\n.text\n.quad 0\ntv: .long 1\n.section .tdata,"awT",@progbits\n.long 5\n', triple)
            for flavor in ['ld', 'ld.lld']:
                self.link([obj], ['-shared'], flavor)
                elf = Elf(self.root / 'out')
                tls = next(p[3] for p in elf.segments if p[0] == 7)
                value = elf.sections['.text'][3] + 8
                self.assertEqual(elf.symbols(True)['tv'][0], (value - tls) % (1 << 64))






if __name__ == '__main__':
    unittest.main(argv=[__file__, *rest])
