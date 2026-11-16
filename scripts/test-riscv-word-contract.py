#!/usr/bin/env python3
"""RISC-V word arithmetic computes differences modulo the field width."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class RiscvWords(Audit):
    def test_set_sub_pairs_with_high_addresses_and_cached_edits(self):
        for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
            for personality in ['gnu', 'lld']:
                for high in [4, 8, 4]:
                    with self.subTest(target=target, personality=personality, high=high):
                        obj = self.obj('labels', '.option norvc\n.text\n.globl _start,lo,hi\n_start:\nlo:\n' +
                                       '.byte 0\n' * high + 'hi:ret\n' + '.byte 0\n' * (12-high) +
                                       '.data\n.globl field\nfield:.word 0\n'
                                       '.reloc field,R_RISCV_SET32,hi\n.reloc field,R_RISCV_SUB32,lo\n', target)
                        image, _ = self.compare('bald', [obj], [f'--personality={personality}', '-Ttext=0x80001000'])
                        elf = Elf(image)
                        symbols = elf.symbols()
                        self.assertEqual(symbols['hi'][0] - symbols['lo'][0], high)
                        self.assertEqual(struct.unpack('<I', elf.bytes_at(symbols['field'][0], 4))[0], high)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
