#!/usr/bin/env python3
"""ELF family regression against GNU ld and pinned LLD."""
import subprocess
import sys
import unittest
from script_support import load_script

base = load_script("test-z4-resolution.py", "family_support")
# The shared fixture module owns reference linker paths.
base.GNU = base.base.GNU


class Family(unittest.TestCase):
    setUp = base.Resolution.setUp
    run_tool = base.Resolution.run_tool
    obj = base.Resolution.obj
    elf_linkers = base.Resolution.elf_linkers
    read = base.Resolution.read
    dso = base.Resolution.dso
    symbol = base.Resolution.symbol


    def test_dynamic_common_alignment(self):
        common = self.obj('common', '.bss\n.byte 0\n.comm value,4,4\n'
                          '.text\n.globl _start\n_start: call probe@PLT\n'
                          'mov $60,%eax; xor %edi,%edi; syscall\n')
        for align in [16, 64, 4096]:
            for section in ['.bss', '.data']:
                library = self.dso('provider', f'{section}\n.balign {align}\n'
                                   '.globl value\n.type value,@object\n'
                                   'value: .zero 64\n.size value,64\n'
                                   '.text\n.globl probe\nprobe: mov value@GOTPCREL(%rip),%rax\n'
                                   'movaps (%rax),%xmm0; ret\n')
                for mode in [[], ['-pie'], ['-shared']]:
                    for needed in [[], ['--as-needed']]:
                        for linker in [base.GNU, self.root / 'bald']:
                            with self.subTest(align=align, section=section, mode=mode,
                                              needed=needed, linker=str(linker)):
                                self.run_tool([linker, '-o', 'out', *mode, common,
                                               *needed, library, '-rpath', str(self.root),
                                               '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2'])
                                symbol = self.symbol('value')
                                self.assertEqual(int(symbol[1], 16) % align, 0)
                                self.assertEqual(int(symbol[2]), 64 if section == '.bss' else 0)
                                if '-shared' not in mode:
                                    self.run_tool([self.root / 'out'])



if __name__ == "__main__":
    unittest.main()
