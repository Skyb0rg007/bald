#!/usr/bin/env python3
"""Retained binary regressions for correctness backlog F1480--F1487."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho
from correctness_elf_support import Elf


class Repairs(Audit):
    def linked(self, flavor, objects, flags=()):
        result, path = self.link(flavor, objects, flags)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(path)

    def test_f1486_truncated_words(self):
        for arch in ['riscv64', 'loongarch64']:
            obj = self.obj(arch, '.globl _start\n_start: ret\n.data\n.word far\n.word far+4\n', arch + '-linux-gnu')
            for flavor in ['bald', 'ld.lld']:
                for value in [0x100001000, 0x1fffffffc, 0x200000000, 0xffffffffffffffff]:
                    image = self.linked(flavor, [obj], ['--defsym', f'far={value:#x}'])
                    self.assertEqual(image.section_bytes(image.sections['.data']),
                                     struct.pack('<II', value & 0xffffffff, (value + 4) & 0xffffffff))


    def test_f1480_removing_gnu_list_entries(self):
        for table in ['.ctors', '.ctors.12345', '.dtors', '.dtors.12345']:
            for removal in ['gone', 'shrunk']:
                main = self.obj('main', '.text\n.globl main\nmain: ret\n', 'x86_64-w64-windows-gnu')
                fixed = self.obj('fixed', f'.text\n.globl cb\ncb: ret\n.section {table},"dw"\n.quad cb\n', 'x86_64-w64-windows-gnu')
                source = f'.text\n.globl ca\nca: ret\n.section {table},"dw"\n.quad ca,ca\n'
                edit = self.obj('edit', source, 'x86_64-w64-windows-gnu')
                flags = ['-m', 'i386pep', '--entry', 'main', '--subsystem', 'console']
                first, _ = self.link('bald', [main,edit,fixed], flags, warm=True)
                self.assertEqual(first.returncode, 0, first.stderr.decode())
                source = '.text\n.globl ca\nca: nop\nret\n'
                if removal == 'shrunk':
                    source += f'.section {table},"dw"\n.quad ca\n'
                self.obj('edit', source, 'x86_64-w64-windows-gnu')
                self.compare('bald', [main,edit,fixed], flags)








if __name__ == '__main__':
    Repairs.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
