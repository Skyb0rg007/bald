#!/usr/bin/env python3
"""Import naming, GNU DLL flag, and discarded PC-relative debug fields."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_pe_image import Pe
Audit.binary = Path(sys.argv.pop(1)).resolve()

class Backlog(Audit):
    def test_import_names(self):
        obj = self.obj('s', '.text\n.def _SFun@8; .scl 2; .type 32; .endef\n.globl _SFun@8\n_SFun@8: ret\n', target='i686-w64-windows-gnu')
        for flags, definition, expected in [
            (['--export-all-symbols', '--add-stdcall-alias'], '', ['_SFun', '_SFun@8']),
            ([], 'SFun = SFun@8', ['_SFun']),
            (['--kill-at'], 'SFun', ['_SFun@8']),
            ([], 'SFun', ['_SFun@8']),
        ]:
            deffile = self.root / 's.def'
            deffile.write_text('EXPORTS\n' + definition + '\n')
            library = self.root / 's.a'
            result, _ = self.link('bald', [obj, deffile], ['-m', 'i386pe', '--shared', '-e', '0', '--out-implib=' + str(library), *flags])
            self.assertEqual(result.returncode, 0, result.stderr)
            symbols = self.checked(['llvm-nm', '--defined-only', library]).splitlines()
            offered = [line.split()[-1].decode() for line in symbols if line.split() and b' T ' in line and not line.split()[-1].startswith(b'__imp_')]
            self.assertEqual(sorted(offered), sorted(expected))

    def test_dll_emulation_flag(self):
        obj = self.obj('d', '.text\n.globl start\nstart: ret\n.data\n.long __dll__\n', target='x86_64-w64-windows-gnu')
        for flags, value in [(['--shared'], 0), (['--dll'], 1), (['--shared', '--dll'], 1)]:
            result, path = self.link('bald', [obj], ['-m', 'i386pep', '-e', 'start', *flags])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(bytes(Pe(path).memory[Pe(path).sections[b'.data'][1]:Pe(path).sections[b'.data'][1]+4]), struct.pack('<I', value))


if __name__ == '__main__': unittest.main()
