#!/usr/bin/env python3
"""F2018 and F2151: PE alignment and script RVA values."""
from pathlib import Path
import sys
import struct
import unittest
from correctness_completion_support import Audit

class PeScriptValues(Audit):
    def test_pe_alignment_and_rva(self):
        for target, emulation, base in [('x86_64-w64-windows-gnu', 'i386pep', 0x140000000), ('i686-w64-windows-gnu', 'i386pe', 0x400000)]:
            obj = self.obj('pe', '.text\n.globl start\nstart: ret\n.section .foo,"dw"\n.balign 32\n.long 1\n', target=target)
            for address in ['BLOCK(0x1000)', 'BLOCK(0x100)', 'ALIGN(0x2000)']:
                script = self.root / 'pe.ld'
                script.write_text(f'SECTIONS {{ . = {base} + 0x1000; .text : {{ *(.text) }} .foo {address} : {{ *(.foo) rva = . - {base}; }} .bar : {{ LONG(ALIGNOF(.foo)) LONG(rva) }} }}')
                result, image = self.link('bald', [obj], ['-m', emulation, '-T', script, '-e', 'start'])
                self.assertEqual(result.returncode, 0, result.stderr)
                data = image.read_bytes()
                pe = struct.unpack_from('<I', data, 60)[0]
                count = struct.unpack_from('<H', data, pe + 6)[0]
                optional = struct.unpack_from('<H', data, pe + 20)[0]
                rows = {}
                for j in range(count):
                    at = pe + 24 + optional + 40*j
                    name = data[at:at+8].rstrip(b'\0')
                    size, rva, raw_size, raw = struct.unpack_from('<4I', data, at+8)
                    rows[name] = (rva, data[raw:raw+size])
                self.assertEqual(struct.unpack_from('<II', rows[b'.bar'][1]), (32, rows[b'.foo'][0]+4))

if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
