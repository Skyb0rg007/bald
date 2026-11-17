#!/usr/bin/env python3
"""AMD64 REL32 checks the complete displacement, after applying its addend."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit


def sections(path):
    # Read file-backed fields directly: the virtual .bss is larger than 2 GiB.
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    at = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
    result = {}
    for i in range(struct.unpack_from('<H', data, pe + 6)[0]):
        row = at + 40 * i
        name = data[row:row + 8].rstrip(b'\0')
        result[name] = struct.unpack_from('<4I', data, row + 8)
    return data, result


class RelativeAddends(Audit):
    def test_far_symbol_plus_addend_reaches_the_nearby_object(self):
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            flags = (['/entry:entry', '/subsystem:console', '/opt:noref'] if flavor == 'lld-link'
                     else ['-m', 'i386pep', '-e', 'entry'])
            if flavor == 'bald':
                flags += ['--personality=gnu']
            for padding in [0x80002000, 0x80004000, 0x80002000]:
                with self.subTest(flavor=flavor, padding=hex(padding)):
                    obj = self.obj('relative', '.text\n.globl entry\n'
                                   'entry:lea end-0x80000000(%rip),%rax\n'
                                   'movabs $end-0x80000000,%rcx\nret\n'
                                   f'.bss\n.space {padding}\nend:\n.byte 0\n', 'x86_64-windows-msvc')
                    for warm in [True, False]:
                        incremental = '/incremental' if flavor == 'lld-link' else '--incremental'
                        result, image = self.link(flavor, [obj], flags + ([] if warm else [incremental]),
                                                  output='out' if warm else 'fresh/out', warm=warm)
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        data, table = sections(image)
                        _, text_rva, _, text_offset = table[b'.text']
                        pe = struct.unpack_from('<I', data, 60)[0]
                        entry = struct.unpack_from('<I', data, pe + 40)[0]
                        base = struct.unpack_from('<Q', data, pe + 48)[0]
                        code = text_offset + entry - text_rva
                        displacement = struct.unpack_from('<i', data, code + 3)[0]
                        address = struct.unpack_from('<Q', data, code + 9)[0]
                        self.assertEqual(base + entry + 7 + displacement, address)
                        self.assertLess(len(data), 4 << 20)

    def test_final_overflow_is_still_rejected(self):
        obj = self.obj('overflow', '.text\n.globl entry\nentry:lea end(%rip),%rax\nret\n'
                       '.bss\n.space 0x80002000\nend:\n.byte 0\n', 'x86_64-windows-msvc')
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            flags = (['/entry:entry', '/subsystem:console', '/opt:noref'] if flavor == 'lld-link'
                     else ['-m', 'i386pep', '-e', 'entry'])
            if flavor == 'bald':
                flags += ['--personality=gnu']
            self.compare(flavor, [obj], flags, success=False)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
