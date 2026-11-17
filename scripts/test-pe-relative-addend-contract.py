#!/usr/bin/env python3
"""PE relative relocations preserve the final displacement."""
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
    def test_pe32_rel32_wraps_in_the_native_address_domain(self):
        use = self.obj('call', '.text\n.globl _entry\n_entry:call _target-1\nret\n',
                       'i686-windows-msvc')
        target = self.obj('target', '.globl _target\n.set _target,0x80401005\n',
                          'i686-windows-msvc')
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            flags = (['/entry:entry', '/subsystem:console', '/safeseh:no', '/base:0x400000']
                     if flavor == 'lld-link' else ['-m', 'i386pe', '-e', '_entry', '--image-base=0x400000'])
            if flavor == 'bald':
                flags += ['--personality=gnu']
            result, image = self.link(flavor, [use, target], flags)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            data, table = sections(image)
            _, rva, _, raw = table[b'.text']
            self.assertEqual(data[raw], 0xe8)
            delta = struct.unpack_from('<i', data, raw + 1)[0]
            self.assertEqual((0x400000 + rva + 5 + delta) & 0xffffffff, 0x80401004)

    def test_narrow_gnu_pc_relative_checks_the_sum(self):
        use = self.obj('short', '.text\n.globl entry\nentry:.byte 0xeb\n.long target-100\n'
                       '.space 92,0x90\nret\n.space 102,0x90\n', 'x86_64-windows-msvc')
        target = self.obj('end', '.text\n.globl target\ntarget:ret\n', 'x86_64-windows-msvc')
        original = use.read_bytes()
        # Clang emits a standard AMD64 address relocation. Replace it with
        # GNU COFF PC8, keeping the low byte of its in-place addend.
        self.assertEqual(original[20:28], b'.text\0\0\0')
        raw, reloc = struct.unpack_from('<II', original, 40)
        self.assertEqual(struct.unpack_from('<i', original, raw + 1)[0], -100)
        for addend, success in [(-100, True), (0, False), (-99, True)]:
            data = bytearray(original)
            struct.pack_into('<H', data, reloc + 8, 0x12)
            data[raw + 1:raw + 5] = bytes([addend & 255, 0x90, 0x90, 0x90])
            use.write_bytes(data)
            flags = ['--personality=gnu', '-m', 'i386pep', '-e', 'entry']
            result, image = self.link('bald', [use, target], flags)
            self.assertEqual(result.returncode == 0, success, result.stderr.decode())
            if success:
                data, table = sections(image)
                self.assertEqual(data[table[b'.text'][3] + 1], 195 + addend)
            else:
                self.assertIn(b'truncated to fit 8 bits', result.stderr)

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
