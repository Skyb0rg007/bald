#!/usr/bin/env python3
"""F183: decode MEMORY placement against GNU ld, including overflow policy.

Usage: python3 scripts/test-elf-memory-attributes.py /path/to/bald -v
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_gnu_ld

BINARY = str(Path(sys.argv.pop(1)).resolve())


class MemoryAttributes(unittest.TestCase):
    def setUp(self):
        require_gnu_ld(self)
        tmp = tempfile.TemporaryDirectory(prefix='bald-memory-attributes-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(os.environ, BALD_CACHE='0', BALD_RELINK_CACHE='0')

    def run_tool(self, *args):
        return subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=20)

    def obj(self, flags, kind, size):
        (self.root/'input.s').write_text(
            f'.section .probe,"{flags}",@{kind}\n.globl probe_start\n'
            f'probe_start:\n.space {size}\n')
        p = self.run_tool('as', 'input.s', '-o', 'input.o')
        self.assertEqual(p.returncode, 0, p.stderr)

    def section(self):
        data = (self.root/'image').read_bytes()
        offset = struct.unpack_from('<Q', data, 40)[0]
        size, count, names = struct.unpack_from('<HHH', data, 58)
        rows = [struct.unpack_from('<IIQQQQIIQQ', data, offset+i*size)
                for i in range(count)]
        strings = rows[names]
        strings = data[strings[4]:strings[4]+strings[5]]
        section = None
        symbol = None
        for row in rows:
            if strings[row[0]:].split(b'\0', 1)[0] == b'.probe':
                section = row[1], row[2], row[3], row[5]
            if row[1] == 2:  # SHT_SYMTAB; independently decode the zero-size marker.
                names = rows[row[6]]
                names = data[names[4]:names[4]+names[5]]
                for off in range(row[4], row[4]+row[5], row[9]):
                    name, _, _, index, value, size = struct.unpack_from('<IBBHQQ', data, off)
                    if names[name:].split(b'\0', 1)[0] == b'probe_start':
                        if index in (0, 0xfff1):
                            owner = 'UND' if index == 0 else 'ABS'
                        else:
                            owner = strings[rows[index][0]:].split(b'\0', 1)[0].decode()
                        symbol = value, size, owner
        self.assertIsNotNone(symbol)
        return section, symbol

    def compare(self, script, overflow=False):
        (self.root/'script.ld').write_text(script)
        results = []
        for linker in ('ld', BINARY):
            p = self.run_tool(linker, '-T', 'script.ld', 'input.o', '-o', 'image')
            if overflow:
                self.assertNotEqual(p.returncode, 0, (linker, script))
                self.assertRegex(p.stderr.lower(), r'overflow|will not fit', (linker, p.stderr))
                self.assertIn('first', p.stderr, (linker, p.stderr))
            else:
                self.assertEqual(p.returncode, 0, (linker, script, p.stderr))
                results.append(self.section())
        if not overflow:
            self.assertEqual(results[1], results[0], script)
        return results[0][0] if results else None

    def test_section_capabilities_and_attribute_spellings(self):
        # Writable code, NOTE and TLS must use their real input properties.
        classes = [('ax', 'progbits'), ('awx', 'progbits'), ('a', 'progbits'),
                   ('aw', 'progbits'), ('a', 'note'), ('awT', 'progbits'),
                   ('awT', 'nobits'), ('aw', 'nobits'), ('a', 'nobits'),
                   ('', 'progbits')]
        # A lone lowercase `l` is GNU's LENGTH keyword; use L and il.
        attrs = ['r', 'w', 'x', 'a', 'i', 'il', 'rx', 'xr', 'rw', 'wr',
                 'rwx', 'wxr', 'a!x', 'a!x!x', 'r!w!x', 'r!wx', 'w!x',
                 'x!w', 'ai!rx', 'ia!xr', 'R', 'W', 'X', 'A', 'I', 'L',
                 '!x', '!x!x', '!r', '!w', '!i', '!a']
        for flags, kind in classes:
            for size in (0, 16):
                self.obj(flags, kind, size)
                for attr in attrs:
                    with self.subTest(flags=flags, kind=kind, size=size, attr=attr):
                        self.compare(
                            f'MEMORY {{ first ({attr}) : ORIGIN = 0x400000, LENGTH = 4096 '
                            'second (rwxail) : ORIGIN = 0x500000, LENGTH = 4096 } '
                            'SECTIONS { .probe : { *(.probe) } /DISCARD/ : { *(*) } }')

    def test_first_eligible_region_and_explicit_override(self):
        for flags, kind in [('ax', 'progbits'), ('a', 'progbits'),
                            ('aw', 'progbits'), ('aw', 'nobits'), ('awT', 'progbits')]:
            self.obj(flags, kind, 16)
            for override, expected in [('', 0x400000), ('>second', 0x500000),
                                       ('>third', 0x600000)]:
                with self.subTest(flags=flags, kind=kind, override=override):
                    row = self.compare(
                        'MEMORY { first (rwxail) : ORIGIN = 0x400000, LENGTH = 4096 '
                        'second (rwxail) : ORIGIN = 0x500000, LENGTH = 4096 '
                        'third (!a) : ORIGIN = 0x600000, LENGTH = 4096 } '
                        'SECTIONS { .probe : { *(.probe) } ' + override +
                        ' /DISCARD/ : { *(*) } }')
                    self.assertEqual(row[2], expected)

    def test_overflow_does_not_try_later_eligible_regions(self):
        self.obj('aw', 'progbits', 16)
        for attrs in ('w', 'a', 'rwxail'):
            with self.subTest(attrs=attrs):
                prefix = (f'MEMORY {{ first ({attrs}) : ORIGIN = 0x400000, LENGTH = 8 '
                          'second (w) : ORIGIN = 0x500000, LENGTH = 4096 } ')
                self.compare(prefix + 'SECTIONS { .probe : { *(.probe) } '
                             '/DISCARD/ : { *(*) } }', overflow=True)
                row = self.compare(prefix + 'SECTIONS { .probe : { *(.probe) } >second '
                                   '/DISCARD/ : { *(*) } }')
                self.assertEqual(row[2], 0x500000)

    def test_empty_definition_remains_usable_by_a_later_link(self):
        self.obj('ax', 'progbits', 0)
        self.compare('MEMORY { first (r) : ORIGIN = 0x400000, LENGTH = 4096 } '
                     'SECTIONS { .probe : { *(.probe) } /DISCARD/ : { *(*) } }')
        (self.root/'consumer.s').write_text(
            '.text\n.globl _start\n_start: mov $probe_start,%edi\n'
            'shr $22,%edi\nmov $60,%eax\nsyscall\n')
        p = self.run_tool('as', 'consumer.s', '-o', 'consumer.o')
        self.assertEqual(p.returncode, 0, p.stderr)
        # GNU must see a definition in Bald's output, not an undefined symbol.
        p = self.run_tool('ld', '--just-symbols=image', 'consumer.o', '-o', 'consumer')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.run_tool(self.root/'consumer').returncode, 1)

    def test_empty_definition_keeps_a_live_neighbor(self):
        (self.root/'input.s').write_text(
            '.text\n.byte 0xc3\n.section .probe,"a",@progbits\n'
            '.globl probe_start\nprobe_start:\n')
        p = self.run_tool('as', 'input.s', '-o', 'input.o')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.compare('MEMORY { first (r) : ORIGIN = 0x400000, LENGTH = 4096 } '
                     'SECTIONS { .text : { *(.text) } .probe : { *(.probe) } '
                     '/DISCARD/ : { *(*) } }')


if __name__ == '__main__':
    unittest.main()
