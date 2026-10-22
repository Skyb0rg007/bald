#!/usr/bin/env -S uv run --managed-python --script
"""Remaining X-series cases against GNU ld 2.44 and pinned LLD 23.

Usage: scripts/test-remaining-x.py target/release/bald
"""
import shutil
import struct
import unittest
from pathlib import Path
from script_support import load_script

base = load_script('test-cataloged-options.py', 'remaining_x_support')


class RemainingX(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    elf_linkers = base.CatalogedOptions.elf_linkers
    read = base.CatalogedOptions.read

    def archive(self, name, source):
        obj = self.obj(name, source)
        self.run_tool(['ar', 'rcs', name + '.a', obj])
        return name + '.a'

    def execute(self, expected):
        self.assertEqual(self.run_tool([self.root / 'out'], success=False).returncode, expected)

    def pe_sections(self):
        data = (self.root / 'out').read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        start = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
        result = []
        for at in range(start, start + 40 * count, 40):
            name = data[at:at + 8].rstrip(b'\0')
            size, rva, raw, offset = struct.unpack_from('<IIII', data, at + 8)
            chars = struct.unpack_from('<I', data, at + 36)[0]
            result.append((name, chars, data[offset:offset + min(size, raw)], rva))
        return result

    def test_X16_4_note_payloads_do_not_cover_progbits(self):
        note = self.obj('note', '.section .note.mix,"a",@note\n.long 4,4,7\n.asciz "TAG"\n.long 17\n')
        ordinary = self.obj('ordinary', '.section .note.mix,"a",@progbits\n.long 23\n')
        # Same object, same name, different types: assemble distinct names then
        # change the string-table spelling without altering either payload.
        both = self.obj('both', '.section .note.one,"a",@note\n.long 4,4,7\n.asciz "TAG"\n.long 17\n'
                        '.section .note.two,"a",@progbits\n.long 23\n')
        path = self.root / both
        path.write_bytes(path.read_bytes().replace(b'.note.one', b'.note.mix').replace(b'.note.two', b'.note.mix'))
        # Enough contributions to exercise the parallel chunk packer, including
        # its overflow name table. Other objects contain no global definitions.
        filler = self.obj('filler', ''.join(f'.section .filler{i},"a"\n.byte 0\n' for i in range(2200)))
        for lld, pair in enumerate(self.elf_linkers()):
            for partial in [False, True]:
                for inputs in [[note, ordinary], [ordinary, note], [both], [both] + [filler] * 5]:
                    expected = None
                    for linker in pair:
                        self.run_tool([linker, '-o', 'out', 'entry.o', *inputs, *(['-r'] if partial else [])])
                        rows = [line.split(']')[-1].split() for line in self.read('-SW').splitlines() if '.note.mix ' in line]
                        observed = sorted((row[1], int(row[4], 16)) for row in rows)
                        self.assertEqual(observed, [('PROGBITS', 24)] if lld else [('NOTE', 20), ('PROGBITS', 4)])
                        if expected is not None:
                            self.assertEqual(observed, expected)
                        expected = observed







if __name__ == '__main__':
    unittest.main()
