#!/usr/bin/env python3
"""Mach-O correctness backlog regressions; real inputs, no Apple SDK required.

Usage: test-macho-backlog.py BALD [unittest options]
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = reference_lld('ld64.lld')


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {}
        self.symbols = {}
        self.commands = {}
        at = 32
        for _ in range(struct.unpack_from('<I', self.data, 16)[0]):
            cmd, size = struct.unpack_from('<II', self.data, at)
            self.commands[cmd] = self.data[at:at + size]
            if cmd == 0x19:
                for i in range(struct.unpack_from('<I', self.data, at + 64)[0]):
                    s = at + 72 + 80 * i
                    sect = self.data[s:s + 16].rstrip(b'\0').decode()
                    seg = self.data[s + 16:s + 32].rstrip(b'\0').decode()
                    self.sections[seg, sect] = struct.unpack_from('<QQI', self.data, s + 32) + (struct.unpack_from('<I', self.data, s + 64)[0],)
            elif cmd == 2:
                symoff, count, stroff = struct.unpack_from('<III', self.data, at + 8)
                for i in range(count):
                    name, kind, _, _, value = struct.unpack_from('<IBBHQ', self.data, symoff + 16 * i)
                    if not kind & 0xe0:
                        start = stroff + name
                        self.symbols[self.data[start:self.data.index(0, start)].decode()] = value
            at += size

    def read(self, address, fmt='<Q'):
        for start, size, offset, _ in self.sections.values():
            if start <= address < start + size:
                return struct.unpack_from(fmt, self.data, offset + address - start)[0]
        raise AssertionError(f'unmapped address {address:#x}')


class Backlog(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-macho-backlog-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = 0

    def tool(self, *args, cache=False):
        result = subprocess.run(list(map(str, args)), capture_output=True, text=True,
                                env=dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else '0'), timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout + result.stderr

    def assemble(self, arch, source, name=None):
        self.serial += 1
        path = self.root / (name or f'input-{self.serial}.s')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool('clang', '-target', arch + '-apple-macos11', '-c', path, '-o', obj)
        return obj

    def link(self, arch, objects, flags=(), reference=False, cache=False, version='13'):
        self.serial += 1
        path = self.root / ('cached.dylib' if cache else f'image-{self.serial}.dylib')
        driver = [LLD] if reference else [BALD, '--no-fork', '--threads=1']
        log = self.tool(*driver, '-arch', arch, '-dylib', '-platform_version', 'macos', version, version,
                        *(['--incremental', '--stats'] if cache else []), *flags, *objects, '-o', path, cache=cache)
        return Image(path), log

    def test_large_arm64_section_reaches_thunks_in_both_directions(self):
        obj = self.assemble('arm64', '.text\n.globl _near\n_near: bl _far\nret\n'
                            '.globl _pad\n_pad: .space 0x8100000\n'
                            '.globl _far\n_far: bl _near\nret\n.subsections_via_symbols\n')
        for reference, flags in [(True, []), (False, ['-no_deduplicate']), (False, [])]:
            with self.subTest(reference=reference, flags=flags):
                image, _ = self.link('arm64', [obj], flags, reference=reference)
                for caller, callee in [('_near', '_far'), ('_far', '_near')]:
                    at, target = image.symbols[caller], image.symbols[callee]
                    branch = image.read(at, '<I')
                    self.assertEqual(branch >> 26, 0x25)  # BL
                    delta = branch & 0x3ffffff
                    if delta & 0x2000000:
                        delta -= 0x4000000
                    thunk = at + delta * 4
                    self.assertNotEqual(thunk, target)
                    adrp, add, br = (image.read(thunk + i * 4, '<I') for i in range(3))
                    self.assertEqual(adrp & 0x9f00001f, 0x90000010)
                    pages = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2)
                    if pages & 0x100000:
                        pages -= 0x200000
                    self.assertEqual((thunk & ~0xfff) + pages * 4096 + ((add >> 10) & 0xfff), target)
                    self.assertEqual(br, 0xd61f0200)


if __name__ == '__main__':
    unittest.main()
