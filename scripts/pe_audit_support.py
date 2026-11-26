"""PE image reader and lld-link-style link fixture shared by the PE audit scripts.

Importing this takes bald's path from ``sys.argv[1]`` (and removes it).
Requires clang and LLVM tools.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = str(Path(sys.argv.pop(1)).resolve())
ARCHES = ('x86_64', 'i686', 'aarch64')


def u16(data, at):
    return struct.unpack_from('<H', data, at)[0]


def u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        pe = u32(self.data, 60)
        opt = pe + 24
        self.entry = u32(self.data, opt + 16)
        self.pe32 = u16(self.data, opt) == 0x10b
        self.base = (u32(self.data, opt + 28) if self.pe32
                     else struct.unpack_from('<Q', self.data, opt + 24)[0])
        self.directories = opt + (96 if self.pe32 else 112)
        self.sections = {}
        for i in range(u16(self.data, pe + 6)):
            at = opt + u16(self.data, pe + 20) + i * 40
            name = self.data[at:at + 8].rstrip(b'\0')
            size, rva, raw, offset = struct.unpack_from('<IIII', self.data, at + 8)
            self.sections[name] = (rva, size, raw, offset)

    def at(self, rva):
        for start, size, raw, offset in self.sections.values():
            if start <= rva < start + min(size, raw):
                return offset + rva - start
        raise AssertionError(f'unmapped RVA {rva:#x}')

    def section(self, name):
        _, size, raw, offset = self.sections[name]
        return self.data[offset:offset + min(size, raw)]


class Linking(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-pe-coff-audit-')
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')

    def tool(self, args, success=True):
        result = subprocess.run([str(a) for a in args], cwd=self.directory,
                                env=self.env, capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def cc(self, name, source, arch='x86_64'):
        path = self.directory / (name + '.s')
        path.write_text(source)
        obj = path.with_suffix('.obj')
        self.tool(['clang', '-target', arch + '-pc-windows-msvc', '-c', path, '-o', obj])
        return obj

    def entry(self, arch='x86_64', extra=''):
        prefix = '_' if arch == 'i686' else ''
        return self.cc('entry-' + arch,
                       f'.text\n.globl {prefix}entry\n{prefix}entry:ret\n' + extra, arch)

    def link(self, name, objects, *flags, success=True, binary=BINARY):
        output = self.directory / (name + '.exe')
        # These fixtures require lld-link semantics regardless of the executable's name.
        driver = ['-flavor', 'link'] if binary == BINARY else []
        result = self.tool([binary, *driver, '/entry:entry', '/subsystem:console', '/safeseh:no',
                            '/out:' + str(output), *flags, *objects], success)
        return (Image(output), result) if success else result
