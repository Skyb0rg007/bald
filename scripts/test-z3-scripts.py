#!/usr/bin/env python3
"""Round-three script contracts against GNU ld 2.44 and pinned LLD."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')


class Scripts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-z3-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'ld.lld').symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', BALD_RELINK_CACHE='off')
        self.obj('start', '.text\n.global _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n')

    def run_tool(self, *args):
        p = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, f'{args}\n{p.stderr}')
        return p.stdout

    def obj(self, name, source, flags=()):
        (self.root / (name + '.s')).write_text(source)
        self.run_tool('as', *flags, name + '.s', '-o', name + '.o')
        return name + '.o'

    def link(self, script, *flags, lld=False, reference=False, objects=('start.o',)):
        (self.root / 'script.ld').write_text(script)
        linker = LLD if reference and lld else 'ld' if reference else self.root / 'ld.lld' if lld else BINARY
        self.run_tool(linker, '-T', 'script.ld', *flags, *objects, '-o', 'image')
        return self.root / 'image'

    def sections(self):
        data = (self.root / 'image').read_bytes()
        off = struct.unpack_from('<Q', data, 40)[0]
        size, count, names = struct.unpack_from('<HHH', data, 58)
        rows = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size) for i in range(count)]
        strings = rows[names]
        strings = data[strings[4]:strings[4] + strings[5]]
        return [(strings[r[0]:].split(b'\0', 1)[0].decode(), r) for r in rows]

    def section(self, name):
        return next(row for n, row in self.sections() if n == name)

    def symbols(self):
        result = {}
        for line in self.run_tool('readelf', '-sW', 'image').splitlines():
            parts = line.split()
            if len(parts) == 8 and parts[0][:-1].isdigit():
                result[parts[7]] = (int(parts[1], 16), *parts[2:7])
        return result




    def test_Z3_2_gnu_assignment_metadata_inside_and_outside_sections(self):
        self.obj('alias', '.text\n.globl f\n.hidden f\n.type f,@function\nf: ret\n')
        script = 'a = f; b = f + 1; c = b; SECTIONS { .text 0x1000 : { inner = f; inner_expr = f + 1; *(.text) } }'
        for reference in [True, False]:
            self.link(script, '-shared', reference=reference, objects=('alias.o',))
            syms = self.symbols()
            for name in ['a', 'b', 'c', 'inner', 'inner_expr']:
                self.assertEqual(syms[name][2:4], ('FUNC', 'LOCAL'), name)
                exports = self.run_tool('readelf', '--dyn-syms', '-W', 'image')
                self.assertFalse(any(line.split()[-1:] == [name] for line in exports.splitlines()))




    def lmas(self):
        result = {}
        for line in self.run_tool('objdump', '-h', 'image').splitlines():
            f = line.split()
            if len(f) >= 7 and f[0].isdigit():
                result[f[1]] = tuple(int(v, 16) for v in f[2:5])
        return result

    def phdrs(self):
        data = (self.root / 'image').read_bytes()
        offset = struct.unpack_from('<Q', data, 32)[0]
        size, count = struct.unpack_from('<HH', data, 54)
        return [struct.unpack_from('<IIQQQQQQ', data, offset + i * size) for i in range(count)]

    def test_Z3_4_forward_phdr_inheritance_maps_entry(self):
        script = 'PHDRS { code PT_LOAD; } SECTIONS { . = 0x400000; .text : { *(.text) } .tail : { BYTE(1); } :code }'
        for reference in [True, False]:
            self.link(script, reference=reference)
            addr = self.symbols()['_start'][0]
            self.assertTrue(any(p[0] == 1 and p[3] <= addr < p[3] + p[6] for p in self.phdrs()))
            result = subprocess.run([self.root / 'image'], timeout=5)
            self.assertEqual(result.returncode, 23)





    def test_Z3_10_phdr_only_load_excludes_elf_header(self):
        script = 'PHDRS { p PT_LOAD PHDRS; } SECTIONS { .text SIZEOF_HEADERS : { *(.text) } :p }'
        for reference in [True, False]:
            self.link(script, reference=reference)
            p = self.phdrs()[0]
            self.assertEqual(p[2], 64)
            self.assertEqual(p[5], p[6])
            self.assertEqual(p[6], 56 + 12)



if __name__ == '__main__':
    unittest.main()
