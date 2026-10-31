#!/usr/bin/env python3
"""Regression contracts for removed descriptions, TLS and PROVIDE demand."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()

class Contracts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for mode in ['ld', 'ld.lld']:
            (self.root / mode).symlink_to(BINARY)
        self.run_tool('as', '-o', 'a.o', input='.globl _start\n.text\n_start: ret\n.data\n.quad 1\n.section .tdata,"awT",@progbits\n.long 7\n.section .tbss,"awT",@nobits\n.zero 4\n')

    def run_tool(self, *args, **kwargs):
        p = subprocess.run(args, cwd=self.root, text=True, capture_output=True,
                           env=dict(os.environ, BALD_CACHE='off'), **kwargs)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def link(self, script, lld=False, flags=()):
        (self.root / 'a.ld').write_text(script)
        self.run_tool(str(self.root / ('ld.lld' if lld else 'ld')), '-T', 'a.ld', 'a.o', '-o', 'out', *flags)
        return {line.split()[-1]: int(line.split()[0], 16) for line in self.run_tool('nm', 'out').splitlines() if len(line.split()) == 3 and line.split()[0] != 'U'}

    def test_removed_geometry(self):
        for statement in ['*(.missing)', 'FILL(0)', 'PROVIDE(unused = .);', 'PROVIDE_HIDDEN(unused = .);']:
            s = self.link('SECTIONS { . = 0x400000; .text : { *(.text) } .e : ALIGN(64) { '+statement+' } mark = .; .data : { *(.data) } a = ALIGNOF(.e); }')
            self.assertEqual(s['mark'], 0x400001)
            self.assertEqual(s['a'], 0 if statement.startswith('*') else 64)

    def test_removed_at_references(self):
        s = self.link('SECTIONS { . = 0x400000; .text : { *(.text) } .e : AT(ADDR(.e)+4096) { *(.missing) } a = ALIGNOF(.e); }')
        self.assertEqual(s['a'], 0)

    def test_removed_unknown_regions(self):
        self.link('SECTIONS { .text : { *(.text) } .empty : { *(.missing) } > MISSING AT> OTHER }', True)

    def test_layout_divisors(self):
        for expr in ['. + 64 / (. - ADDR(.data))', '. + 64 / SIZEOF(.data)']:
            self.link('SECTIONS { .text : { *(.text) } .data : { *(.data) . = '+expr+'; } }', True)

    def test_forced_provide(self):
        s = self.link('PROVIDE(forced = 123);', True, ['-u', 'forced'])
        self.assertEqual(s['forced'], 123)

    def test_ordered_provide(self):
        for lld in [False, True]:
            for flags in [[], ['-shared']]:
                s = self.link('PROVIDE(q2 = 16); q1 = q2; q2 = 5;', lld, flags)
                self.assertEqual(s['q1'], 16 if lld else 5)

    def test_tls_region_and_load_reset(self):
        for region in ['RAM', 'RAM2']:
            s = self.link('MEMORY { FLASH : ORIGIN = 0x8000000, LENGTH = 1M RAM : ORIGIN = 0x20000000, LENGTH = 1M RAM2 : ORIGIN = 0x30000000, LENGTH = 1M } SECTIONS { .text : { *(.text) } > FLASH .data : { *(.data) } > RAM AT> FLASH .tdata : { *(.tdata) } > RAM AT> FLASH .tbss : { *(.tbss) } > '+region+' .d2 : { QUAD(5) } > RAM t = ADDR(.tbss); d = ADDR(.d2); l = LOADADDR(.d2); }', True)
            self.assertEqual(s['t'], 0x2000000c)
            if region == 'RAM':
                self.assertEqual(s['d'], s['l'])

    def test_unused_header_provide(self):
        self.link('SECTIONS { . = 0x1000000; .text : { *(.text) } .data : { *(.data) } PROVIDE(unused = SIZEOF_HEADERS); }')
        loads = [line for line in self.run_tool('readelf', '-lW', 'out').splitlines() if line.strip().startswith('LOAD')]
        self.assertTrue(all(int(line.split()[2], 16) >= 0x1000000 for line in loads))

    def test_lazy_provide(self):
        self.run_tool('as', '-o', 'lazy.o', input='.globl lazy_name\nlazy_name: ret\n')
        self.run_tool('ar', 'rcs', 'liblazy.a', 'lazy.o')
        s = self.link('PROVIDE(lazy_name = 123);', True, ['-shared', 'liblazy.a'])
        self.assertEqual(s['lazy_name'], 123)

    def test_removed_loadaddr_data(self):
        self.link('SECTIONS { . = 0x400000; .text : { *(.text) } .e : { *(.missing) } .table : { QUAD(LOADADDR(.e)) } }')
        self.run_tool('objcopy', '--dump-section', '.table=table', 'out')
        self.assertEqual(int.from_bytes((self.root / 'table').read_bytes(), 'little'), 0x400009)

if __name__ == '__main__':
    unittest.main()
