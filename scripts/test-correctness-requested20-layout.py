#!/usr/bin/env python3
"""Requested script-layout regressions, checked against GNU and pinned LLD."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit


class Layout(Audit):
    def image(self, source, script, mode='bald', flags=()):
        obj = self.obj('input', source)
        path = self.root / 'layout.ld'
        path.write_text(script)
        args = ['-T', path, *flags]
        actual, image = self.link(mode, [obj], args, output='semantic')
        expected, reference = self.link(mode, [obj], args, output='reference', reference=True)
        self.assertEqual(expected.returncode, 0, expected.stderr.decode())
        self.assertEqual(actual.returncode, 0, actual.stderr.decode())
        if 'srec' not in flags:
            self.compare(mode, [obj], args)
        return image, reference

    def values(self, image):
        rows = self.checked(['nm', '--defined-only', image]).decode().splitlines()
        return {row.split()[-1]: int(row.split()[0], 16) for row in rows if len(row.split()) == 3}

    def equal_values(self, image, reference, names):
        actual, expected = self.values(image), self.values(reference)
        self.assertEqual({n: actual[n] for n in names}, {n: expected[n] for n in names})

    def test_f1318_raw_lma(self):
        source = '.globl _start\n.text\n_start:.byte 0xa1\n.data\n.long 0x7e675849\n.bss\n.space 7\n.section .after,"a"\n.byte 0xe5\n'
        for body in [
            '.text 0x4000 : AT(0x100) { *(.text) } .data 0x8000 : AT(0x108) { *(.data) } .after : { *(.after) }',
            '.text 0x4000 : AT(0x100) { *(.text) } OVERLAY 0x8000 : AT(0x101) { .data { *(.data) } } .after : { *(.after) }',
        ]:
            for fmt in ['binary', 'ihex', 'srec']:
                with self.subTest(body=body, fmt=fmt):
                    image, reference = self.image(source, 'SECTIONS { '+body+' }', flags=['--oformat', fmt])
                    # S-record headers contain the output pathname.
                    if fmt == 'binary':
                        self.assertEqual(image.read_bytes(), reference.read_bytes())
                    else:
                        for path in [image, reference]:
                            self.checked(['objcopy', '-I', fmt, '-O', 'binary', path, str(path)+'.bin'])
                        self.assertEqual(Path(str(image)+'.bin').read_bytes(), Path(str(reference)+'.bin').read_bytes())

    def test_f1320_empty_at_region(self):
        source = '.globl _start\n.text\n_start:ret\n.section .d2,"aw"\n.quad 1\n.data\n'
        script = '''MEMORY { FLASH (rx) : ORIGIN = 0x400000, LENGTH = 1M RAM (rwx) : ORIGIN = 0x600000, LENGTH = 1M }
SECTIONS { .text : { *(.text) _etext = .; } > FLASH .data : AT(_etext) { *(.data) } > RAM .data2 : { *(.d2) } > RAM load = LOADADDR(.data2); }'''
        image, reference = self.image(source, script)
        self.equal_values(image, reference, ['load', '_etext'])

    def test_f1419_same_load_region_address(self):
        source = '.globl _start\n.text\n_start:ret\n.section .d1,"aw"\n.byte 1,2,3\n.section .d2,"aw"\n.quad 5\n'
        for addr in ['0x8100', 'ALIGN(8)']:
            for region in ['> RAM AT> RAM', 'AT> RAM']:
                for mode in ['bald', 'ld.lld']:
                    with self.subTest(addr=addr, region=region, mode=mode):
                        script = 'MEMORY { ROM (rx) : ORIGIN = 0x1000, LENGTH = 0x1000 RAM (rw) : ORIGIN = 0x8000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } >ROM .a : { *(.d1) } >RAM .b '+addr+' : { *(.d2) } '+region+' load = LOADADDR(.b); }'
                        image, reference = self.image(source, script, mode)
                        self.equal_values(image, reference, ['load'])

    def test_f1424_backend_lma_alignment(self):
        for flags in ['aw', 'ax']:
            for low in range(1, 8):
                with self.subTest(flags=flags, low=low):
                    source = '.globl _start\n.text\n_start:ret\n.data\n.zero 0x12\n.section .q,"'+flags+'"\n.zero 7\n'
                    script = 'SECTIONS { . = 0x400000; .text : { *(.text) } .data 0x800003 : AT('+hex(0x500000+low)+') { *(.data) } .q : { *(.q) } load = LOADADDR(.q); }'
                    image, reference = self.image(source, script)
                    self.equal_values(image, reference, ['load'])

    def test_f1426_removed_region_breaks_load_chain(self):
        source = '.globl _start\n.text\n_start:.byte 1\n.data\n.byte 2\n.section .d2,"aw"\n.byte 4\n'
        for region in ['FLASH', 'CCM', 'RAM']:
            for mode in ['bald', 'ld.lld']:
                with self.subTest(region=region, mode=mode):
                    script = 'MEMORY { CCM (rw) : ORIGIN = 0x1000, LENGTH = 0x100 RAM (rwx) : ORIGIN = 0x2000, LENGTH = 0x100 FLASH (rx) : ORIGIN = 0x800, LENGTH = 0x100 } SECTIONS { .text : { *(.text) } >FLASH .data : { *(.data) } >RAM AT>FLASH .empty : { *(.absent) } >'+region+' .d2 : { *(.d2) } >RAM load = LOADADDR(.d2); }'
                    image, reference = self.image(source, script, mode)
                    self.equal_values(image, reference, ['load'])

    def test_f1426_empty_flash_assignment_breaks_bss_chain(self):
        source = '.globl _start\n.text\n_start:ret\n.data\n.byte 2\n.bss\n.zero 32\n'
        script = 'MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 128K FLASH (rx) : ORIGIN = 0x8000000, LENGTH = 1024K } SECTIONS { .text : { *(.text) } >FLASH .data : { *(.data) } >RAM AT>FLASH .gnu.sgstubs : ALIGN(32) { . = ALIGN(32); __veneer_base = .; *(.gnu.sgstubs*) . = ALIGN(32); } >FLASH .bss (NOLOAD) : ALIGN(4) { *(.bss) } >RAM load = LOADADDR(.bss); }'
        image, reference = self.image(source, script, flags=['--nmagic', '-z', 'max-page-size=0x1000'])
        self.equal_values(image, reference, ['load', '__veneer_base'])

    def test_f1427_retained_empty_load_region(self):
        source = '.globl _start\n.text\n_start:.byte 1\n.data\n.byte 2,4\n'
        for mode in ['bald', 'ld.lld']:
            script = 'MEMORY { CCM (rw) : ORIGIN = 0x1000, LENGTH = 0x100 RAM (rwx) : ORIGIN = 0x2000, LENGTH = 0x100 FLASH (rx) : ORIGIN = 0x800, LENGTH = 0x100 } SECTIONS { .text : { *(.text) } >FLASH .data : { *(.data) } >RAM AT>FLASH load = LOADADDR(.ccm); .ccm : { . = ALIGN(4); start = .; *(.ccm) . = ALIGN(4); end = .; } >CCM AT>FLASH }'
            image, reference = self.image(source, script, mode)
            self.equal_values(image, reference, ['load', 'start', 'end'])

    def test_f1428_removed_alignment(self):
        source = '.globl _start\n.text\n_start:ret\n.data\n.byte 2\n'
        for mode in ['bald', 'ld.lld']:
            script = 'SECTIONS { before = 1; .text : { *(.text) } .absent : { *(.nothing) } after = ALIGNOF(.absent); .data : { *(.data) } }'
            image, reference = self.image(source, script, mode)
            self.equal_values(image, reference, ['before', 'after'])


if __name__ == '__main__':
    Layout.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
