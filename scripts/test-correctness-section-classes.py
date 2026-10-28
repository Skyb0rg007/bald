#!/usr/bin/env python3
"""GNU orphan compatibility, partial-link exclusion, and NUMA metadata."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld
BINARY = Path(sys.argv.pop(1)).resolve()

class Classes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-section-classes-')
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def run_cmd(self, args, success=True):
        result = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                                text=True, timeout=60, env=dict(os.environ, BALD_CACHE='0'))
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def assemble(self, name, text):
        (self.root / (name+'.s')).write_text(text)
        self.run_cmd(['as', name+'.s', '-o', name+'.o'])
        return name+'.o'

    def sections(self, name):
        elf = Elf(self.root / 'out')
        strings = elf.section_bytes(elf.sections['.shstrtab'])
        return [(h[1], h[2] & 0x80000002, h[5]) for h in elf.headers
                if elf.string(strings, h[0]) == name]

    def test_final_parallel_and_partial_serial_classes(self):
        for wide in [False, True]:
            source = ''.join(f'.section .wide.{i},"a"\n.byte 8\n' for i in range(40)) if wide else ''
            source += ('.section .foo,"a",@nobits\n.zero 3\n'
                       '.section .foo,"a",@progbits,unique,1\n.byte 1,2\n'
                       '.section .foo,"",@progbits,unique,2\n.byte 4\n')
            obj = self.assemble('mix', source)
            for partial in [False, True]:
                for driver in [[BINARY], ['ld']]:
                    with self.subTest(wide=wide, partial=partial, driver=str(driver)):
                        self.run_cmd([*driver, *(['-r'] if partial else ['-e', '0']), obj, '-o', 'out'])
                        self.assertCountEqual(self.sections('.foo'), [(8, 2, 3), (1, 2, 2), (1, 0, 1)])

    def test_pointer_cache_across_files_and_script_override(self):
        objs = [self.assemble('alloc', '.section .foo,"a"\n.byte 1,2\n'),
                self.assemble('plain', '.section .foo,""\n.byte 3\n'),
                self.assemble('zero', '.section .foo,"a",@nobits\n.zero 4\n')]
        for driver in [[BINARY], ['ld']]:
            self.run_cmd([*driver, '-e', '0', *objs, '-o', 'out'])
            self.assertCountEqual(self.sections('.foo'), [(1, 2, 2), (1, 0, 1), (8, 2, 4)])
            (self.root/'script').write_text('SECTIONS { .foo : { *(.foo) } }')
            self.run_cmd([*driver, '-T', 'script', *objs, '-o', 'out'])
            self.assertEqual(len(self.sections('.foo')), 1)
        # LLD keeps its permissive merge for allocation differences.
        for driver in [[BINARY, '-flavor', 'gnu'], [reference_lld('ld.lld')]]:
            self.run_cmd([*driver, '-e', '0', *objs[:2], '-o', 'out'])
            self.assertEqual(self.sections('.foo'), [(1, 2, 3)])

    def test_exclusion_survives_partial_and_drops_on_later_link(self):
        objs = [self.assemble('keep', '.section .text.startup,"ax"\n.globl main\nmain:ret\n'),
                self.assemble('exclude', '.section .text.startup,"axe"\n.globl main1\nmain1:ret\n')]
        for driver in [[BINARY], ['ld']]:
            self.run_cmd([*driver, '-r', *objs, '-o', 'out'])
            self.assertCountEqual(self.sections('.text.startup'), [(1, 2, 1), (1, 0x80000002, 1)])
            (self.root/'partial.o').write_bytes((self.root/'out').read_bytes())
            self.run_cmd([*driver, '-e', 'main', 'partial.o', '-o', 'out'])
            symbols = Elf(self.root/'out').symbols()
            self.assertIn('main', symbols)
            self.assertEqual(symbols.get('main1', (0,0,0,0,0))[4], 0)

    def test_mbind_preserves_node_metadata(self):
        obj = self.assemble('numa', '.section .mbind.data,"adw",@progbits,3\n.byte 1\n')
        for flags in [[], ['-r'], ['-shared'], ['-pie']]:
            with self.subTest(flags=flags):
                self.run_cmd([BINARY, *flags, '-e', '0', obj, '-o', 'out'])
                image = Elf(self.root/'out')
                mbind = [row for row in image.headers if row[2] & 0x01000000]
                self.assertEqual(len(mbind), 1)
                self.assertEqual(mbind[0][7], 3)
        (self.root/'script').write_text('SECTIONS { /DISCARD/ : { *(.mbind.*) } }')
        self.run_cmd([BINARY, '-T', 'script', '-e', '0', obj, '-o', 'out'])
        self.run_cmd([BINARY, '-flavor', 'gnu', '-e', '0', obj, '-o', 'out'])

if __name__ == '__main__':
    unittest.main()
