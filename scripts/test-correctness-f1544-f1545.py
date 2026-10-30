#!/usr/bin/env python3
"""Partial-GC debug references and LLD versioned symtab definitions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
Audit.binary = Path(sys.argv.pop(1)).resolve()


class SymbolCorrectness(Audit):
    def image(self, flavor, inputs, flags=(), reference=False, warm=False):
        result, path = self.link(flavor, inputs, flags, reference=reference, warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path

    def test_f1544_debug_global_gc(self):
        source = self.root / 'vars.c'
        source.write_text('int unused_var=5; int used_var=6; int main(void){return used_var;}')
        obj = source.with_suffix('.o')
        for compiler in ('gcc', 'clang'):
            self.checked([compiler, '-g', '-O1', '-fdata-sections', '-ffunction-sections', '-c', source, '-o', obj])
            for flavor in ('bald', 'ld.lld'):
                for reference, warm in ((True, False), (False, False), (False, True), (False, True)):
                    path = self.image(flavor, [obj], ['-r', '--gc-sections', '-e', 'main'], reference, warm)
                    symbols = Elf(path).symbols()
                    self.assertNotIn('unused_var', symbols)
                    self.assertIn('used_var', symbols)
                    partial = self.root / 'partial.o'
                    partial.write_bytes(path.read_bytes())
                    self.image(flavor, [partial], ['-e', 'main'], reference)
            # Without GC, both the definition and its debug reference survive.
            path = self.image('bald', [obj], ['-r'])
            self.assertNotEqual(Elf(path).symbols()['unused_var'][4], 0)

    def test_f1544_comdat_debug(self):
        obj = self.obj('groups', '.text\n.globl _start\n_start: ret\n.section .text.dead,"axG",@progbits,dead,comdat\n.globl dead\ndead: ret\n.section .debug_info,""\n.quad dead\n')
        for flavor in ('bald', 'ld.lld'):
            path = self.image(flavor, [obj], ['-r', '--gc-sections', '-e', '_start'])
            self.assertNotIn('dead', Elf(path).symbols())
            partial = self.root / 'partial.o'
            partial.write_bytes(path.read_bytes())
            self.image(flavor, [partial])

    def test_f1545_versioned_definitions(self):
        obj = self.obj('versions', '.text\n.globl _start,f1,f2\n_start: ret\nf1: ret\nf2: ret\n.symver f1,foo@V1\n.symver f2,foo@@V2\n')
        version = self.root / 'versions.map'
        version.write_text('V1 {}; V2 {} V1;')
        for flavor in ('bald', 'ld.lld'):
            for flags in ([], ['-shared', '--version-script', version]):
                for reference, warm in ((True, False), (False, False), (False, True), (False, True)):
                    path = self.image(flavor, [obj], flags, reference, warm)
                    symbols = Elf(path).symbols()
                    if flavor == 'ld.lld':
                        self.assertIn('foo', symbols)
                        self.assertFalse(any('@' in name for name in symbols), symbols)
                        # readelf retains duplicate names, unlike a name-keyed dict.
                        rows = self.checked(['readelf', '-sW', path]).decode().split("Symbol table '.symtab'")[1]
                        self.assertEqual(sum(row.split()[-1:] == ['foo'] for row in rows.splitlines()), 2)
                    else:
                        self.assertIn('foo@V1', symbols)
                        self.assertIn('foo@@V2', symbols)
                    if flags:
                        self.assertIn('foo', Elf(path).symbols(dynamic=True))


if __name__ == '__main__':
    unittest.main()
