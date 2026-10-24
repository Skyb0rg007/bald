#!/usr/bin/env python3
"""F184–F196 selected explicit-format, binning and dynamic-binding audits."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('ld.lld'))

class Audit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-penultimate-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.serial = 0

    def run_tool(self, args, ok=True, cache=False):
        r = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                           text=True, timeout=120, env=dict(os.environ,
                           BALD_CACHE=str(self.root/'cache') if cache else '0'))
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def source(self, name, text, flags=()):
        p = self.root/name
        p.write_text(text)
        o = p.with_suffix('.o')
        self.run_tool(['clang', *flags, '-c', p, '-o', o])
        return o

    def link(self, driver, objects, flags=(), ok=True, output=None, cache=False):
        self.serial += 1
        out = output or self.root/f'out{self.serial}'
        cmd = {'gnu':['ld'], 'lld':[LLD], 'bald-gnu':[BALD, '--no-fork'],
               'bald-lld':[BALD, '-flavor', 'gnu', '--no-fork']}[driver]
        r = self.run_tool([*cmd, *flags, *objects, '-o', out], ok, cache)
        return out, r

    def test_f184_explicit_format_constraints(self):
        targets = [('x86_64', 'x86_64-linux-gnu', 'elf64-x86-64', 'elf32-x86-64', 62, 2, 1),
                   ('i386', 'i386-linux-gnu', 'elf32-i386', 'elf64-x86-64', 3, 1, 1),
                   ('aarch64', 'aarch64-linux-gnu', 'elf64-littleaarch64', 'elf32-littleaarch64', 183, 2, 1),
                   ('aarch64_be', 'aarch64_be-linux-gnu', 'elf64-bigaarch64', 'elf32-bigaarch64', 183, 2, 2),
                   ('riscv64', 'riscv64-linux-gnu', 'elf64-littleriscv', 'elf32-littleriscv', 243, 2, 1),
                   ('riscv32', 'riscv32-linux-gnu', 'elf32-littleriscv', 'elf64-littleriscv', 243, 1, 1)]
        for name, triple, fmt, wrong, machine, cls, endian in targets:
            obj = self.source(name+'.s', '.text\n.globl _start\n_start: nop\n', ['-target', triple])
            archive = self.root/(name+'.a')
            self.run_tool(['llvm-ar', 'rcs', archive, obj])
            for inputs in [[obj], [archive]]:
                for spec in [fmt, f'{fmt},{fmt},{fmt}']:
                    script = self.root/'format.ld'
                    script.write_text(f'OUTPUT_FORMAT({spec})\n')
                    for driver in ['lld', 'bald-lld', 'bald-gnu']:
                        with self.subTest(target=name, archive=inputs==[archive], spec=spec, driver=driver):
                            out, _ = self.link(driver, inputs, ['-u', '_start', '-T', script])
                            image = Elf(out)
                            self.assertEqual((image.data[4], image.data[5], struct.unpack_from(image.endian+'H', image.data,18)[0]), (cls,endian,machine))
            for spec in [wrong, 'elf64-bigriscv' if name.startswith('riscv') else 'elf64-littleriscv']:
                script.write_text(f'OUTPUT_FORMAT({spec})\n')
                for driver in ['bald-gnu', 'bald-lld']:
                    with self.subTest(target=name, wrong=spec, driver=driver):
                        _, r = self.link(driver, [obj], ['-T', script], ok=False)
                        self.assertNotEqual(r.returncode, 0)
                        self.assertIn('linker script is written for', r.stderr)


if __name__ == '__main__':
    unittest.main()
