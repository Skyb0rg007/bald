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
from correctness_audit_support import AuditBase
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('ld.lld'))

class Audit(AuditBase):
    bald = BALD
    lld = LLD

    def test_f184_explicit_format_constraints(self):
        targets = [('x86_64', 'x86_64-linux-gnu', 'elf64-x86-64', 'elf32-x86-64', 62, 2, 1),
                   ('i386', 'i386-linux-gnu', 'elf32-i386', 'elf64-x86-64', 3, 1, 1),
                   ('aarch64', 'aarch64-linux-gnu', 'elf64-littleaarch64', 'elf32-littleaarch64', 183, 2, 1),
                   ('aarch64_be', 'aarch64_be-linux-gnu', 'elf64-bigaarch64', 'elf32-bigaarch64', 183, 2, 2),
                   ('riscv64', 'riscv64-linux-gnu', 'elf64-littleriscv', 'elf32-littleriscv', 243, 2, 1),
                   ('riscv32', 'riscv32-linux-gnu', 'elf32-littleriscv', 'elf64-littleriscv', 243, 1, 1),
                   ('ppc64le','powerpc64le-linux-gnu','elf64-powerpcle','elf32-powerpc',21,2,1),
                   ('ppc64','powerpc64-linux-gnu','elf64-powerpc','elf32-powerpc',21,2,2)]
        for name, triple, fmt, wrong, machine, cls, endian in targets:
            obj = self.source(name+'.s', '.text\n.globl _start\n_start: nop\n', ['-target', triple])
            archive = self.root/(name+'.a')
            self.run_tool(['llvm-ar', 'rcs', archive, obj])
            for inputs in [[obj], [archive]]:
                for spec in [fmt, f'{fmt},{fmt},{fmt}']:
                    script = self.root/'format.ld'
                    script.write_text(f'OUTPUT_FORMAT({spec})\n')
                    expected_flags=None
                    for driver in ['lld', 'bald-lld', 'bald-gnu']:
                        with self.subTest(target=name, archive=inputs==[archive], spec=spec, driver=driver):
                            out, _ = self.link(driver, inputs, ['-u', '_start', '-T', script])
                            image = Elf(out)
                            self.assertEqual((image.data[4], image.data[5], struct.unpack_from(image.endian+'H', image.data,18)[0]), (cls,endian,machine))
                            flags=struct.unpack_from(image.endian+'I',image.data,48 if cls==2 else 36)[0]
                            if expected_flags is None: expected_flags=flags
                            if name=='ppc64' and driver=='bald-gnu':
                                self.assertEqual(flags & 3,1) # GNU ELFv1 versus LLD ELFv2 default
                            else:
                                self.assertEqual(flags,expected_flags)
            for spec in [wrong, 'elf64-powerpc' if name=='ppc64le' else 'elf64-bigriscv' if name.startswith('riscv') else 'elf64-littleriscv']:
                script.write_text(f'OUTPUT_FORMAT({spec})\n')
                for driver in ['bald-gnu', 'bald-lld']:
                    with self.subTest(target=name, wrong=spec, driver=driver):
                        _, r = self.link(driver, [obj], ['-T', script], ok=False)
                        self.assertNotEqual(r.returncode, 0)
                        self.assertIn('linker script is written for', r.stderr)


    def test_f184_input_evidence_and_conflicts(self):
        for triple,fmt,arch in [('x86_64-linux-gnu','elf64-x86-64','i386:x86-64'),
                                ('i386-linux-gnu','elf32-i386','i386'),
                                ('aarch64-linux-gnu','elf64-littleaarch64','aarch64')]:
            obj=self.source('evidence.s','.text\n.globl _start\n_start:nop\n',['-target',triple])
            dso,_=self.link('lld',[obj],['-shared'])
            script=self.root/'evidence.ld'
            for declaration in [f'OUTPUT_FORMAT({fmt})', f'OUTPUT_ARCH({arch})']:
                script.write_text(declaration+'\n')
                for inputs,flags in [([obj],[]),([dso],['-shared','--no-as-needed'])]:
                    tuples=[]
                    for driver in ['lld','bald-lld','bald-gnu']:
                        out,_=self.link(driver,inputs,['-T',script,*flags])
                        data=out.read_bytes()
                        tuples.append((data[4:6],data[18:20],data[48:52] if data[4]==2 else data[36:40]))
                    self.assertEqual(tuples[0],tuples[1])
                    self.assertEqual(tuples[1],tuples[2])
            wrong='elf32-i386' if fmt!='elf32-i386' else 'elf64-x86-64'
            script.write_text(f'OUTPUT_FORMAT({wrong})\nOUTPUT_FORMAT({fmt})\n')
            for driver in ['bald-gnu','bald-lld']:
                _,r=self.link(driver,[obj],['-T',script],ok=False)
                self.assertNotEqual(r.returncode,0,'an earlier contradictory declaration cannot be erased')
        script.write_text('OUTPUT_FORMAT(elf64-x86-64)\nSECTIONS { .data : { QUAD(7); } }')
        archive=self.root/'empty.a'
        self.run_tool(['llvm-ar','crs',archive])
        for driver in ['gnu','lld','bald-gnu','bald-lld']:
            out,_=self.link(driver,[archive],['-T',script])
            self.assertEqual(Elf(out).data[4:6],b'\x02\x01')

if __name__ == '__main__':
    unittest.main()
