#!/usr/bin/env python3
"""F184–F196 selected explicit-format, binning and dynamic-binding audits."""
import os
from pathlib import Path
import shutil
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
                for spec in [fmt, f'"{fmt}", "{fmt}", "{fmt}"']:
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
                            if name.startswith('ppc64') and driver=='bald-gnu':
                                # BFD preserves unspecified ABI flags from neutral
                                # assembly; LLD instead supplies its ELFv2 default.
                                self.assertEqual(flags,0)
                            else:
                                self.assertEqual(flags,expected_flags)
            for spec in [wrong, 'elf64-powerpc' if name=='ppc64le' else 'elf64-bigriscv' if name.startswith('riscv') else 'elf64-littleriscv']:
                script.write_text(f'OUTPUT_FORMAT({spec})\n')
                for driver in ['bald-gnu', 'bald-lld']:
                    with self.subTest(target=name, wrong=spec, driver=driver):
                        _, r = self.link(driver, [obj], ['-T', script], ok=False)
                        self.assertNotEqual(r.returncode, 0)
                        # x32 and AArch64 ILP32 are outside the supported ABIs.
                        if spec in ('elf32-x86-64', 'elf32-littleaarch64', 'elf32-bigaarch64'):
                            self.assertIn(f'unknown output format `{spec}`', r.stderr)
                        else:
                            self.assertIn('linker script is written for', r.stderr)

    def test_f184_ppc64_abi_flags_match_gnu(self):
        reference = shutil.which('powerpc64le-linux-gnu-ld')
        if reference is None:
            self.skipTest('GNU PowerPC64 cross linker is required for ABI comparison')
        for triple,emulation,fmt in [
                ('powerpc64le-linux-gnu','elf64lppc','elf64-powerpcle'),
                ('powerpc64-linux-gnu','elf64ppc','elf64-powerpc')]:
            script = self.root/'abi.ld'
            script.write_text(f'OUTPUT_FORMAT({fmt})\n')
            for abi in (0,1,2):
                obj = self.source('abi.s',f'.abiversion {abi}\n.text\n.globl _start\n_start: nop\n',
                                  ['-target',triple])
                archive = self.root/'abi.a'
                archive.unlink(missing_ok=True)
                self.run_tool(['llvm-ar','rcs',archive,obj])
                for inputs in ([obj],[archive]):
                    with self.subTest(target=triple,abi=abi,archive=inputs==[archive]):
                        expected = self.root/'gnu-abi'
                        self.run_tool([reference,'-m',emulation,'-u','_start','-T',script,
                                       *inputs,'-o',expected])
                        output,_ = self.link('bald-gnu',inputs,['-m',emulation,'-u','_start','-T',script])
                        observed = []
                        for path in (expected,output):
                            image = Elf(path)
                            observed.append(struct.unpack_from(image.endian+'I',image.data,48)[0])
                        self.assertEqual(observed,[abi,abi])

    def test_f184_ppc64_abi_flags_match_lld(self):
        for triple,emulation,fmt in [
                ('powerpc64le-linux-gnu','elf64lppc','elf64-powerpcle'),
                ('powerpc64-linux-gnu','elf64ppc','elf64-powerpc')]:
            script = self.root/'lld-abi.ld'
            script.write_text(f'OUTPUT_FORMAT({fmt})\n')
            for abi in (0,1,2):
                obj = self.source('lld-abi.s',f'.abiversion {abi}\n.text\n.globl _start\n_start: nop\n',
                                  ['-target',triple])
                archive = self.root/'lld-abi.a'
                archive.unlink(missing_ok=True)
                self.run_tool(['llvm-ar','rcs',archive,obj])
                for inputs in ([obj],[archive]):
                    for driver in ['lld','bald-lld']:
                        with self.subTest(target=triple,abi=abi,archive=inputs==[archive],driver=driver):
                            output,result = self.link(driver,inputs,
                                                      ['-m',emulation,'-u','_start','-T',script],ok=False)
                            if abi == 1:
                                self.assertNotEqual(result.returncode,0,result.stderr)
                                self.assertRegex(result.stderr,r'ABI version 1|ELFv1')
                            else:
                                self.assertEqual(result.returncode,0,result.stderr)
                                image = Elf(output)
                                self.assertEqual(struct.unpack_from(image.endian+'I',image.data,48)[0],2)

    def test_f184_ppc64_shared_library_abi_flags(self):
        reference = shutil.which('powerpc64le-linux-gnu-ld')
        if reference is None:
            self.skipTest('GNU PowerPC64 cross linker is required for DSO fixtures')
        for triple,emulation in [('powerpc64le-linux-gnu','elf64lppc'),
                                 ('powerpc64-linux-gnu','elf64ppc')]:
            for abi in (0,1,2):
                obj = self.source('library-abi.s',
                                  f'.abiversion {abi}\n.text\n.globl answer\nanswer: nop\n',
                                  ['-target',triple])
                dso = self.root/'library-abi.so'
                self.run_tool([reference,'-m',emulation,'-shared',obj,'-o',dso])
                for driver in ['gnu-cross','lld','bald-gnu','bald-lld']:
                    with self.subTest(target=triple,abi=abi,driver=driver):
                        flags = ['-m',emulation,'-shared','--no-as-needed']
                        if driver == 'gnu-cross':
                            output = self.root/'gnu-library-abi.so'
                            self.run_tool([reference,*flags,dso,'-o',output])
                        else:
                            output,_ = self.link(driver,[dso],flags)
                        image = Elf(output)
                        observed = struct.unpack_from(image.endian+'I',image.data,48)[0]
                        self.assertEqual(observed,2 if driver in ('lld','bald-lld') else abi)

    def test_f184_input_free_formats_match_lld(self):
        archive = self.root/'format-empty.a'
        self.run_tool(['llvm-ar','crs',archive])
        formats = ['elf64-x86-64','elf32-i386','elf64-littleaarch64',
                   'elf64-bigaarch64','elf32-littleriscv','elf64-powerpcle','elf64-powerpc']
        for fmt in [*formats,None,'elf64-little','unknown']:
            with self.subTest(format=fmt):
                script = self.root/'input-free.ld'
                script.write_text(('' if fmt is None else f'OUTPUT_FORMAT({fmt})\n')+
                                  'SECTIONS { .data : { QUAD(7); } }')
                observed = []
                for driver in ['lld','bald-lld']:
                    output,result = self.link(driver,[archive],['-T',script],ok=False)
                    self.assertEqual(result.returncode==0,fmt in formats,(driver,result.stderr))
                    if result.returncode == 0:
                        image = Elf(output)
                        observed.append((image.data[4:6],image.data[18:20],
                                         struct.unpack_from(image.endian+'I',image.data,
                                                            48 if image.data[4]==2 else 36)[0]))
                if fmt in formats:
                    self.assertEqual(observed[0],observed[1])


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

    def test_f184_three_name_default_and_explicit_endian_selection(self):
        obj=self.source('triple.s','.text\n.globl _start\n_start:ret\n')
        script=self.root/'triple.ld'
        for formats,flag,accepted in [
                (['elf64-x86-64','elf32-i386','elf32-i386'],[],True),
                (['elf32-i386','elf32-i386','elf64-x86-64'],['-EL'],True),
                (['elf64-x86-64','elf32-i386','elf32-i386'],['-EL'],False),
                (['elf32-i386','elf32-i386','elf64-x86-64'],[],False)]:
            script.write_text('OUTPUT_FORMAT('+', '.join('"'+f+'"' for f in formats)+')\n')
            for driver in ['lld','bald-lld','bald-gnu']:
                out,status=self.link(driver,[obj],['-T',script,*flag],ok=False)
                self.assertEqual(status.returncode==0,accepted,(driver,formats,flag,status.stderr))
                if accepted: self.assertEqual(Elf(out).data[4:6],b'\x02\x01')
            # BFD also supports explicit class conversions, outside Bald's
            # supported ABIs; compare its selected class instead of acceptance.
            reference,_=self.link('gnu',[obj],[*flag,'-T',script])
            self.assertEqual(Elf(reference).data[4],2 if accepted else 1)
            if flag:
                late,_=self.link('gnu',[obj],['-T',script,*flag])
                self.assertEqual(Elf(late).data[4],2 if formats[0].startswith('elf64') else 1) # BFD processes -T at its argv position

    def test_f184_big_endian_alternate_is_explicit(self):
        obj=self.source('big.s','.text\n.globl _start\n_start:nop\n',['-target','aarch64_be-linux-gnu'])
        script=self.root/'big.ld'
        script.write_text('OUTPUT_FORMAT("elf64-littleaarch64", "elf64-bigaarch64", "elf64-littleaarch64")')
        for flags,accepted in [([],False),(['-EB'],True),(['-EL'],False)]:
            for driver in ['lld','bald-lld','bald-gnu']:
                out,r=self.link(driver,[obj],[*flags,'-T',script],ok=False)
                self.assertEqual(r.returncode==0,accepted,(driver,flags,r.stderr))
                if accepted: self.assertEqual(Elf(out).data[4:6],b'\x02\x02')

    def test_f184_emulation_machine_class_and_input_free_target(self):
        targets=[('x86_64-linux-gnu','elf_x86_64',62,2,1),('i386-linux-gnu','elf_i386',3,1,1),
                 ('aarch64-linux-gnu','aarch64linux',183,2,1),('aarch64_be-linux-gnu','aarch64linuxb',183,2,2),
                 ('riscv64-linux-gnu','elf64lriscv',243,2,1),('riscv32-linux-gnu','elf32lriscv',243,1,1),
                 ('powerpc64le-linux-gnu','elf64lppc',21,2,1),('powerpc64-linux-gnu','elf64ppc',21,2,2)]
        empty=self.root/'empty.a';self.run_tool(['llvm-ar','crs',empty])
        script=self.root/'data.ld';script.write_text('SECTIONS { .data : { BYTE(7); } }')
        for triple,emulation,machine,cls,endian in targets:
            obj=self.source('emulation.s','.text\n.globl _start\n_start:nop\n',['-target',triple])
            for driver in ['lld','bald-lld','bald-gnu']:
                for inputs,flags in [([obj],[]),([empty],['-r','-T',script])]:
                    out,_=self.link(driver,inputs,['-m',emulation,*flags])
                    image=Elf(out)
                    self.assertEqual((image.data[4],image.data[5],struct.unpack_from(image.endian+'H',image.data,18)[0]),(cls,endian,machine))
                wrong='elf_i386' if emulation!='elf_i386' else 'elf_x86_64'
                _,r=self.link(driver,[obj],['-m',wrong],ok=False)
                self.assertNotEqual(r.returncode,0,(driver,triple,wrong))
                self.link(driver,[obj],['-m',wrong,'-m',emulation])
                _,r=self.link(driver,[obj],['-m',emulation,'-m',wrong],ok=False)
                self.assertNotEqual(r.returncode,0)

if __name__ == '__main__':
    unittest.main()
