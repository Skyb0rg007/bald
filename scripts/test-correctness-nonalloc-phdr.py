#!/usr/bin/env python3
"""Explicit non-LOAD headers cover nonallocated metadata in the file."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class Nonalloc(unittest.TestCase):
    def test_nonallocated_metadata_has_a_file_only_segment(self):
        with tempfile.TemporaryDirectory(prefix='bald-nonalloc-phdr-') as directory:
            root=Path(directory)
            def run(args):
                r=subprocess.run(list(map(str,args)),cwd=root,capture_output=True,text=True,
                    timeout=60,env=dict(os.environ,BALD_CACHE='0'))
                self.assertEqual(r.returncode,0,r.stderr)
            (root/'a.s').write_text('.globl _start\n_start:nop\n.section .foo\n.p2align 2\n.long 0x1234\n')
            run(['clang','-c','a.s','-o','a.o'])
            for explicit in [True,False]:
                (root/'script').write_text('PHDRS { text PT_LOAD; foo 0x12345678; } SECTIONS { .text : { *(.text) } :text .foo : { *(.foo) } '+(':foo' if explicit else '')+'}')
                for driver in [[BINARY],[BINARY,'-flavor','gnu'],['ld'],[reference_lld('ld.lld')]]:
                    with self.subTest(driver=str(driver),explicit=explicit):
                        run([*driver,'-T','script','a.o','-o','out'])
                        elf=Elf(root/'out');section=elf.sections['.foo']
                        header=next(p for p in elf.segments if p[0]==0x12345678)
                        self.assertEqual(header[5],4 if explicit else 0)
                        self.assertEqual(header[6],4 if explicit and (len(driver)>1 or str(driver[0]).endswith('ld.lld')) else 0)
                        if explicit:
                            self.assertEqual(header[2],section[4])
                            self.assertEqual(header[1],4)
                            self.assertEqual(elf.data[header[2]:header[2]+header[5]],b'4\x12\0\0')
if __name__=='__main__':unittest.main()
