#!/usr/bin/env python3
"""F151: root closure through two relocatable GC stages and final execution."""
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from correctness_elf_support import Elf
from reference_lld import reference_lld

BALD=str(Path(sys.argv.pop(1)).resolve())
LLD=str(reference_lld('ld.lld'))

@unittest.skipUnless(sys.platform=='linux' and platform.machine()=='x86_64', 'requires x86-64 Linux toolchains')
class PartialGC(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix='bald-f151-');self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BALD)

    def run_tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,
                         env=dict(os.environ,BALD_CACHE='0'),timeout=45)
        if ok:self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return r

    def relocations(self,path):
        elf=Elf(path)
        for h in elf.headers:
            if h[1] not in (4,9):continue
            self.assertLess(h[6],len(elf.headers));self.assertLess(h[7],len(elf.headers))
            symbols=elf.headers[h[6]];count=symbols[5]//symbols[9]
            for at in range(h[4],h[4]+h[5],h[9]):
                info=struct.unpack_from('<Q',elf.data,at+8)[0];index=info>>32
                self.assertLess(index,count)
                section=struct.unpack_from('<H',elf.data,symbols[4]+index*symbols[9]+6)[0]
                self.assertTrue(section<len(elf.headers) or section>=0xff00)

    def test_roots_groups_dependencies_and_removed_root_controls(self):
        source=self.root/'input.s';source.write_text('''
.section .text.root,"ax",@progbits
.globl _start
_start: call live
mov $weak_missing,%ecx
test %ecx,%ecx
jz 1f
mov $99,%eax
1: mov %eax,%edi
mov $60,%eax
syscall
.weak weak_missing
.section .text.live,"axG",@progbits,live,comdat
.globl live
live: mov $42,%eax
ret
.section .text.dead,"ax",@progbits
.globl dead
dead: call missing_strong
ret
.section .data.kept,"aw",@progbits
.globl kept
kept: .quad live
.section .note.GNU-stack,"",@progbits
''')
        obj=self.root/'input.o';self.run_tool(['clang','-c',source,'-o',obj])
        script=self.root/'keep.ld';script.write_text('SECTIONS { .text : { KEEP(*(.text.root)) KEEP(*(.text)) *(.text*) } .data : { *(.data*) } }')
        for driver in ['gnu','lld','bald-gnu','bald-lld']:
            cmd={'gnu':['ld'],'lld':[LLD],'bald-gnu':[self.root/'ld','--no-fork'],
                 'bald-lld':[self.root/'ld.lld','--no-fork']}[driver]
            roots=[['-e','_start'],['-u','_start'],['-u','kept','-u','_start'],['-T',script,'-u','live'],['--defsym=alias=_start','-u','alias']]
            if driver in ['gnu','bald-gnu']:roots.append(['--require-defined=_start'])
            for root in roots:
                for order in [False,True]:
                    flags=['--gc-sections',*root]
                    if order:flags=[*root,'--gc-sections']
                    inputs=[obj]
                    for stage in range(2):
                        out=self.root/f'partial{stage}.o'
                        self.run_tool([*cmd,'-r',*flags,*inputs,'-o',out]);self.relocations(out)
                        symbols=Elf(out).symbols();self.assertIn('_start',symbols,(driver,root,order,stage));self.assertIn('live',symbols)
                        self.assertNotIn('dead',symbols)
                        if 'missing_strong' in symbols:self.assertEqual(symbols['missing_strong'][4],0)
                        inputs=[out]
                    final=self.root/'image'
                    self.run_tool([*cmd,'--gc-sections','-e','_start',*inputs,'-o',final])
                    self.assertEqual(self.run_tool([final],False).returncode,42,(driver,root,order))
                    direct=self.root/'direct'
                    self.run_tool([*cmd,'--gc-sections','-e','_start',obj,'-o',direct])
                    self.assertEqual(self.run_tool([direct],False).returncode,42)
            # Keeping only a data pointer retains its COMDAT function through
            # relocation closure; removing that root allows both to disappear.
            for roots,kept in [(['-u','kept'],True),(['-u','live'],False)]:
                out=self.root/'root-control.o'
                self.run_tool([*cmd,'-r','--gc-sections',*roots,obj,'-o',out])
                self.relocations(out);syms=Elf(out).symbols()
                self.assertEqual('kept' in syms,kept);self.assertIn('live',syms)
                self.assertNotIn('_start',syms);self.assertNotIn('dead',syms)

if __name__=='__main__':unittest.main()
