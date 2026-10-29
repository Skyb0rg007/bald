#!/usr/bin/env python3
"""GNU/LLD ELF-header availability, binding, and loader-visible controls."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class Headers(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='bald-f540-');self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BINARY)
        self.env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='4')
    def cmd(self,args,success=True):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode==0,success,(args,result.stderr));return result
    def obj(self,name,source,flags=()):
        path=self.root/(name+'.s');path.write_text(source+'\n.section .note.GNU-stack,"",@progbits\n');out=path.with_suffix('.o');self.cmd(['clang-18',*flags,'-c',path,'-o',out]);return out
    def link(self,objects,flags=(),reference=False,lld=False,success=True):
        tool=(reference_lld('ld.lld') if lld else '/usr/bin/ld.bfd') if reference else self.root/('ld.lld' if lld else 'ld')
        path=self.root/('ref' if reference else 'out');self.cmd([tool,*flags,*objects,'-o',path],success);return path
    def symbol(self,path):
        rows=[row.split() for row in self.cmd(['readelf','-sW',path]).stdout.splitlines() if row.split() and row.split()[-1]=='__ehdr_start']
        self.assertTrue(rows);row=rows[-1];return int(row[1],16),row[4],row[5],row[6]
    def script(self,text,name='layout.ld'):
        path=self.root/name;path.write_text(text);return path
    def test_f540_headerless_script_availability_and_weak_zero(self):
        layout=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }')
        strong=self.obj('strong','.globl _start\n_start:ret\n.data\n.quad __ehdr_start\n')
        weak=self.obj('weak','.globl _start\n.weak __ehdr_start\n_start:mov $__ehdr_start,%edi\nmov $60,%eax\nsyscall\n.data\n.quad __ehdr_start\n')
        for reference in [False,True]:
            self.link([strong],['-T',layout],reference,success=False)
            output=self.link([strong],['-T',layout],reference,lld=True)
            self.assertEqual(self.symbol(output)[:3],(0,'LOCAL','HIDDEN'))
            first=next(i for i,(row,data) in enumerate(elf(output)['sections'].values()) if row[2]&2)
            self.assertEqual(self.symbol(output)[3],str(first))
            self.assertEqual(elf(output)['sections']['.data'][1],bytes(8))
            output=self.link([weak],['-T',layout],reference)
            self.assertEqual(elf(output)['sections']['.data'][1],bytes(8));self.cmd([output])
    def test_f540_loaded_headers_have_the_actual_address(self):
        obj=self.obj('magic','.globl _start\n_start:lea __ehdr_start(%rip),%rax\nxor %edi,%edi\ncmpl $0x464c457f,(%rax)\nsetne %dil\nmov $60,%eax\nsyscall\n')
        for script in ['SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } }', 'PHDRS { text PT_LOAD FILEHDR PHDRS; } SECTIONS { . = 0x20000 + SIZEOF_HEADERS; .text : { *(.text) } :text }']:
            layout=self.script(script)
            for lld in [False,True]:
                for reference in [False,True]:
                    output=self.link([obj],['-T',layout],reference,lld)
                    expected=0x20000 if 'PHDRS {' in script else 0x10000
                    self.assertEqual(self.symbol(output)[:3],(expected,'LOCAL','HIDDEN' if lld else 'DEFAULT'))
                    self.cmd([output])
    def test_f540_explicit_native_archive_script_and_dso_providers(self):
        obj=self.obj('ref','.globl _start\n_start:ret\n.data\n.quad __ehdr_start\n')
        provider=self.obj('provider','.data\n.globl __ehdr_start\n.type __ehdr_start,@object\n.size __ehdr_start,8\n__ehdr_start:.quad 42\n')
        archive=self.root/'libheader.a';self.cmd(['llvm-ar','rcs',archive,provider])
        layout=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }')
        scriptdef=self.script('SECTIONS { __ehdr_start = 0x12345; . = 0x10000; .text : { *(.text) } .data : { *(.data) } }','defined.ld')
        library=self.root/'libheader.so';library.write_bytes(self.link([provider],['-shared'],True).read_bytes())
        for lld in [False,True]:
            for reference in [False,True]:
                for native in [provider,archive]:
                    output=self.link([obj,native],['-T',layout],reference,lld)
                    value,binding,visibility,section=self.symbol(output)
                    data=elf(output)['sections']['.data'];self.assertEqual(value,data[0][3]+len(data[1])-8);self.assertEqual(int.from_bytes(data[1][:8],'little'),value);self.assertEqual(int.from_bytes(data[1][-8:],'little'),42)
                    self.assertEqual(binding,'GLOBAL');self.assertNotEqual(section,'ABS')
                output=self.link([obj],['-T',scriptdef],reference,lld);self.assertEqual(self.symbol(output),(0x12345,'GLOBAL','DEFAULT','ABS'))
        for reference in [False,True]:
            output=self.link([obj,library],['-shared','-T',layout],reference)
            self.assertEqual(self.symbol(output)[3],'UND')
            self.assertRegex(self.cmd(['readelf','-dW',output]).stdout,r'NEEDED.*libheader.so')
    def test_f540_shared_and_undefined_policy(self):
        obj=self.obj('ref','.globl _start\n_start:ret\n.data\n.quad __ehdr_start\n')
        layout=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }')
        for reference in [False,True]:
            self.link([obj],['-shared','-T',layout],reference,success=False)
            self.link([obj],['-shared','-z','defs','-T',layout],reference,success=False)
            for flags in [['--unresolved-symbols=ignore-all'],['--warn-unresolved-symbols'],['--noinhibit-exec']]:
                allowed='--noinhibit-exec' in flags
                output=self.link([obj],['-T',layout,*flags],reference,success=allowed)
                if allowed:self.assertEqual(elf(output)['sections']['.data'][1],bytes(8))
    def test_f540_i386_and_cached_weak_links(self):
        layout=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }')
        obj=self.obj('ref32','.globl _start\n_start:ret\n.data\n.long __ehdr_start\n',['-m32'])
        weak=self.obj('weak32','.globl _start\n.weak __ehdr_start\n_start:ret\n.data\n.long __ehdr_start\n',['-m32'])
        for reference in [False,True]:
            self.link([obj],['-m','elf_i386','-T',layout],reference,success=False)
            output=self.link([obj],['-m','elf_i386','-T',layout],reference,lld=True)
            self.assertEqual(self.symbol(output)[:3],(0,'LOCAL','HIDDEN'))
            output=self.link([weak],['-m','elf_i386','-T',layout],reference)
            self.assertEqual(elf(output)['sections']['.data'][1],bytes(4))
        self.env['BALD_CACHE']=str(self.root/'cache')
        for iteration in range(2):
            output=self.link([weak],['-m','elf_i386','-T',layout]);self.assertEqual(elf(output)['sections']['.data'][1],bytes(4))
    def test_f540_raw_formats_do_not_define_gnu_headers(self):
        obj=self.obj('ref','.globl _start\n_start:ret\n.data\n.quad __ehdr_start\n')
        weak=self.obj('weak','.globl _start\n.weak __ehdr_start\n_start:ret\n.data\n.quad __ehdr_start\n')
        for reference in [False,True]:
            for kind in ['binary','ihex','srec']:
                self.link([obj],['--oformat',kind],reference,success=False)
                output=self.link([weak],['--oformat',kind],reference)
                if kind=='binary':self.assertEqual(output.read_bytes()[-8:],bytes(8))
            output=self.link([obj],['--oformat','binary','--image-base=0x200000'],reference,lld=True)
            self.assertEqual(int.from_bytes(output.read_bytes()[-8:],'little'),0x200000)
if __name__=='__main__':unittest.main()
