#!/usr/bin/env python3
"""F167--F169: transformation interactions, SIZE observations and branch graphs."""
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64
from correctness_elf_support import Elf

BINARY = str(Path(sys.argv.pop(1)).resolve())
ROWS = []


class FourthTen(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-fourth-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir/'scratch').mkdir()

    def tool(self, *args, fresh=False):
        p = subprocess.run(list(map(str,args)), cwd=self.dir, capture_output=True,
                           text=True, timeout=90,
                           env=dict(os.environ, BALD_CACHE='0' if fresh else str(self.dir/'cache')))
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stderr

    def asm(self, name, source, target='x86_64-linux-gnu'):
        (self.dir/(name+'.s')).write_text(source)
        self.tool('clang', '-target', target, '-c', name+'.s', '-o', name+'.o')

    def warm(self, label, inputs, flags=(), expected=None, allow_budget_decline=False):
        args = [BINARY, '--no-fork', '--stats', '--incremental', '--threads=1',
                '--build-id=sha1', *flags, *inputs]
        log = self.tool(*args, '-o', 'out')
        self.tool(*args, '-o', 'scratch/fresh', fresh=True)
        self.assertEqual((self.dir/'out').read_bytes(), (self.dir/'scratch/fresh').read_bytes(), log)
        if expected is not None:
            self.assertEqual(subprocess.run([str(self.dir/'out')],timeout=5).returncode, expected)
        null = self.tool(*args, '-o', 'out')
        if allow_budget_decline and 'null-link:' not in null:
            self.assertIn('performance policy: inspecting', null)
            self.assertIn('exceeds the 67108864-byte budget', null)
        else:
            self.assertIn('null-link:', null)
        self.assertEqual((self.dir/'out').read_bytes(), (self.dir/'scratch/fresh').read_bytes())
        ROWS.append(dict(case=label, log=log, fresh_equal=True, null='null-link:' in null, exit=expected))
        return Elf(self.dir/'out'), log

    def test_F167_size_observers_on_unpatchable_parse_routes(self):
        for compression, storage, oversized in itertools.product(('zlib','zstd'), ('direct','regular','thin'), (False,True)):
            with self.subTest(compression=compression,storage=storage,oversized=oversized):
                self.asm('ref', '.data\n.globl reference\nreference:.long foo@SIZE+3\n.quad foo@SIZE-1\n'
                         '.section .debug_info,""\n.space 2048\n.quad foo\n')
                self.tool('llvm-objcopy', '--compress-debug-sections='+compression, 'ref.o')
                if oversized:
                    with (self.dir/'ref.o').open('ab') as stream: stream.truncate((65 << 20) + stream.tell())
                if storage!='direct':
                    (self.dir/'ref.a').unlink(missing_ok=True)
                    self.tool('llvm-ar','rcsT' if storage=='thin' else 'rcs','ref.a','ref.o')
                inputs=['entry.o','ref.o' if storage=='direct' else 'ref.a']
                for size in (32,48,16,40,32):
                    # Different symbol extent without moving its reserved section.
                    self.asm('entry', f'.text\n.globl _start,foo\n_start:mov $60,%eax;xor %edi,%edi;syscall\n'
                             f'.type foo,@function\nfoo:ret\n.space 95\n.size foo,{size}\n')
                    image, log=self.warm(f'F167-{compression}-{storage}-{oversized}-{size}',inputs,
                                        ['-u','reference'],0,allow_budget_decline=oversized)
                    sym=image.symbols()['reference'][0]
                    self.assertEqual(int.from_bytes(image.bytes_at(sym,4),'little'),size+3)
                    self.assertEqual(int.from_bytes(image.bytes_at(sym+4,8),'little'),size-1)
                    self.assertEqual(image.symbols()['foo'][1],size)

    def test_F167_normalized_elf32_implicit_addends(self):
        for storage in ('direct','regular','thin'):
            self.asm('ref32', '.data\n.globl reference\nreference:.long foo+3\n', 'i386-linux-gnu')
            # LLVM 22 cannot assemble R_386_SIZE32: specialize a valid REL record.
            obj=Elf(self.dir/'ref32.o')
            reloc=obj.sections['.rel.data']
            self.assertEqual(reloc[5],8)
            data=bytearray(obj.data);data[reloc[4]+4]=38
            (self.dir/'ref32.o').write_bytes(data)
            if storage!='direct':
                (self.dir/'ref32.a').unlink(missing_ok=True)
                self.tool('llvm-ar','rcsT' if storage=='thin' else 'rcs','ref32.a','ref32.o')
            for size in (32,0,48,16,32):
                self.asm('entry32',f'.text\n.globl _start,foo\n_start:mov $1,%eax;xor %ebx,%ebx;int $0x80\n'
                         f'.type foo,@function\nfoo:ret\n.space 95\n.size foo,{size}\n','i386-linux-gnu')
                image,log=self.warm(f'F167-elf32-{storage}-{size}',
                    ['entry32.o','ref32.o' if storage=='direct' else 'ref32.a'], ['-u','reference'])
                self.assertEqual(int.from_bytes(image.bytes_at(image.symbols()['reference'][0],4),'little'),size+3)
                self.assertEqual(image.symbols()['foo'][1],size)

    def test_F168_combined_fold_compress_merge_dependencies(self):
        self.asm('stable','.section .rodata.stable,"a"\n.space 32768,0x5a\n')
        self.asm('entry', '.text\n.globl _start\n_start:call a;mov %eax,%ebx;call b;add %ebx,%eax;'
                 'mov %eax,%edi;mov $60,%eax;syscall\n.data\n.globl addresses\naddresses:.quad a,b\n')
        for threads, storage in itertools.product((1,4),('direct','archive')):
            for step,(a,b,text,debugsize) in enumerate([(21,21,'suffix',1024),(20,21,'suffix',1024),(20,21,'suffix',1030), (20,21,'newest',1030),(20,22,'suffix',1040),(21,21,'suffix',1024)]):
                for name,value in [('a',a),('b',b)]:
                    self.asm(name, f'.section .text.{name},"axG",@progbits,{name},comdat\n'
                             f'.globl {name}\n.type {name},@function\n{name}:mov ${value},%eax;ret\n.size {name},.-{name}\n'
                             f'.section .rodata.str1.1,"aMS",@progbits,1\n.asciz "prefix{text}"\n.asciz "{text}"\n'
                             f'.section .debug_info,""\n.space {debugsize}\n.quad {name}\n')
                    self.tool('llvm-objcopy','--compress-debug-sections=zlib',name+'.o')
                inputs=['entry.o','a.o','b.o','stable.o']
                if storage=='archive':
                    self.tool('llvm-ar','rcs','code.a','a.o','b.o');inputs=['entry.o','code.a','stable.o']
                image,log=self.warm(f'F168-{threads}-{storage}-{step}',inputs,
                    ['--icf=all','--compress-debug-sections=zlib','--threads='+str(threads)],a+b)
                if step:
                    # Plain copies deliberately bypass relocation-payload reuse.
                    # Require useful ICF planning reuse while checking the full
                    # output, null link and runtime result against a fresh link.
                    self.assertRegex(log,r'incremental icf-candidates: reused [1-9][0-9]* groups')
                pointers=image.bytes_at(image.symbols()['addresses'][0],16)
                self.assertEqual(pointers[:8]==pointers[8:],a==b)
                self.assertTrue(image.sections['.debug_info'][2]&0x800)

    def test_F169_cross_member_branch_graph_edits_cycles_and_data(self):
        self.asm('entry','.text\n.globl _start\n_start:call first;mov %eax,%edi;mov $60,%eax;syscall\n')
        for storage in ('direct','regular','thin'):
            for step,(target,pad) in enumerate([('left',0),('right',0),('left',40),('right',0)]):
                self.asm('first',f'.section .text.first,"ax"\n.globl first\n.type first,@function\nfirst:jmp localnext\n.size first,.-first\n.section .text.next,"ax"\nlocalnext:jmp bridge\n.space {pad}\n')
                self.asm('bridge',f'.text\n.globl bridge\n.type bridge,@function\nbridge:jmp {target}\n.space {pad}\n.size bridge,.-bridge\n'
                         '.data\n.byte 0xe9\n.long left-.\n')
                self.asm('ends','.text\n.globl left,right\nleft:mov $31,%eax;ret\nright:mov $47,%eax;ret\n')
                inputs=['entry.o','first.o','bridge.o','ends.o']
                if storage!='direct':
                    (self.dir/'chain.a').unlink(missing_ok=True)
                    self.tool('llvm-ar','rcsT' if storage=='thin' else 'rcs','chain.a','first.o','bridge.o','ends.o')
                    inputs=['entry.o','chain.a']
                self.warm(f'F169-{storage}-{step}',inputs,['--branch-to-branch','--no-relax'],31 if target=='left' else 47)
            # An uncalled cycle must terminate analysis; data-looking jumps are not edges.
            self.asm('bridge','.text\n.globl bridge\nbridge:mov $31,%eax;ret\n'
                     '.globl cycle1,cycle2\ncycle1:jmp cycle2\ncycle2:jmp cycle1\n')
            if storage!='direct':
                self.tool('llvm-ar','rcsT' if storage=='thin' else 'rcs','chain.a','first.o','bridge.o','ends.o')
            self.warm(f'F169-{storage}-cycle',inputs,['--branch-to-branch','--no-relax'],31)

if __name__=='__main__':
    try: unittest.main()
    finally:
        if os.environ.get('BALD_FOURTH_RESULTS'):
            Path(os.environ['BALD_FOURTH_RESULTS']).write_text(json.dumps(ROWS,indent=2)+'\n')
