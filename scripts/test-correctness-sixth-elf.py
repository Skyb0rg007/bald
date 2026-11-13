#!/usr/bin/env python3
"""F146-F150: independent metadata decoding and reference comparisons."""
import os
import hashlib
import shutil
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64
from correctness_elf_support import Elf
from reference_lld import reference_lld
BALD=str(Path(sys.argv.pop(1)).resolve())


def file_identity(path):
    with path.open('rb') as source:
        return path.stat().st_size, hashlib.file_digest(source, 'sha256').digest()


class Contracts(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        t=tempfile.TemporaryDirectory(prefix='bald-sixth-');self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        for name in ('ld','ld.bfd','ld.lld'):(self.root/name).symlink_to(BALD)
        self.linkers=[self.root/'ld',Path('ld'),self.root/'ld.lld',reference_lld('ld.lld')]
    def tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,env=dict(os.environ,BALD_CACHE=str(self.root/'link-cache')),timeout=60)
        if ok:self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return r
    def assemble(self,name,source,wide=True):
        src=self.root/(name+'.s');src.write_text(source)
        out=src.with_suffix('.o');self.tool(['as','--64' if wide else '--32',src,'-o',out]);return out
    def link(self,linker,inputs,flags=(),name='out'):
        out=self.root/name
        candidate=linker in (self.linkers[0],self.linkers[2])
        args=[linker,*(['--stats'] if candidate else []),*flags,*inputs,'-o',out]
        self.tool(args)
        if candidate:
            expected=file_identity(out)
            replay=self.tool(args);self.assertEqual(file_identity(out),expected)
            fresh=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,env=dict(os.environ,BALD_CACHE='0'),timeout=60)
            self.assertEqual(fresh.returncode,0,fresh.stderr.decode(errors='replace'))
            self.assertEqual(file_identity(out),expected)
            if os.environ.get('BALD_SIXTH_ROUTES'):
                print('REPLAY',str(linker),list(map(str,flags)),replay.stderr.decode(errors='replace'))
        return Elf(out)
    def groups(self,elf):
        result=[]
        for h in elf.headers:
            if h[1]!=17:continue
            words=struct.unpack(elf.endian+'I'*(h[5]//4),elf.section_bytes(h))
            self.assertTrue(all(0<i<len(elf.headers) for i in words[1:]))
            self.assertTrue(all(elf.headers[i][2]&0x200 for i in words[1:]))
            result.append((words[0],len(words)-1))
        return sorted(result)
    def test_reader_exposes_file_bytes_without_materializing_nobits(self):
        obj=self.assemble('reader','.text\nnop\nret\n.bss\n.zero 64\n')
        elf=Elf(obj)
        self.assertEqual(struct.unpack_from('<H',elf.data,16)[0],1)
        text=elf.sections['.text'];bss=elf.sections['.bss']
        self.assertTrue(text[2]&2)
        self.assertEqual(elf.section_bytes(text),b'\x90\xc3')
        self.assertEqual((bss[1],bss[5]),(8,64))
        self.assertEqual(elf.section_bytes(bss),b'')
    def test_f146_ordinary_group_repeated_partials(self):
        objects=[self.assemble(str(i),f'.section .text.f{i},"axG",@progbits,sig\n.globl f{i}\nf{i}: mov ${i+1},%eax; ret\n.section .note.GNU-stack,"",@progbits\n') for i in range(2)]
        entry=self.assemble('entry','.text\n.globl _start\n_start: call f0; mov %eax,%ebx; call f1; add %eax,%ebx; mov %ebx,%edi; mov $60,%eax; syscall\n')
        for linker in self.linkers:
            partial=self.link(linker,objects,['-r'],name='p.o');self.assertEqual(self.groups(partial),[(0,1),(0,1)])
            second=self.link(linker,[self.root/'p.o'],['-r'],name='q.o');self.assertEqual(self.groups(second),[(0,1),(0,1)])
            for inputs in (objects,[self.root/'q.o']):
                self.link(linker,[entry,*inputs]);self.assertEqual(self.tool([self.root/'out'],False).returncode,3)
    def test_f146_invalid_group_members(self):
        obj=self.assemble('group','.section .text.f,"axG",@progbits,sig\n.globl f\nf:ret\n')
        elf=Elf(obj);group=next(h for h in elf.headers if h[1]==17)
        for index in (0,len(elf.headers),0xffffffff):
            data=bytearray(elf.data);struct.pack_into('<I',data,group[4]+4,index)
            bad=self.root/'bad.o';bad.write_bytes(data)
            for linker in (self.linkers[0],self.linkers[2]):
                out=self.root/'bad-out';out.write_bytes(b'previous')
                result=self.tool([linker,'-r',bad,'-o',out],False)
                self.assertNotEqual(result.returncode,0,(index,str(linker),result.stderr))
                self.assertNotIn(b'panicked',result.stderr)
                if linker.name=='ld.lld':self.assertEqual(out.read_bytes(),b'previous')
                else:self.assertFalse(out.exists())

    def test_f147_tls_aligned_zero_fill(self):
        src=self.root/'tls.c';src.write_text('''#include <pthread.h>
__thread int x=42;
__thread char a[7] __attribute__((aligned(64),section(".tbssA")));
__thread char b[9] __attribute__((aligned(256),section(".tbssB")));
void *check(void *unused){if(x!=42||a[6]||b[8]||((unsigned long)b&255))return (void*)1;x=7;a[6]=8;b[8]=9;return 0;}
int main(){pthread_t t;void *r;pthread_create(&t,0,check,0);pthread_join(t,&r);if(r||x!=42||a[6]||b[8])return 1;return check(0)!=0;}
''')
        # The GCC driver supplies the platform's ABI/runtime startup objects.
        reference=self.root/'reference';reference.mkdir()
        (reference/'ld.bfd').symlink_to(shutil.which('ld'))
        (reference/'ld.lld').symlink_to(reference_lld('ld.lld'))
        for directory,personality in ((d,p) for d in (self.root,reference) for p in ('ld.bfd','ld.lld')):
            wrapper=directory/personality
            for size in (7,129,1):
                text=src.read_text().replace('a[7]',f'a[{size+7}]');current=self.root/'current.c';current.write_text(text)
                out=self.root/'tls';self.tool(['gcc',current,'-pthread','-B'+str(directory),'-fuse-ld=lld' if personality=='ld.lld' else '-fuse-ld=bfd','-o',out])
                elf=Elf(out);tls=[p for p in elf.segments if p[0]==7];self.assertEqual(len(tls),1)
                p=tls[0];self.assertLessEqual(p[5],p[6]);self.assertGreaterEqual(p[7],256)
                symbols=elf.symbols()
                for name,align in (('x',4),('a',64),('b',256)):
                    value,extent,kind,*_=symbols[name];self.assertEqual(kind,6)
                    self.assertEqual(value%align,0);self.assertLessEqual(value+extent,p[6])
                self.assertEqual(elf.data[p[2]:p[2]+4],struct.pack('<I',42))
                self.assertEqual(self.tool([out],False).returncode,0)
    def test_f147_split_template_rejects_before_publish(self):
        obj=self.assemble('split','.section .t1,"awT",@progbits\n.long 42\n.section .gap,"aw",@progbits\n.long 99\n.section .t2,"awT",@progbits\n.long 43\n')
        script=self.root/'split.ld';script.write_text('SECTIONS { . = 0x400000; .t1 : { *(.t1) } .gap : { *(.gap) } .t2 : { *(.t2) } }')
        for linker in (self.linkers[0],self.linkers[2]):
            out=self.root/'split';out.write_bytes(b'previous')
            r=self.tool([linker,'-T',script,obj,'-o',out],False)
            if linker.name=='ld.lld':
                # LLD permits separated TLS outputs; GNU rejects the template.
                self.assertEqual(r.returncode,0,r.stderr)
                self.assertNotEqual(out.read_bytes(),b'previous')
            else:
                self.assertNotEqual(r.returncode,0,r.stderr)
                self.assertFalse(out.exists())

    def test_f148_flag_union_and_partials(self):
        for flags in (('a','aw'),('a','ax'),('aw','ax'),('aM','axM')):
            objects=[self.assemble(str(i),f'.section .mixed,"{f}",@progbits'+(',1' if 'M' in f else '')+f'\n.byte {i+1}\n') for i,f in enumerate(flags)]
            expected=2|(1 if any('w' in f for f in flags) else 0)|(4 if any('x' in f for f in flags) else 0)
            for linker in self.linkers:
                for order in (objects,objects[::-1]):
                    p=self.link(linker,order,['-r'],name='p.o');self.assertEqual(p.sections['.mixed'][2]&7,expected)
                    q=self.link(linker,[self.root/'p.o'],['-r'],name='q.o');self.assertEqual(q.sections['.mixed'][2]&7,expected)
                    final=self.link(linker,[self.root/'q.o']);self.assertEqual(final.sections['.mixed'][2]&7,expected)
                    for single in order:
                        lone=self.link(linker,[single]);original=Elf(single)
                        self.assertEqual(lone.sections['.mixed'][2]&7,original.sections['.mixed'][2]&7)
    def test_f149_link_order_gc_partial(self):
        objects=[]
        for i in range(3):
            objects.append(self.assemble(str(i),f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}:ret\n.section .meta.f{i},"ao",@progbits,f{i}\n.quad f{i}\n'))
        entry=self.assemble('entry','.text\n.globl _start\n_start:call f1;mov $60,%eax;xor %edi,%edi;syscall\n')
        for linker in self.linkers:
            self.link(linker,objects,['-r'],name='p.o')
            for inputs in (objects,[self.root/'p.o']):
                elf=self.link(linker,[entry,*inputs],['--gc-sections'])
                for i in range(3):self.assertEqual('.meta.f'+str(i) in elf.sections,i==1)
                h=elf.sections['.meta.f1'];self.assertTrue(h[2]&0x80)
                owner=elf.headers[h[6]];address=elf.symbols()['f1'][0]
                self.assertTrue(owner[3]<=address<owner[3]+owner[5])
                self.assertEqual(struct.unpack('<Q',elf.section_bytes(h))[0],elf.symbols()['f1'][0])
                self.assertEqual(self.tool([self.root/'out'],False).returncode,0)
    def test_f149_folded_owner_metadata(self):
        source='.text\n.globl _start\n_start:call f0;call f1;mov %eax,%edi;mov $60,%eax;syscall\n'
        for i in range(2):
            source+=f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}:mov $7,%eax;ret\n.section __patchable_function_entries,"awo",@progbits,.text.f{i}\n.quad f{i}\n'
        obj=self.assemble('fold',source)
        for linker in (self.linkers[0],self.linkers[2],self.linkers[3]):
            self.link(linker,[obj],['-r'],name='fold-partial.o')
            for inp in (obj,self.root/'fold-partial.o'):
                elf=self.link(linker,[inp],['--icf=all'])
                symbols=elf.symbols();live=[symbols[n][0] for n in ('f0','f1') if n in symbols]
                self.assertEqual(len(set(live)),1)
                h=elf.sections['__patchable_function_entries'];self.assertEqual(h[5],8)
                self.assertEqual(struct.unpack('<Q',elf.section_bytes(h))[0],live[0])
                self.assertEqual(self.tool([self.root/'out'],False).returncode,7)

    def test_f150_i386_unwind_target_order(self):
        obj=self.assemble('unwind',''.join(f'.section .f{i},"ax",@progbits\n.globl f{i}\nf{i}: .cfi_startproc\nnop\nret\n.cfi_endproc\n' for i in range(3)),False)
        for addresses in ((0x10000,0x20000,0x30000),(0x10000,0x7fff0000,0xfff00000)):
            for linker in self.linkers:
                elf=self.link(linker,[obj],['-m','elf_i386','--eh-frame-hdr',*(['--image-base=0'] if 'lld' in str(linker) else []),*[f'--section-start=.f{i}={a:#x}' for i,a in enumerate(addresses)]])
                for i in range(3):
                    section=elf.sections[f'.f{i}']
                    self.assertTrue(section[2]&2)
                    self.assertNotEqual(section[1],8)
                    self.assertEqual(elf.section_bytes(section),b'\x90\xc3')
                h=elf.sections['.eh_frame_hdr'];data=elf.section_bytes(h)
                self.assertEqual(data[0],1);self.assertEqual(data[2],3)
                if linker in self.linkers[:2]:self.assertEqual(data[3],0x3b)
                wide=data[3]==0x3c;table=16 if wide else 12;stride=16 if wide else 8
                count=struct.unpack_from('<I',data,12 if wide else 8)[0];self.assertEqual(count,3)
                found=[]
                for i in range(count):
                    pc,fde=struct.unpack_from('<qq' if wide else '<ii',data,table+stride*i);found.append((h[3]+pc)&0xffffffff)
                    addr=(h[3]+fde)&0xffffffff
                    self.assertTrue(elf.sections['.eh_frame'][3]<=addr<elf.sections['.eh_frame'][3]+elf.sections['.eh_frame'][5])
                self.assertEqual(found,sorted(addresses))

if __name__=='__main__':unittest.main()
