#!/usr/bin/env python3
"""F625-F627 native GNU cross references and emulated ABI checks.

BALD_CROSS_TOOLS names an unpacked Ubuntu cross-toolchain root (contains usr/).
"""
import os
from pathlib import Path
import resource
import shlex
import shutil
import subprocess
import sys
import struct
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
TOOLS = Path(os.environ.get('BALD_CROSS_TOOLS', '/'))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

class Cross(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-f625-cross-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        if os.environ.get('BALD_CROSS_KEEP'):
            self.root = Path(tempfile.mkdtemp(prefix='bald-f625-keep-'))
            print('Retained fixture',self.root,flush=True)
        self.env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1',
                        PATH=str(TOOLS/'usr/bin')+':'+os.environ['PATH'],
                        LD_LIBRARY_PATH=str(TOOLS/'usr/lib/x86_64-linux-gnu'))
        for flavor in ['ld', 'ld.lld']:
            folder = self.root/flavor
            folder.mkdir()
            driver = folder/flavor
            driver.symlink_to(BINARY)
            (folder/'ld').write_text('#!/bin/sh\nexec '+shlex.quote(str(driver))+' --no-fork --threads=1 "$@"\n') if flavor != 'ld' else None
            if flavor != 'ld': (folder/'ld').chmod(0o755)
        # GNU GCC needs a wrapper named ld; the actual linker keeps its GNU name.
        gnu = self.root/'gnu-driver';gnu.mkdir()
        (gnu/'ld').write_text('#!/bin/sh\nexec '+shlex.quote(str(self.root/'ld/ld'))+' --no-fork --threads=1 "$@"\n')
        (gnu/'ld').chmod(0o755)

    def run_tool(self, args, success=True, timeout=30):
        result = subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,timeout=timeout)
        self.assertEqual(result.returncode == 0, success, (args,result.returncode,result.stdout,result.stderr))
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def tool(self, triple, suffix):
        path = TOOLS/'usr/bin'/(triple+'-'+suffix)
        if not path.exists(): self.skipTest(str(path)+' unavailable')
        return path

    def gcc(self, triple, cxx=False):
        compiler = self.tool(triple, 'g++-13' if cxx else 'gcc-13')
        target = TOOLS/'usr'/triple
        return [compiler, '--sysroot='+str(TOOLS), '-isystem',target/'include','-L'+str(target/'lib')]

    def runtime(self, arch, triple, output, now=False):
        qemu = shutil.which('qemu-'+arch+'-static')
        if qemu is None: self.skipTest('qemu-'+arch+'-static unavailable')
        return self.run_tool([qemu,'-L',TOOLS/'usr'/triple,'-E','LD_LIBRARY_PATH='+str(self.root),
                              *(['-E','LD_BIND_NOW=1'] if now else []),output],timeout=20)

    def test_F625_readonly_import_words_use_copies_and_canonical_plts(self):
        for triple, word in [('powerpc-linux-gnu','.long'),('powerpc64le-linux-gnu','.quad'),('powerpc64-linux-gnu','.quad')]:
            reference = self.tool(triple,'ld')
            for protected in [False, True]:
                source = self.root/'library.c'
                source.write_text(('__attribute__((visibility("protected"))) ' if protected else '')+'int od=8;\nint fn(void){return 7;}\n')
                obj = self.root/'library.o'
                self.run_tool(['clang-18','--target='+triple,'-fPIC','-c',source,'-o',obj])
                library = self.root/'library.so'
                self.run_tool([reference,'-shared',obj,'-o',library])
                source = self.root/'main.s'
                source.write_text('.text\n.globl _start\n_start: li 0,1\nli 3,0\nsc\n.section .rodata,"a"\n.balign 8\n'+word+' od\n'+('' if triple=='powerpc64-linux-gnu' else word+' fn\n'))
                self.run_tool(['clang-18','--target='+triple,'-c',source,'-o',obj])
                for flavor in ['ld','ld.lld']:
                    # LLD does not implement ELFv1 PLTs; the object-only GNU case is sufficient there.
                    if triple=='powerpc64-linux-gnu' and flavor=='ld.lld': continue
                    expected = None
                    for ref in [True,False]:
                        output = self.root/'image'
                        linker = reference if ref and flavor=='ld' else reference_lld('ld.lld') if ref else self.root/flavor/flavor
                        flags = ([] if ref else ['--no-fork','--threads=1']) + (['-z','notext'] if protected else [])
                        result = self.run_tool([linker,*flags,obj,library,'-e','_start','-o',output])
                        relocs = self.run_tool(['llvm-readelf','-rd',output]).stdout
                        facts = (b'TEXTREL' in relocs,b'COPY' in relocs,b'JMP_SLOT' in relocs or b'JUMP_SLOT' in relocs)
                        if expected is None: expected=facts
                        else: self.assertEqual(facts,expected,(triple,protected,flavor,relocs,result.stderr))
                        if not protected: self.assertFalse(facts[0],relocs)

    def test_F625_canonical_ppc64_pointer_works_with_a_foreign_toc(self):
        triple='powerpc64le-linux-gnu';reference=self.tool(triple,'ld')
        (self.root/'provider.c').write_text('int od=8; int fn(void){return od+1;} int(*getfn(void))(void){return fn;}')
        (self.root/'invoke.c').write_text('volatile int bias=13; int invoke(int(*p)(void)){return p()+bias;}')
        (self.root/'entry.c').write_text('asm(".pushsection .rodata,\\\"a\\\"\\n.balign 8\\n.globl pfn\\npfn:.quad fn\\n.globl pobj\\npobj:.quad od\\n.popsection"); extern int(*const pfn)(void); extern int *const pobj; int invoke(int(*)(void)); int(*getfn(void))(void); __attribute__((noreturn)) void _start(void){*pobj=10; int status=invoke(pfn)!=24 || getfn()!=pfn; register long r0 asm("r0")=1; register long r3 asm("r3")=status; asm volatile("sc"::"r"(r0),"r"(r3):"memory");for(;;);}')
        for name in ['provider','invoke','entry']:
            self.run_tool(['clang-18','--target='+triple,'-O2','-fPIC' if name!='entry' else '-fno-pic','-c',name+'.c','-o',name+'.o'])
        for flavor in ['reference','ld','ld.lld']:
            print('PPC',flavor,flush=True)
            linker=reference if flavor=='reference' else self.root/flavor/flavor
            flags=[] if flavor=='reference' else ['--no-fork','--threads=1']
            for name in ['provider','invoke']:
                self.run_tool([linker,*flags,'-shared',name+'.o','-o','lib'+name+'.so'])
            output=self.root/'image'
            self.run_tool([linker,*flags,'entry.o','libinvoke.so','libprovider.so','--dynamic-linker=/lib64/ld64.so.2','-e','_start','-o',output])
            self.runtime('ppc64le',triple,output)

    def test_F626_lazy_struct_returns_preserve_r2(self):
        triple='sh4-linux-gnu';gcc=self.gcc(triple)
        (self.root/'provider.c').write_text('volatile int delta=5; struct S{int a[8];}; struct S mk(int x){struct S s;for(int i=0;i<8;i++)s.a[i]=x+i+delta;return s;}')
        (self.root/'middle.c').write_text('struct S{int a[8];}; struct S mk(int); volatile int bias=13; struct S mid(int x){struct S s=mk(x);s.a[0]+=bias;return s;}')
        (self.root/'main.c').write_text('#include <stdio.h>\nstruct S{int a[8];}; struct S mid(int); int main(){for(int i=1;i<=2;i++){struct S s=mid(i);if(s.a[0]!=i+18||s.a[7]!=i+12)return 1;}puts("struct return OK");return 0;}')
        for flavor in ['reference','ld','ld.lld']:
            driver = [] if flavor=='reference' else ['-B'+str(self.root/('gnu-driver' if flavor=='ld' else flavor))+'/']
            self.run_tool([*gcc,*driver,'-fPIC','-shared','provider.c','-o','libprovider.so'])
            self.run_tool([*gcc,*driver,'-fPIC','-shared','middle.c','-L.','-lprovider','-o','libmiddle.so'])
            for pie in [False,True]:
                for now in [False,True]:
                    print('SH',flavor,pie,now,flush=True)
                    output=self.root/'image'
                    self.run_tool([*gcc,*driver,*(['-fPIE','-pie'] if pie else ['-fno-pie','-no-pie']),*(['-Wl,-z,now'] if now else []),'main.c','-L.','-lmiddle','-lprovider','-o',output])
                    for bind_now in [False,True]:
                        result=self.runtime('sh4',triple,output,bind_now)
                        self.assertEqual(result.stdout,b'struct return OK\n',(flavor,pie,now,bind_now))

    def test_F627_elfv1_losing_comdat_descriptors_follow_their_code(self):
        triple='powerpc64-linux-gnu';gxx=self.gcc(triple,True)
        (self.root/'a.cc').write_text('inline __attribute__((noinline)) int inl(int x){return x*3;} int (*pa)(int)=inl; int fa(int x){return inl(x)+pa(x);}')
        (self.root/'b.cc').write_text('inline __attribute__((noinline)) int inl(int x){return x*3;} int (*pb)(int)=inl; int fa(int); int main(){return fa(1)+pb(2)+inl(3)-21;}')
        for optimization in ['-O0','-O2']:
            for pic in [False,True]:
                self.run_tool([*gxx,optimization,*(['-fPIC'] if pic else []),'-c','a.cc','b.cc'])
                originals = {name: (self.root/name).read_bytes() for name in ['a.o','b.o']}
                for unsplit in [False, True]:
                    for name, data in originals.items():
                        if unsplit:
                            raw = bytearray(data)
                            shoff = struct.unpack_from('>Q',raw,40)[0]
                            count = struct.unpack_from('>H',raw,60)[0]
                            headers = [struct.unpack_from('>IIQQQQIIQQ',raw,shoff+64*i) for i in range(count)]
                            symtab = next(i for i,h in enumerate(headers) if h[1]==2)
                            symbols = headers[symtab][5]//24
                            offset = (len(raw)+7)&~7
                            raw.extend(b'\0'*(offset-len(raw)+4*symbols))
                            new_shoff = (len(raw)+7)&~7
                            raw.extend(b'\0'*(new_shoff-len(raw)))
                            raw.extend(data[shoff:shoff+64*count])
                            raw.extend(struct.pack('>IIQQQQIIQQ',0,18,0,0,offset,4*symbols,symtab,0,4,4))
                            struct.pack_into('>Q',raw,40,new_shoff)
                            struct.pack_into('>H',raw,60,count+1)
                            data=raw
                        (self.root/name).write_bytes(data)
                    for static, pie in [(False, False), (False, True), (True, False)]:
                        for flavor in ['reference','ld']:
                            driver=[] if flavor=='reference' else ['-B'+str(self.root/'gnu-driver')+'/']
                            output=self.root/'image'
                            flags = ['-static'] if static else ['-pie' if pie else '-no-pie']
                            self.run_tool([*gxx,*driver,*flags,'a.o','b.o','-o',output])
                            self.runtime('ppc64',triple,output,True)
                            if unsplit:
                                image=elf(output)
                                opd,content=image['sections']['.opd']
                                null_code={opd[3]+at for at in range(0,len(content)-23,24) if struct.unpack_from('>Q',content,at)[0]==0}
                                for header,content in image['sections'].values():
                                    if header[1]==4:
                                        for offset,info,addend in struct.iter_unpack('>QQq',content):
                                            self.assertFalse(offset in null_code and info&0xffffffff==22,(flavor,static,pie,hex(offset),addend))

if __name__=='__main__': unittest.main()
