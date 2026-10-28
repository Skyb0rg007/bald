#!/usr/bin/env python3
"""Loader GOT header addresses and slot offsets, checked against pinned references."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1)).resolve()
CROSS=Path(os.environ.get('BALD_CROSS_ROOT','/tmp/bald-f519-f632/agent351-cross/unpacked'))

class GotCases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='bald-f588-');self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BINARY)
        self.env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='4')
        self.env['LD_LIBRARY_PATH']=str(CROSS/'usr/lib/x86_64-linux-gnu')+':'+self.env.get('LD_LIBRARY_PATH','')
    def run_cmd(self,args):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode,0,(args,result.stderr));return result
    def obj(self,triple,body,assembly=False):
        path=self.root/('a.s' if assembly else 'a.c');path.write_text(body);out=path.with_suffix('.o')
        self.run_cmd(['clang-18','--target='+triple,'-O1','-fPIC','-c',path,'-o',out]);return out
    def link(self,obj,flags,reference=False,lld=True,cross=None):
        if reference:
            tool=reference_lld('ld.lld') if lld else cross or '/usr/bin/ld.bfd'
        else:tool=self.root/('ld.lld' if lld else 'ld')
        output=self.root/('ref' if reference else 'out');self.run_cmd([tool,*flags,obj,'-o',output]);return output
    def symbol(self,path,name):
        text=self.run_cmd(['readelf','-sW',path]).stdout
        line=next(line for line in text.splitlines() if line.split() and line.split()[-1]==name)
        return int(line.split()[1],16)
    def check_header(self,path,name,words):
        image=elf(path);header,contents=image['sections'][name];word=image['bits']//8
        dynamic=image['sections'].get('.dynamic',([0]*10,b''))[0][3]
        self.assertGreaterEqual(len(contents),words*word)
        self.assertEqual(int.from_bytes(contents[:word],'big' if image['endian']=='>' else 'little'),dynamic)
        self.assertEqual(self.symbol(path,'_GLOBAL_OFFSET_TABLE_'),header[3])
        self.run_cmd(['llvm-readobj','--sections','--symbols','--relocations',path])
        return image
    def test_x86_header_without_plt_entries(self):
        for triple in ['x86_64-linux-gnu','i386-linux-gnu']:
            obj=self.obj(triple,'extern char _GLOBAL_OFFSET_TABLE_[] __attribute__((visibility("hidden"))); void *gotw(void){return *(void**)_GLOBAL_OFFSET_TABLE_;}')
            for mode in [['-shared'],['-pie'],['-static']]:
                for lld in [True,False]:
                    for reference in [False,True]:
                        path=self.link(obj,[*(['-m','elf_i386'] if triple.startswith('i386') else []),*mode],reference,lld)
                        image=self.check_header(path,'.got.plt',3)
                        self.assertNotIn('.plt',image['sections'])
                        word=image['bits']//8;self.assertEqual(image['sections']['.got.plt'][1][word:3*word],bytes(2*word))
    def test_riscv_reserved_dynamic_word(self):
        for triple,load,directive in [('riscv64-linux-gnu','ld','.quad'),('riscv32-linux-gnu','lw','.word')]:
            for ordinary in [False,True]:
                body='.globl f\nf:\nlla a0, _GLOBAL_OFFSET_TABLE_\n'+load+' a1, 0(a0)\n'+('la a2,x\n' if ordinary else '')+'ret\n.data\nx: '+directive+' 1\n'
                obj=self.obj(triple,body,True)
                for mode in [['-shared'],['-static']]:
                    for lld in [True,False]:
                        for reference in [False,True]:
                            # The pinned LLD oracle covers the common RISC-V ABI;
                            # both Bald personalities must implement it.
                            path=self.link(obj,mode,reference,True if reference else lld)
                            image=self.check_header(path,'.got',1);word=image['bits']//8
                            self.assertEqual(len(image['sections']['.got'][1]),word*(2 if ordinary else 1))
    def test_gnu_arm_and_loongarch_header_and_plt_prefix(self):
        for triple,prefix,words in [('armv7a-linux-gnueabihf','arm-linux-gnueabihf',3),('loongarch64-linux-gnu','loongarch64-linux-gnu',1)]:
            cross=CROSS/'usr/bin'/(prefix+'-ld')
            tool=str(cross) if cross.is_file() else shutil.which(prefix+'-ld')
            if tool is None:self.skipTest('install GNU cross-binutils or set BALD_CROSS_ROOT')
            for calls in [False,True]:
                body='extern int ext; extern char _GLOBAL_OFFSET_TABLE_[] __attribute__((visibility("hidden"))); int *ge(void){return &ext;} void *gotw(void){return *(void**)_GLOBAL_OFFSET_TABLE_;} int ext=1;'
                if calls:body+='extern int fn(void); int call(void){return fn();}'
                obj=self.obj(triple,body)
                for reference in [False,True]:
                    path=self.link(obj,['-shared'],reference,False,tool)
                    image=self.check_header(path,'.got',words);word=image['bits']//8
                    expected=words+1+(1 if calls and words==3 else 0)
                    self.assertEqual(len(image['sections']['.got'][1]),expected*word)
                    if words==3:self.assertNotIn('.got.plt',image['sections'])
                    relocations=self.run_cmd(['readelf','-rW',path]).stdout
                    normal=image['sections']['.got'][0][3]+word*(expected-1)
                    self.assertRegex(relocations,rf'(?m)^0*{normal:x}\s+.*(?:GLOB_DAT|R_LARCH_64).*\bext\b')
                # LLVM's ARM and LoongArch personalities deliberately have
                # no normal GOT header. Keep those controls unchanged.
                for reference in [False,True]:
                    path=self.link(obj,['-shared'],reference)
                    image=elf(path);self.assertEqual(len(image['sections']['.got'][1]),image['bits']//8)

if __name__=='__main__':unittest.main()
