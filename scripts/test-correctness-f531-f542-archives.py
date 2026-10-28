#!/usr/bin/env python3
"""Native archive/COMMON load-order regressions against GNU and pinned LLD."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class ArchiveCases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='bald-f531-');self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BINARY)
        self.env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='4')
    def command(self,args,success=True):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode==0,success,(args,result.stderr));return result
    def obj(self,name,source):
        path=self.root/(name+'.s');path.write_text(source+'\n.section .note.GNU-stack,"",@progbits\n');out=path.with_suffix('.o');self.command(['clang-18','-c',path,'-o',out]);return out
    def archive(self,name,objects):
        path=self.root/(name+'.a');path.unlink(missing_ok=True);self.command(['llvm-ar','rcs',path,*objects]);return path
    def link(self,objects,flags=(),reference=False,lld=False):
        tool=(reference_lld('ld.lld') if lld else '/usr/bin/ld.bfd') if reference else self.root/('ld.lld' if lld else 'ld')
        path=self.root/('ref' if reference else 'out');self.command([tool,*flags,*objects,'-o',path]);return path
    def execute(self,path,value):
        result=subprocess.run([path],cwd=self.root,env=self.env,capture_output=True,timeout=10);self.assertEqual(result.returncode,value,result.stderr)
    def test_f534_nobits_and_weak_dsos_allow_common_archive_upgrade(self):
        main=self.obj('main','.text\n.globl _start\n.weak s1\n_start:mov s1(%rip),%rdi\nmov $60,%eax\nsyscall\n')
        common=self.obj('common','.comm s1,8,8\n')
        provider=self.obj('provider','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 21\n');archive=self.archive('provider',[provider])
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        for kind,source,expected in [('nobits','.comm s1,8,8\n',21),('weak','.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 22\n',21),('initialized','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 1\n',1)]:
            libobj=self.obj('library',source);path=self.link([libobj],['-shared','-soname','libtarget.so'],True);library=self.root/'libtarget.so';library.write_bytes(path.read_bytes())
            for inputs in [[library,common,archive],[common,library,archive]]:
                for reference in [False,True]:
                    image=self.link([main,*inputs],flags,reference);self.execute(image,expected)
                    self.command(['llvm-readobj','--symbols','--relocations',image])
            # LLD's separate COMMON policy keeps regular storage.
            for reference in [False,True]:self.execute(self.link([main,library,common,archive],flags,reference,True),0)
if __name__=='__main__':unittest.main()
