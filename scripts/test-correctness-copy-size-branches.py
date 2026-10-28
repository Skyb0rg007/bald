#!/usr/bin/env python3
"""GNU COPY-size/property and LLD absolute-branch reference controls."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1)).resolve()
LLD=reference_lld('ld.lld')
class Relocations(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-copy-size-')
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
    def tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,text=True,
            env=dict(os.environ,BALD_CACHE='0'),timeout=60)
        if ok:self.assertEqual(r.returncode,0,r.stderr)
        return r
    def asm(self,name,source,triple='x86_64-linux-gnu'):
        (self.root/(name+'.s')).write_text(source)
        self.tool(['clang','-target',triple,'-c',name+'.s','-o',name+'.o'])
    def test_f964_copy_size_is_static_in_text_and_writable_data(self):
        (self.root/'b.c').write_text('char bar[10];')
        self.tool(['gcc','-shared','-fPIC','b.c','-o','libb.so'])
        self.asm('a','.text\n.globl _start\n_start:mov $bar@SIZE,%eax\nmovzbl bar+1(%rip),%edx\nret\n.data\n.long bar@SIZE\n.quad bar@SIZE\n.section .note.GNU-stack,"",@progbits\n')
        for driver in [BINARY,'ld']:
            for option in ['text','notext']:
                output='out-'+Path(driver).name+'-'+option
                self.tool([driver,'-z',option,'a.o','./libb.so','-o',output])
                relocs=self.tool(['readelf','-r',output]).stdout
                self.assertIn('COPY',relocs)
                self.assertNotIn('SIZE',relocs)
                self.assertNotIn('TEXTREL',self.tool(['readelf','-d',output]).stdout)
    def test_f965_copy_clears_the_property_unless_forced(self):
        (self.root/'b.c').write_text('int external=1;')
        self.tool(['gcc','-shared','-fPIC','b.c','-o','libb.so'])
        self.asm('a','.text\n.globl _start\n_start:mov external,%eax\nret\n.section .note.gnu.property,"a",@note\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xb0008000,4,1,0\n.section .note.GNU-stack,"",@progbits\n')
        for forced in [False,True]:
            flags=['-z','indirect-extern-access'] if forced else []
            for driver in [BINARY]:
                output='out-'+Path(driver).name+str(forced)
                result=self.tool([driver,*flags,'a.o','./libb.so','-o',output],ok=not forced)
                if forced:
                    self.assertNotEqual(result.returncode,0)
                    continue
                self.assertIn('COPY',self.tool(['readelf','-r',output]).stdout)
                notes=self.tool(['readelf','-n',output]).stdout
                self.assertEqual('indirect external access' in notes,forced,notes)
    def test_f1004_absolute_calls_refuse_in_pic_on_every_affected_target(self):
        cases=[('aarch64-linux-gnu','bl absym\nb absym\ncbz x0,absym\ntbz x0,#0,absym\nret'),
               ('riscv64-linux-gnu','call absym\nret'),('riscv32-linux-gnu','tail absym'),
               ('powerpc-linux-gnu','bl absym\nblr'),('s390x-linux-gnu','brasl %r14,absym@PLT\nbr %r14'),
               ('sparc64-linux-gnu','call absym\nnop')]
        for triple,body in cases:
            with self.subTest(triple=triple):
                self.asm('call','.text\n.globl _start\n_start:'+body+'\n',triple)
                self.asm('abs','.globl absym\n.hidden absym\nabsym=0x1234\n',triple)
                for shared in [False,True]:
                    for driver in [[BINARY,'-flavor','gnu'],[LLD]]:
                        r=self.tool([*driver,'-shared' if shared else '-pie','call.o','abs.o','-o','out'],ok=False)
                        self.assertNotEqual(r.returncode,0,r.stderr)
                        self.assertIn('absolute symbol',r.stderr)
if __name__=='__main__':unittest.main()
