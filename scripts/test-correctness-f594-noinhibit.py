#!/usr/bin/env python3
"""Force-output diagnostics preserve first definitions and untouched invalid fields."""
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
class ForceCases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='bald-f594-');self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BINARY)
        self.env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='4')
    def command(self,args,success=True):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode==0,success,(args,result.stderr));self.assertNotIn('panicked at',result.stderr);return result
    def obj(self,name,source):
        path=self.root/(name+'.s');path.write_text(source);out=path.with_suffix('.o');self.command(['clang-18','-c',path,'-o',out]);return out
    def link(self,objects,flags=(),reference=False,lld=True,success=True):
        tool=(reference_lld('ld.lld') if lld else '/usr/bin/ld.bfd') if reference else self.root/('ld.lld' if lld else 'ld')
        path=self.root/('ref' if reference else 'out');result=self.command([tool,*flags,*objects,'-o',path],success)
        if success:self.command(['llvm-readobj','--symbols','--sections','--relocations',path])
        return path,result.stderr
    def symbol(self,image,name):
        symbols=image['sections']['.symtab'][1];strings=image['sections']['.strtab'][1]
        for at in range(0,len(symbols),24):
            offset=struct.unpack_from('<I',symbols,at)[0]
            if strings[offset:].split(b'\0',1)[0].decode()==name:return struct.unpack_from('<Q',symbols,at+8)[0]
        self.fail('missing '+name)
    def execute42(self,path):
        result=subprocess.run([path],cwd=self.root,env=self.env,capture_output=True,timeout=10);self.assertEqual(result.returncode,42,result.stderr)
    def test_duplicate_definitions_warn_and_keep_first(self):
        main=self.obj('main','.text\n.globl _start\n_start: call foo\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        first=self.obj('first','.text\n.globl foo\nfoo:mov $42,%eax\nret\n.section .note.GNU-stack,"",@progbits\n')
        second=self.obj('second','.text\n.globl foo\nfoo:mov $7,%eax\nret\n.section .note.GNU-stack,"",@progbits\n')
        for lld in [True,False]:
            for reference in [False,True]:
                self.link([main,first,second],reference=reference,lld=lld,success=False)
                path,stderr=self.link([main,first,second],['--noinhibit-exec'],reference,lld)
                self.assertRegex(stderr,'duplicate|multiple definition');self.execute42(path)
                partial,stderr=self.link([first,second],['-r','--noinhibit-exec'],reference,lld)
                image=elf(partial);address=self.symbol(image,'foo');section=image['sections']['.text']
                self.assertEqual(section[1][address-section[0][3]:][:5],b'\xb8\x2a\0\0\0')
    def test_fatal_warnings_preserve_only_gnu_forced_duplicates(self):
        main=self.obj('fatal-main','.text\n.globl _start\n_start:call foo\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        first=self.obj('fatal-first','.text\n.globl foo\nfoo:mov $42,%eax\nret\n.section .note.GNU-stack,"",@progbits\n')
        second=self.obj('fatal-second','.text\n.globl foo\nfoo:mov $7,%eax\nret\n.section .note.GNU-stack,"",@progbits\n')
        for lld in [False,True]:
            for reference in [False,True]:
                for partial in [False,True]:
                    objects=[first,second] if partial else [main,first,second]
                    mode=['-r'] if partial else []
                    # Fatal duplicate errors still refuse ordinary final/partial links.
                    for path in [self.root/'ref',self.root/'out']:path.unlink(missing_ok=True)
                    path,stderr=self.link(objects,[*mode,'--fatal-warnings'],reference,lld,success=False)
                    self.assertRegex(stderr,'duplicate|multiple definition');self.assertFalse(path.exists())
                    for flags in [['--noinhibit-exec','--fatal-warnings'],['--fatal-warnings','--noinhibit-exec']]:
                        for path in [self.root/'ref',self.root/'out']:path.unlink(missing_ok=True)
                        path,stderr=self.link(objects,[*mode,*flags],reference,lld,success=not lld)
                        self.assertRegex(stderr,'duplicate|multiple definition')
                        if lld:
                            self.assertFalse(path.exists());continue
                        if partial:
                            image=elf(path);address=self.symbol(image,'foo');section=image['sections']['.text']
                            self.assertEqual(section[1][address-section[0][3]:][:5],b'\xb8\x2a\0\0\0')
                            retained=self.root/'retained.o';retained.write_bytes(path.read_bytes())
                            path,_=self.link([main,retained],reference=reference,lld=lld)
                        self.execute42(path)

    def test_ordinary_common_warnings_still_become_fatal(self):
        main=self.obj('warn-main','.globl _start\n_start:mov $42,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        first=self.obj('warn-first','.comm common,4,4\n.section .note.GNU-stack,"",@progbits\n')
        second=self.obj('warn-second','.comm common,8,8\n.section .note.GNU-stack,"",@progbits\n')
        for lld in [False,True]:
            for reference in [False,True]:
                for path in [self.root/'ref',self.root/'out']:path.unlink(missing_ok=True)
                path,stderr=self.link([main,first,second],['--warn-common','--fatal-warnings'],reference,lld,success=False)
                self.assertIn('common',stderr);self.assertFalse(path.exists())

    def test_discarded_comdat_local_warns_and_uses_zero(self):
        main=self.obj('main','.text\n.globl _start\n_start:call bar\nmov ptr(%rip),%rax\nmov $42,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        first=self.obj('first','.section .text.bar1,"axG",@progbits,bar,comdat\n.globl bar\nbar:ret\n.section .note.GNU-stack,"",@progbits\n')
        second=self.obj('second','.section .text.bar1,"axG",@progbits,bar,comdat\n.globl bar\nbar:ret\n.data\n.globl ptr\nptr:.quad .text.bar1\n.section .note.GNU-stack,"",@progbits\n')
        for reference in [False,True]:
            self.link([main,first,second],['--gc-sections'],reference,success=False)
            path,stderr=self.link([main,first,second],['--gc-sections','--noinhibit-exec'],reference)
            self.assertIn('discarded section',stderr)
            image=elf(path);section=image['sections']['.data'];offset=self.symbol(image,'ptr')-section[0][3]
            self.assertEqual(struct.unpack_from('<Q',section[1],offset)[0],0);self.execute42(path)
    def test_invalid_direct_dso_fields_remain_unmodified(self):
        provider=self.obj('provider','.text\n.globl bar,zed\n.protected bar\n.type bar,@function\nbar:ret\nzed:ret\n')
        so,_=self.link([provider],['-shared'],True);library=self.root/'lib.so';library.write_bytes(so.read_bytes())
        for valid in [False,True]:
            source='.text\n.globl _start,bad\n_start:jmp success\nbad:.byte 0xe8\n.long bar-.-4\n.byte 0xe8\n.long zed-.-4\nsuccess:mov $42,%edi\nmov $60,%eax\nsyscall\n'
            if valid:source+='.globl good\ngood:call bar@PLT\ncall zed@PLT\nret\n'
            source+='.section .note.GNU-stack,"",@progbits\n';obj=self.obj('direct',source)
            for reference in [False,True]:
                self.link([obj,library],reference=reference,success=False)
                path,stderr=self.link([obj,library],['--noinhibit-exec'],reference)
                self.assertIn('warning',stderr);self.assertIn('bar',stderr);self.assertIn('zed',stderr)
                image=elf(path);section=image['sections']['.text'];offset=self.symbol(image,'bad')-section[0][3]
                self.assertEqual(section[1][offset:offset+10],b'\xe8\0\0\0\0\xe8\0\0\0\0')
                self.assertEqual('.plt' in image['sections'],valid)
                if valid:
                    offset=self.symbol(image,'good')-section[0][3]
                    for at in [offset,offset+5]:self.assertNotEqual(section[1][at+1:at+5],bytes(4))
                self.execute42(path)
    def test_protected_copy_error_preserves_valid_got_reference(self):
        provider=self.obj('protected-data','.data\n.globl data\n.protected data\n.type data,@object\n.size data,4\ndata:.long 5\n')
        so,_=self.link([provider],['-shared'],True);library=self.root/'data.so';library.write_bytes(so.read_bytes())
        obj=self.obj('data-use','.text\n.globl _start,bad,good\n_start:jmp success\nbad:mov data(%rip),%eax\ngood:mov data@GOTPCREL(%rip),%rax\nsuccess:mov $42,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        for reference in [False,True]:
            self.link([obj,library],reference=reference,success=False)
            path,stderr=self.link([obj,library],['--noinhibit-exec'],reference)
            self.assertIn('data',stderr);self.assertIn('warning',stderr)
            image=elf(path);section=image['sections']['.text'];offset=self.symbol(image,'bad')-section[0][3]
            self.assertEqual(section[1][offset:offset+6],b'\x8b\x05\0\0\0\0')
            relocations=self.command(['readelf','-rW',path]).stdout
            self.assertRegex(relocations,r'GLOB_DAT.*\bdata\b');self.assertNotIn('COPY',relocations)
            self.execute42(path)
if __name__=='__main__':unittest.main()
