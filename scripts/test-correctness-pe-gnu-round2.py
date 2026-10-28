#!/usr/bin/env python3
"""GNU PE DEF, section class, long-name and assembler label contracts."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class Image:
    def __init__(self,path):
        self.data=path.read_bytes();self.pe=struct.unpack_from('<I',self.data,60)[0]
        self.coff=self.pe+4;count=struct.unpack_from('<H',self.data,self.coff+2)[0]
        self.flags=struct.unpack_from('<H',self.data,self.coff+18)[0]
        symbols,n=struct.unpack_from('<II',self.data,self.coff+8)
        strings=symbols+n*18
        self.optional=self.coff+20
        self.base=struct.unpack_from('<Q' if struct.unpack_from('<H',self.data,self.optional)[0]==0x20b else '<I',self.data,self.optional+24 if struct.unpack_from('<H',self.data,self.optional)[0]==0x20b else self.optional+28)[0]
        self.entry=struct.unpack_from('<I',self.data,self.optional+16)[0]
        at=self.optional+struct.unpack_from('<H',self.data,self.coff+16)[0]
        self.sections=[]
        for i in range(count):
            header=self.data[at+40*i:at+40*(i+1)]
            raw=header[:8].rstrip(b'\0');name=raw
            if raw.startswith(b'/'):
                pos=strings+int(raw[1:]);name=self.data[pos:self.data.index(0,pos)]
            virtual,rva,size,offset=struct.unpack_from('<IIII',header,8)
            self.sections.append((name,raw,virtual,rva,size,offset,struct.unpack_from('<I',header,36)[0]))
class Policies(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-gnu-pe-')
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        (self.root/'ld.lld').symlink_to(BINARY)
    def tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,text=True,
            timeout=60,env=dict(os.environ,BALD_CACHE='0'))
        if ok:self.assertEqual(r.returncode,0,r.stderr)
        return r
    def obj(self,name,source):
        (self.root/(name+'.s')).write_text(source)
        self.tool(['clang','-target','x86_64-w64-windows-gnu','-c',name+'.s','-o',name+'.o'])
        return name+'.o'
    def link(self,objects,flags=(),lld=False,reference=False,ok=True):
        driver=reference_lld('ld.lld') if reference else self.root/'ld.lld' if lld else BINARY
        self.tool([driver,'-m','i386pep','-e','mainCRTStartup',*flags,*objects,'-o','out.exe'],ok)
        return self.root/'out.exe'
    def test_f922_exclude_symbols_blocks_and_following_directives(self):
        obj=self.obj('exports','.text\n.globl mainCRTStartup,sym1,sym2,sym3,sym4,sym5\nmainCRTStartup:ret\nsym1:ret\nsym2:ret\nsym3:ret\nsym4:ret\nsym5:ret\n')
        for block in ['EXCLUDE_SYMBOLS\nsym2,sym4\nSTACKSIZE 1048576\n',
                      'EXCLUDE_SYMBOLS sym2, sym4 STACKSIZE 1048576\n']:
            with self.subTest(block=block):
                (self.root/'exports.def').write_text('LIBRARY e.dll\n'+block)
                image=self.link([obj,'exports.def'],['-shared'])
                exports=self.tool(['llvm-readobj','--coff-exports',image]).stdout
                for name in ['sym1','sym3','sym5']:self.assertIn('Name: '+name+'\n',exports)
                for name in ['sym2','sym4']:self.assertNotIn('Name: '+name+'\n',exports)
                self.assertNotEqual(self.tool([self.root/'ld.lld','-m','i386pep','-shared','-e','mainCRTStartup',obj,'exports.def','-o','lld.dll'],ok=False).returncode,0)
    def test_f923_mixed_bss_and_initialized_sections_survive_strip(self):
        obj=self.obj('main','.text\n.globl mainCRTStartup\nmainCRTStartup:ret\n')
        zero=self.obj('zero','.section .foo,"b"\n.globl zz\nzz:.space 16\n')
        init=self.obj('init','.section .foo,"dw"\n.globl foo\nfoo:.long 7,7,7,7\n')
        image=self.link([obj,zero,init]);before=Image(image)
        sections=[s for s in before.sections if s[0]==b'.foo']
        self.assertEqual(len(sections),2,sections)
        loaded=next(s for s in sections if s[4]);empty=next(s for s in sections if not s[4])
        self.assertEqual(loaded[6]&0xc0,0x40);self.assertEqual(empty[6]&0xc0,0x80)
        self.assertEqual(before.data[loaded[5]:loaded[5]+16],struct.pack('<4I',7,7,7,7))
        if shutil.which('strip'):
            self.tool(['strip','out.exe']);after=Image(image)
            loaded=next(s for s in after.sections if s[0]==b'.foo' and s[4])
            self.assertEqual(after.data[loaded[5]:loaded[5]+16],struct.pack('<4I',7,7,7,7))
    def test_f924_library_selects_dll_without_changing_prior_base_or_entry(self):
        obj=self.obj('main','.text\n.globl mainCRTStartup\nmainCRTStartup:ret\n')
        before=Image(self.link([obj]))
        (self.root/'library.def').write_text('LIBRARY foo\nEXPORTS\nmainCRTStartup\n')
        image=Image(self.link([obj,'library.def']))
        self.assertTrue(image.flags&0x2000)
        self.assertEqual((image.base,image.entry),(before.base,before.entry))
        for reference in [False,True]:
            lld=Image(self.link([obj,'library.def'],lld=True,reference=reference))
            self.assertFalse(lld.flags&0x2000)
    def test_f925_long_names_follow_retained_debug_or_explicit_override(self):
        for debug in [False,True]:
            obj=self.obj('long','.text\n.globl mainCRTStartup\nmainCRTStartup:ret\n.section .data.very.long,"dw"\n.long 1\n'+('.section .debug_info,"dr"\n.byte 1\n' if debug else ''))
            for option,expected in [((),debug),(('-s',),False),(('-S',),False),
                    (('--enable-long-section-names',),True),(('--disable-long-section-names',),False),
                    (('-s','--enable-long-section-names'),True)]:
                with self.subTest(debug=debug,option=option):
                    image=Image(self.link([obj],option))
                    data=next(s for s in image.sections if s[0].startswith(b'.data'))
                    self.assertEqual(data[0],b'.data.very.long' if expected else b'.data.ve')
                    self.assertEqual(data[1].startswith(b'/'),expected)
            # LLD keeps its allocated-section truncation with either input.
            for reference in [False,True]:
                image=Image(self.link([obj],lld=True,reference=reference))
                data=next(s for s in image.sections if s[0].startswith(b'.data'))
                self.assertEqual(data[0],b'.data')
    def test_f926_assembler_code_labels_are_static_unless_discarded(self):
        obj=self.obj('labels','.text\n.globl mainCRTStartup\nmainCRTStartup:call l1\nret\n.def l1;.scl 6;.type 0;.endef\nl1:ret\n')
        symbols=self.tool(['llvm-readobj','--symbols','labels.o']).stdout
        self.assertIn('Label (0x6)',symbols)
        for flags in [(),('-x',)]:
            image=self.link([obj],flags)
            symbols=self.tool(['llvm-readobj','--symbols',image]).stdout
            self.assertEqual('Name: l1\n' in symbols,not flags,symbols)
if __name__=='__main__':unittest.main()
