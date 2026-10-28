#!/usr/bin/env python3
"""Mach-O re-export, indirect-symbol, loader and partial-option regressions."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

BINARY=Path(sys.argv.pop(1)).resolve()
class Bindings(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-macho-binding-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.arch='x86_64'
        self.serial=0
    def tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,text=True,
            timeout=60,env=dict(os.environ,BALD_CACHE='0'))
        if ok:self.assertEqual(r.returncode,0,r.stderr)
        return r
    def obj(self,name,source):
        (self.root/(name+'.s')).write_text(source)
        self.tool(['clang','-target',self.arch+'-apple-macos13','-c',name+'.s','-o',name+'.o'])
        return name+'.o'
    def link(self,objects,flags=(),output=None,ok=True):
        self.serial+=1
        output=output or f'out{self.serial}'
        r=self.tool([BINARY,'--no-fork','--threads=1','-arch',self.arch,
            '-platform_version','macos','13','13',*flags,*objects,'-o',output],ok)
        return output,r
    def dylib_pair(self):
        bar=self.obj('bar','.text\n.globl _bar\n_bar:ret\n')
        self.link([bar],['-dylib','-install_name','libbar.dylib'],output='libbar.dylib')
        foo=self.obj('foo','.text\n.globl _foo\n_foo:ret\n')
        self.link([foo],['-dylib','-install_name','libfoo.dylib','-reexport_library','libbar.dylib'],output='libfoo.dylib')
    def test_f1005_relative_reexport_is_opened_from_cwd(self):
        for arch in ['arm64','x86_64']:
            self.arch=arch
            self.dylib_pair()
            m=self.obj('m','.data\n.globl _p\n_p:.quad _bar\n')
            self.link([m,'libfoo.dylib'],['-dylib'])
    def test_f1006_missing_dylib_override_falls_back_with_warning(self):
        self.dylib_pair()
        m=self.obj('m','.data\n.globl _p\n_p:.quad _bar\n')
        _,r=self.link([m,'libfoo.dylib'],['-dylib','-dylib_file','libbar.dylib:missing.dylib'])
        self.assertIn('ignoring -dylib_file',r.stderr)
    def test_f1007_flat_self_bound_slots_name_the_export(self):
        obj=self.obj('self','.text\n.globl _foo,_bar\n_foo:ret\n_bar:call _foo\nmovq _foo@GOTPCREL(%rip),%rax\nret\n')
        image,_=self.link([obj],['-dylib','-flat_namespace','-undefined','dynamic_lookup'])
        indirect=self.tool(['llvm-objdump','--macho','--indirect-symbols',image]).stdout
        self.assertGreaterEqual(indirect.count('_foo'),2,indirect)
    def test_f1008_partial_options_and_missing_exact_exports_are_errors(self):
        obj=self.obj('partial','.text\n.globl _a,_b\n_a:ret\n_b:ret\n.subsections_via_symbols\n')
        (self.root/'data').write_bytes(b'payload')
        (self.root/'order').write_text('_b\n_a\n')
        for option in [['-alias','_a','_alias'],['-sectcreate','__X','__y','data'],
                       ['-order_file','order'],['-rename_section','__TEXT','__text','__TEXT','__foo'],
                       ['-rename_segment','__TEXT','__OTHER'],['-exported_symbol','_missing']]:
            with self.subTest(option=option):
                _,r=self.link([obj],['-r',*option],ok=False)
                self.assertNotEqual(r.returncode,0,r.stderr)
        self.link([obj],['-r','-exported_symbol','_a'])
    def test_f1009_bundle_can_be_the_bundle_loader(self):
        host=self.obj('host','.text\n.globl _bar\n_bar:ret\n')
        self.link([host],['-bundle'],output='host.bundle')
        client=self.obj('client','.data\n.globl _p\n_p:.quad _bar\n')
        self.link([client],['-bundle','-bundle_loader','host.bundle'])
    def test_f1010_common_boundary_keeps_zero_fill_type(self):
        obj=self.obj('common','.comm _mycommon,4000000,4\n.data\n.globl _p\n_p:.quad section$start$__DATA$__common\n')
        image,_=self.link([obj],['-dylib'])
        data=(self.root/image).read_bytes()
        at=32;found=False
        for _ in range(struct.unpack_from('<I',data,16)[0]):
            cmd,size=struct.unpack_from('<II',data,at)
            if cmd==0x19:
                for i in range(struct.unpack_from('<I',data,at+64)[0]):
                    s=at+72+i*80
                    if data[s:s+16].rstrip(b'\0')==b'__common':
                        self.assertEqual(struct.unpack_from('<I',data,s+64)[0]&255,1)
                        self.assertEqual(struct.unpack_from('<I',data,s+48)[0],0)
                        found=True
            at+=size
        self.assertTrue(found)
        self.assertLess(len(data),100000)
    def test_f1011_upward_library_reaches_existing_implementation(self):
        bar=self.obj('bar','.text\n.globl _bar\n_bar:ret\n')
        self.link([bar],['-dylib','-install_name','libbar.dylib'],output='libbar.dylib')
        m=self.obj('m','.data\n.globl _p\n_p:.quad _bar\n')
        for flags in [['-upward_library','libbar.dylib'],['-upward-lbar','-L.']]:
            image,r=self.link([m],['-dylib',*flags])
            self.assertNotIn('ignored',r.stderr)
            data=(self.root/image).read_bytes();at=32;commands=[]
            for _ in range(struct.unpack_from('<I',data,16)[0]):
                cmd,size=struct.unpack_from('<II',data,at);commands.append(cmd);at+=size
            self.assertIn(0x80000023,commands)
if __name__=='__main__':unittest.main()
