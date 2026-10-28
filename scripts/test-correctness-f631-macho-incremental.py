#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Header and live-import equivalence through Mach-O incremental edits."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import macho
from script_support import load_script
BINARY=str(Path(sys.argv.pop(1)).resolve())
saved=sys.argv;sys.argv=[__file__,BINARY]
runtime=load_script('test-incremental-macho-bindings.py')
sys.argv=saved
class IncrementalCases(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='bald-f631-incremental-');self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.env=dict(os.environ,BALD_CACHE=str(self.root/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS='')
        (self.root/'provider.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /provider.dylib\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _ofunc, _odata, __tlv_bootstrap ]\n...\n')
        (self.root/'stable.s').write_text('.text\n.globl _entry\n_entry:b _helper\n.section __TEXT,__const\n.space 65536\n.subsections_via_symbols\n')
        self.run_cmd(['clang-18','-target','arm64-apple-macos11','-c','stable.s','-o','stable.o'])
    def run_cmd(self,args,fresh=False):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=dict(self.env,BALD_CACHE='0') if fresh else self.env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode,0,(args,result.stderr));self.assertNotIn('panicked at',result.stderr);return result
    def compile(self,text):
        (self.root/'edit.c').write_text(text)
        self.run_cmd(['clang-18','-target','arm64-apple-macos11','-O1','-c','edit.c','-o','edit.o'])
    def link(self,version,flags=(),fresh=False):
        output=self.root/('fresh' if fresh else 'warm')
        result=self.run_cmd([BINARY,'--no-fork','--threads=1','--stats','--incremental','-dylib','-arch','arm64','-platform_version','macos',version,version,'-install_name','/incremental.dylib',*flags,'stable.o','edit.o','provider.tbd','-o',output],fresh)
        runtime.chains.verify_signature(output.read_bytes())
        return output,result.stderr
    def test_f631_last_weak_function_or_data_becoming_strong_refreshes_header(self):
        for version in ['11','13']:
            for data in [False,True]:
                with self.subTest(version=version,data=data):
                    for path in self.root.glob('cache*'):
                        shutil.rmtree(path) if path.is_dir() else path.unlink()
                    (self.root/'warm').unlink(missing_ok=True)
                    old='__attribute__((weak)) int wdata=42; int helper(void){return wdata;}' if data else '__attribute__((weak)) int helper(void){return 42;}'
                    new=old.replace('__attribute__((weak)) ','')
                    self.compile(old)
                    flags=['-exported_symbol','_entry','-exported_symbol','_helper',*(['-exported_symbol','_wdata'] if data else [])]
                    first,_=self.link(version,flags)
                    self.assertTrue(struct.unpack_from('<I',first.read_bytes(),24)[0]&0x8000)
                    self.link(version,flags)
                    self.compile(new)
                    warm,log=self.link(version,flags)
                    cold,_=self.link(version,flags,True)
                    for output in [warm,cold]:
                        self.assertFalse(struct.unpack_from('<I',output.read_bytes(),24)[0]&0x8000)
                        self.assertEqual(runtime.execute(output,'arm64',version=='13'),42)
                    self.assertIn('weak',log)
                    self.assertEqual(macho(warm)['symbols']['_helper'][2]&0x80,0)
    def test_f631_unreferenced_transition_with_another_weak_export_still_patches(self):
        old='__attribute__((weak)) int spare=1; __attribute__((weak)) int changed=2; int helper(void){return 42;}'
        flags=['-exported_symbol','_entry','-exported_symbol','_spare','-exported_symbol','_changed']
        self.compile(old);self.link('13',flags);self.link('13',flags)
        self.compile(old.replace('__attribute__((weak)) int changed','int changed'))
        warm,log=self.link('13',flags);cold,_=self.link('13',flags,True)
        self.assertIn('patch-link:',log)
        for output in [warm,cold]:
            self.assertTrue(struct.unpack_from('<I',output.read_bytes(),24)[0]&0x8000)
            self.assertEqual(runtime.execute(output,'arm64',True),42)
    def test_f632_new_dead_references_do_not_become_undefined_nlists(self):
        additions=['int ofunc(int); int deadf(int x){return ofunc(x)+1;}','extern int odata; int *deadp=&odata;','_Thread_local int tv=3;']
        for version in ['11','13']:
            for addition in additions:
                with self.subTest(version=version,addition=addition):
                    for path in self.root.glob('cache*'):
                        shutil.rmtree(path) if path.is_dir() else path.unlink()
                    (self.root/'warm').unlink(missing_ok=True)
                    flags=['-dead_strip','-exported_symbol','_entry']
                    self.compile('int helper(void){return 42;}')
                    self.link(version,flags);self.link(version,flags)
                    self.compile('int helper(void){return 42;} '+addition)
                    warm,log=self.link(version,flags);cold,_=self.link(version,flags,True)
                    self.assertIn('patch-link:',log)
                    for output in [warm,cold]:
                        image=macho(output)
                        undefined={name for name,(kind,_,_,_) in image['symbols'].items() if kind&0xe==0}
                        self.assertFalse(undefined,undefined)
                        self.assertNotIn(('__DATA','__thread_vars'),image['sections'])
                        self.assertEqual(runtime.execute(output,'arm64',version=='13'),42)
    def test_f632_live_imports_are_preserved(self):
        self.compile('int helper(void){return 42;}')
        flags=['-dead_strip','-exported_symbol','_entry']
        self.link('13',flags);self.link('13',flags)
        self.compile('int ofunc(int); int helper(void){return ofunc(41)+1;}')
        warm,_=self.link('13',flags);cold,_=self.link('13',flags,True)
        for output in [warm,cold]:
            image=macho(output);self.assertIn('_ofunc',image['symbols'])
            pointers,_=runtime.chains.decoded_chains(output.read_bytes())
            self.assertTrue(any(value[0]=='bind' and value[1]=='_ofunc' for value in pointers.values()))
if __name__=='__main__':unittest.main()
