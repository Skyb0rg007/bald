#!/usr/bin/env python3
"""Original LTO/chroot/reproducer witnesses with executable and replay checks."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1) if len(sys.argv)>1 else 'target/release/bald').resolve()
ENV = {**os.environ, 'BALD_CACHE':'off'}
ENV.pop('LIB', None)

class LtoRepro(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bald-round2-lto-repro-')
        self.addCleanup(self.temp.cleanup)
        self.d = Path(self.temp.name)
        self.bin = self.d/'drivers'; self.bin.mkdir()
        for name in ['ld','ld.lld','lld-link','ld64.lld','wasm-ld']:
            (self.bin/name).symlink_to(BINARY)

    def run_tool(self, args, cwd=None, env=None):
        result = subprocess.run(list(map(str,args)),cwd=cwd or self.d,
                                env=env or ENV,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode,0,f'{args}\n{result.stderr}')
        return result.stdout

    def write(self, name, text):
        path=self.d/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text);return path

    def obj(self,name,source,target=None,flags=()):
        src=self.write(name+'.c',source);obj=src.with_suffix('.o')
        self.run_tool(['clang',*(['--target='+target] if target else []),'-O2','-c',*flags,src,'-o',obj])
        return obj

    def asm(self,name,source,target='x86_64'):
        src=self.write(name+'.s',source);obj=src.with_suffix('.o')
        self.run_tool(['llvm-mc','-triple='+target,'-filetype=obj',src,'-o',obj]);return obj

    def execute(self,path,value):
        r=subprocess.run([str(path)],env=ENV,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,value,r.stderr)

    def replay(self,archive,flavor,output,expected,env=None):
        extract=self.d/('extract'+str(len(list(self.d.glob('extract*')))));extract.mkdir()
        with tarfile.open(archive) as tar:tar.extractall(extract,filter='data')
        root=next(extract.iterdir())
        # A replay must use only archived files. Hide every original input tree,
        # including absolute filelist/PE paths that could otherwise mask omission.
        hidden=self.d/'.hidden';hidden.mkdir(exist_ok=True)
        moved=[]
        for path in self.d.iterdir():
            if path.name in ['cr','aux','lib','alias'] or path.suffix in ['.o','.obj','.ld']:
                destination=hidden/path.name;path.rename(destination);moved.append((path,destination))
        try:self.run_tool([self.bin/flavor,'@response.txt'],cwd=root,env=env)
        finally:
            for original,destination in reversed(moved):destination.rename(original)
        self.assertEqual((root/output).read_bytes(),expected)
        return root

    def test_F764_unselected_native_archive_preserves_GCC_IR(self):
        b=self.write('b.c','int foo(int x){return x*7;}')
        c=self.write('c.c','int bar(int x){return x+100;}')
        n=self.write('n.c','int target(int x){return x*2;}')
        self.run_tool(['gcc','-O2','-flto','-c',b,c]);self.run_tool(['gcc','-O2','-c',n])
        self.run_tool(['ar','rcs','libn.a','n.o'])
        for driver,label in [(self.bin,'candidate'),(Path('/usr/bin'),'reference')]:
            for selected in [False,True]:
                output=self.d/f'{label}-{selected}.o'
                self.run_tool(['gcc','-B'+str(driver)+'/', '-r','-O2','-flto','b.o','c.o','libn.a','-nostdlib',*(['-Wl,-u,target'] if selected else []),'-o',output])
                sections=self.run_tool(['llvm-readelf','-S',output])
                self.assertEqual('.gnu.lto_' in sections,not selected)
                symbols=self.run_tool(['nm',output]);self.assertEqual(' target' in symbols,selected)

    def test_F857_defined_real_symbol_binds_to_original_under_wrap(self):
        source='int bar(void);int __real_bar(void);int main(void){return bar()*100+__real_bar();}'
        impl='int bar(void){return 1;}int __real_bar(void){return 7;}int __wrap_bar(void){return 3;}'
        for mode in ['-flto','-flto=thin','']:
            a=self.obj('a'+str(len(mode)),source,flags=[mode] if mode else [])
            b=self.obj('b'+str(len(mode)),impl,flags=[mode] if mode else [])
            for linker,label in [(self.bin/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]:
                out=self.d/(label+str(len(mode)))
                self.run_tool(['clang','-fuse-ld='+str(linker),a,b,'-Wl,--wrap=bar','-o',out]);self.execute(out,45)

    def test_F858_nested_thin_archive_backend_outputs(self):
        a=self.obj('main','int b(int);int main(void){return b(41);}',flags=['-flto=thin'])
        self.obj('dir/t','int b(int x){return x+1;}',flags=['-flto=thin'])
        start=self.asm('start','.globl _start\n_start:call main;mov %eax,%edi;mov $60,%eax;syscall\n')
        self.run_tool(['llvm-ar','rcsT','dir/t.a','dir/t.o'])
        # Read the physical thin-member header coordinate independently. LLD's
        # ELF module identity keeps that offset and only the member's basename.
        raw=(self.d/'dir/t.a').read_bytes();self.assertEqual(raw[:8],b'!<thin>\n')
        offset=8
        while raw[offset:offset+16].strip() in [b'/',b'//',b'/SYM64/']:
            size=int(raw[offset+48:offset+58]);offset+=60+size+(size&1)
        self.assertEqual(raw[offset+58:offset+60],b'`\n')
        module=f'dir/t.a(t.o at {offset})'
        for i,option in enumerate(['--thinlto-index-only=idx','--thinlto-emit-index-files','-save-temps']):
            for linker,label in [(self.bin/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]:
                for old in (self.d/'dir').glob('t.a(*'):
                    if old.is_dir():shutil.rmtree(old)
                    else:old.unlink()
                (self.d/'idx').unlink(missing_ok=True)
                output=self.d/(label+str(i))
                self.run_tool([linker,'-e','_start',start,a,'dir/t.a',option,'-o',output])
                if i==0:
                    self.assertEqual((self.d/'idx').read_text().splitlines(),[str(a),module])
                    self.assertFalse(output.exists())
                if i<2:
                    index=self.d/(module+'.thinlto.bc')
                    self.assertTrue(index.is_file(),list((self.d/'dir').iterdir()))
                    self.assertEqual(index.read_bytes()[:2],b'BC')
                else:
                    for stage in ['0.preopt','1.promote','2.internalize','3.import','4.opt','5.precodegen']:
                        path=self.d/(module+'.'+stage+'.bc')
                        self.assertTrue(path.is_file(),path)
                        self.assertEqual(path.read_bytes()[:2],b'BC')
                self.assertFalse(any((self.d/'dir').glob('t.a(dir*')))
                if i:self.execute(output,42)

    def sysroot_fixture(self):
        start=self.asm('cr/start','.globl _start\n_start: call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        f=self.asm('cr/f','.globl f\nf: mov $42,%eax\nret\n')
        lib=self.d/'cr/sr/usr/lib';lib.mkdir(parents=True)
        self.run_tool(['ar','rcs',lib/'libf.a',f]);return lib

    def test_F818_relative_sysroot_under_chroot(self):
        lib=self.sysroot_fixture()
        for i,entry in enumerate(['=/usr/lib/libf.a','$SYSROOT/usr/lib/libf.a','/usr/lib/libf.a']):
            (lib/'libgrp.so').write_text('GROUP ( '+entry+' )\n')
            for linker,label in ([(self.bin/'ld.lld','candidate')] if i == 1 else [(self.bin/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]):
                self.run_tool([linker,'--chroot','.','--sysroot','sr','start.o','-L=/usr/lib','-lgrp','-o',label+str(i)],cwd=self.d/'cr')
                self.execute(self.d/'cr'/(label+str(i)),42)

    def test_F820_generated_full_and_thin_objects_use_host_namespace(self):
        self.asm('cr/start','.globl _start\n_start: call main\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for mode in ['-flto','-flto=thin']:
            obj=self.obj('cr/main','int main(void){return 42;}',flags=[mode])
            for linker,label in [(self.bin/'ld.lld','candidate'),(reference_lld('ld.lld'),'reference')]:
                self.run_tool([linker,'--chroot','.','start.o','main.o','-o',label],cwd=obj.parent)
                self.execute(obj.parent/label,42)

    def test_F819_sysroot_search_paths_and_lexical_script_paths_replay(self):
        lib=self.sysroot_fixture();(lib/'libgrp.so').write_text('GROUP ( =/usr/lib/libf.a )\n')
        for i,flags in enumerate([['--sysroot=sr','-L=/usr/lib'],['--sysroot','sr','-L','=/usr/lib'],['--sysroot='+str(self.d/'cr/sr'),'-L$SYSROOT/usr/lib']]):
            output='original'+str(i)
            self.run_tool([self.bin/'ld.lld','start.o',*flags,'-lgrp','--reproduce='+str(self.d/f'r{i}.tar'),'-o',output],cwd=self.d/'cr')
            self.replay(self.d/f'r{i}.tar','ld.lld',output,(self.d/'cr'/output).read_bytes())
        # A script's absolute spelling must survive a symlinked parent directory.
        (self.d/'alias').symlink_to(self.d/'cr',target_is_directory=True)
        script=self.write('lexical.ld','INPUT ( '+str(self.d/'alias/f.o')+' )\n')
        self.run_tool([self.bin/'ld.lld',self.d/'cr/start.o',script,'--reproduce=lexical.tar','-o','lexical'])
        self.replay(self.d/'lexical.tar','ld.lld','lexical',(self.d/'lexical').read_bytes())

    def test_F819_wasm_output_name_is_replayed_verbatim(self):
        obj=self.obj('wasm','int f(void){return 42;}','wasm32')
        self.run_tool([self.bin/'wasm-ld','--no-entry','--export-all',obj,'-o','out.custom','--reproduce=wasm.tar'])
        self.replay(self.d/'wasm.tar','wasm-ld','out.custom',(self.d/'out.custom').read_bytes())

    def test_F819_macho_filelists_expand_paths(self):
        obj=self.obj('macho','int f(void){return 42;}','arm64-apple-macos13')
        filelist=self.write('aux/files.txt',str(obj)+'\n')
        self.run_tool([self.bin/'ld64.lld','-arch','arm64','-platform_version','macos','13.0','13.0','-dylib','-install_name','@rpath/a.dylib','-filelist',filelist,'-o','a.dylib','--reproduce=macho.tar'])
        self.replay(self.d/'macho.tar','ld64.lld','a.dylib',(self.d/'a.dylib').read_bytes())

    def test_F819_PE_order_natvis_manifest_and_LIB_paths_replay(self):
        obj=self.obj('pe','int f(void);int mainCRTStartup(void){return f();}','x86_64-windows-msvc')
        f=self.obj('lib/f','int f(void){return 42;}','x86_64-windows-msvc')
        self.run_tool(['llvm-ar','rcs',self.d/'lib/f.lib',f])
        order=self.write('aux/order.txt','mainCRTStartup\nf\n')
        natvis=self.write('aux/f.natvis','<?xml version="1.0"?><AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010"/>')
        manifest=self.write('aux/extra.manifest','<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><description>round2</description></assembly>')
        env={**ENV,'LIB':str(f.parent)}
        self.run_tool([self.bin/'lld-link',obj,'f.lib','/entry:mainCRTStartup','/subsystem:console','/brepro','/debug','/pdbaltpath:stable.pdb','/order:@'+str(order),'/natvis:'+str(natvis),'/manifest:embed','/manifestinput:'+str(manifest),'/out:pe.exe','/reproduce:pe.tar'],env=env)
        root=self.replay(self.d/'pe.tar','lld-link','pe.exe',(self.d/'pe.exe').read_bytes())
        self.assertIn(b'round2',(root/'pe.exe').read_bytes())
        with tarfile.open(self.d/'pe.tar') as tar:
            names=tar.getnames();self.assertTrue(any(n.endswith('f.natvis') for n in names));self.assertTrue(any(n.endswith('extra.manifest') for n in names))

    def test_F819_LTO_profile_paths_relocate(self):
        obj=self.obj('profile','int main(void){return 42;}',flags=['-flto','-gline-tables-only'])
        profile=self.write('aux/sample.prof','main:100:10\n 1: 10\n')
        for i,prefix in enumerate(['--lto-sample-profile=','--plugin-opt=sample-profile=']):
            output='profile'+str(i)
            self.run_tool([self.bin/'ld.lld','-e','main',obj,prefix+str(profile),'--reproduce='+output+'.tar','-o',output])
            self.replay(self.d/(output+'.tar'),'ld.lld',output,(self.d/output).read_bytes())

if __name__=='__main__':unittest.main()
