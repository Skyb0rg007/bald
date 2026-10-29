#!/usr/bin/env python3
"""Pinned native Mach-O output and option regressions for F578–F605."""
import os
from pathlib import Path
import struct
import shutil
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import macho
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()

class MachoCases(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-f578-macho-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root/'ld64.lld').symlink_to(BINARY)
        (self.root/'libSystem.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos, arm64-maccatalyst, x86_64-maccatalyst ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ arm64-macos, x86_64-macos, arm64-maccatalyst, x86_64-maccatalyst ]\n    symbols: [ dyld_stub_binder, __tlv_bootstrap ]\n...\n')
        self.env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')
    def run_cmd(self, args, success=True):
        result = subprocess.run(list(map(str,args)), cwd=self.root, env=self.env, capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode == 0, success, (args,result.stderr))
        self.assertNotIn('panicked at',result.stderr)
        return result
    def obj(self, text, arch='arm64', name='a', debug=False):
        path=self.root/(name+'.c');path.write_text(text)
        self.run_cmd(['clang-18','-target',arch+'-apple-macos13','-O1',*(['-g'] if debug else []),'-c',path,'-o',path.with_suffix('.o')])
        return path.with_suffix('.o')
    def link(self, objects, flags=(), reference=False, success=True, arch='arm64', platform=('macos','13','13')):
        output=self.root/('ref' if reference else 'out')
        self.run_cmd([reference_lld('ld64.lld') if reference else self.root/'ld64.lld','-arch',arch,'-platform_version',*platform,'-no_uuid','-L.', '-lSystem',*objects,*flags,'-o',output],success)
        return output
    def test_ordinary_strong_exports_are_preserved(self):
        obj=self.obj('int public_data=7; int public_fn(void){return public_data;}')
        for reference in [False,True]:
            output=self.link([obj],['-dylib'],reference)
            exports=self.run_cmd(['llvm-objdump','--macho','--exports-trie',output]).stdout
            self.assertIn('_public_fn',exports); self.assertIn('_public_data',exports)
    def test_f581_no_header_symbol_can_name_an_absent_text_section(self):
        data=self.obj('int dd=5; int *pd=&dd;')
        for flags in [('-dylib','-dead_strip'),('-bundle','-dead_strip','-no_exported_symbols')]:
            for reference in [False,True]:
                image=self.link([data],flags,reference)
                self.run_cmd(['llvm-readobj','--symbols',image])
                parsed=macho(image)
                self.assertNotIn(('__TEXT','__text'),parsed['sections'])
                for name in ['__mh_dylib_header','__mh_bundle_header']:
                    if name in parsed['symbols']:
                        kind,section,_,_=parsed['symbols'][name]
                        self.assertEqual((kind&0xe,section),(2,0))
    def test_f599_bundle_loader_requires_bundle_output(self):
        obj=self.obj('int main(void){return 0;}')
        loader=self.root/'loader'
        shutil.copyfile(self.link([obj],['-export_dynamic'],reference=True),loader)
        for flags in [('-dylib',),('-execute',)]:
            for reference in [False,True]:
                self.link([obj],[*flags,'-bundle_loader',loader],reference,False)
        for reference in [False,True]:
            self.link([obj],['-bundle','-bundle_loader',loader],reference)
    def test_f600_foreign_joined_prefixes_are_errors(self):
        obj=self.obj('int x;')
        for option in ['-fooo','-fatal_warningsx','-R/opt/x','-Pfoo','-force_symbols_weak_list']:
            for reference in [False,True]:
                self.link([obj],['-dylib',option],reference,False)
        for reference in [False,True]:
            self.link([obj],['-dylib','-yfoo'],reference)
        (self.root/'weak.txt').write_text('_x\n')
        for option in ['-force_symbols_weak_list','-force_symbols_not_weak_list']:
            for reference in [False,True]:
                self.link([obj],['-dylib',option,'weak.txt'],reference)
    def test_f605_final_output_and_dylinker_install_alias(self):
        obj=self.obj('int x;')
        for flags,expected in [(['-final_output','/f/g'],'/f/g'),(['-dylinker_install_name','/d'],'/d'),(['-final_output','/f/g','-install_name','/explicit'],'/explicit'),(['-install_name','/explicit','-final_output','/f/g'],'/explicit')]:
            for reference in [False,True]:
                image=macho(self.link([obj],['-dylib',*flags],reference))
                command=next(data for kind,data in image['commands'] if kind==0xd)
                offset=struct.unpack_from('<I',command,8)[0]
                self.assertEqual(command[offset:].split(b'\0',1)[0].decode(),expected)
    def test_f579_dependency_info_records_library_and_framework_search_misses(self):
        obj=self.obj('int main(void){return 0;}')
        (self.root/'missing').mkdir();(self.root/'real').mkdir()
        stub=(self.root/'libSystem.tbd').read_text().replace('/usr/lib/libSystem.B.dylib','/usr/lib/libf.dylib')
        (self.root/'real/libf.tbd').write_text(stub)
        framework=self.root/'real/Good.framework';framework.mkdir()
        (framework/'Good.tbd').write_text(stub.replace('libf.dylib','Good.framework/Good'))
        for reference in [False,True]:
            self.link([obj],['-Lmissing','-Lreal','-lf','-Fmissing','-Freal','-framework','Good','-dependency_info','dep'],reference)
            data=(self.root/'dep').read_bytes();at=0;records=[]
            while at<len(data):
                opcode=data[at];end=data.index(0,at+1)
                records.append((opcode,data[at+1:end].decode()));at=end+1
            misses=[path for kind,path in records if kind==0x11]
            self.assertIn('missing/libf.tbd',misses)
            self.assertIn('missing/Good.framework/Good.tbd',misses)
            self.assertTrue(any(kind==0x10 for kind,_ in records))
            self.assertTrue(any(kind==0x40 for kind,_ in records))
    def test_f601_unused_dead_strippable_library_drops_unless_needed(self):
        provider=self.obj('int provided(void){return 7;}','arm64','provider')
        library=self.root/'libdead.dylib'
        shutil.copyfile(self.link([provider],['-dylib','-install_name','/usr/lib/libdead.dylib','-mark_dead_strippable_dylib'],True),library)
        for used,needed in [(False,False),(True,False),(False,True)]:
            main=self.obj('int provided(void); int main(void){return '+('provided()' if used else '0')+';}','arm64','main')
            for reference in [False,True]:
                output=self.link([main,*([] if needed else [library])],['-needed_library',library] if needed else [],reference)
                image=macho(output)
                loads=[]
                for kind,command in image['commands']:
                    if kind in [0xc,0x80000018,0x8000001f,0x80000023]:
                        offset=struct.unpack_from('<I',command,8)[0]
                        loads.append(command[offset:].split(b'\0',1)[0].decode())
                self.assertEqual('/usr/lib/libdead.dylib' in loads,used or needed)
    def test_f603_folded_functions_have_no_duplicate_debug_map_by_default(self):
        obj=self.obj('__attribute__((noinline)) int f1(int x){return x*3+1;} __attribute__((noinline)) int f2(int x){return x*3+1;} static int f3(int x){return x*3+1;} int(*p3)(int)=f3; int main(int x){return f1(x)+f2(x+1)+p3(x+2);}',debug=True)
        for keep in [False,True]:
            for reference in [False,True]:
                image=self.link([obj],['--icf=all',*(['--keep-icf-stabs'] if keep else [])],reference)
                symbols=macho(image)['symbols']
                self.assertEqual(symbols['_f1'][3],symbols['_f2'][3])
                self.assertEqual(symbols['_f1'][3],symbols['_f3'][3])
                functions=[name for name in self.stabs(image) if name in ['_f1','_f2','_f3']]
                self.assertEqual(len(functions),3 if keep else 1,functions)
    def test_f582_zippered_platforms_keep_both_versions_and_accept_both_inputs(self):
        macos=self.obj('int macos_symbol;')
        source=self.root/'catalyst.c';source.write_text('int catalyst_symbol;')
        catalyst=source.with_suffix('.o')
        self.run_cmd(['clang-18','-target','arm64-apple-ios14-macabi','-c',source,'-o',catalyst])
        for reverse in [False,True]:
            versions=[['-platform_version','macos','11','12'],['-platform_version','mac-catalyst','14','15']]
            if reverse:versions.reverse()
            for mode in ['-dylib','-bundle']:
                for reference in [False,True]:
                    output=self.link([macos],[mode,*sum(versions,[])],reference)
                    commands=[struct.unpack_from('<III',data,8) for kind,data in macho(output)['commands'] if kind==0x32]
                    self.assertEqual(commands,[(1,11<<16,12<<16),(6,14<<16,15<<16)])
            # The requested compatibility policy accepts either platform.
            # Pinned LLD23 currently checks native object platforms against macOS only.
            self.link([macos,catalyst],['-dylib',*sum(versions,[])])
        for reference in [False,True]:
            self.link([macos],['-dylib','-platform_version','ios','16','16'],reference,success=False)
            self.link([macos],['-execute','-platform_version','mac-catalyst','14','15'],reference,success=False)
            output=self.link([macos],['-dylib','-platform_version','macos','11','12','-platform_version','macos','12','13'],reference)
            commands=[struct.unpack_from('<III',data,8) for kind,data in macho(output)['commands'] if kind==0x32]
            self.assertEqual(commands,[(1,12<<16,13<<16)])
    def test_f585_device_encryption_ranges_and_last_option_win(self):
        original=self.obj('int main(void){return 0;}')
        object_bytes=original.read_bytes()
        platforms=[('ios',2,'16','arm64-ios',True),('tvos',3,'16','arm64-tvos',True),('watchos',4,'9','arm64-watchos',True),('xros',11,'1','arm64-xros',True),('ios-simulator',7,'16','arm64-ios-simulator',False),('macos',1,'13','arm64-macos',False)]
        for platform,identifier,minimum,target,default in platforms:
            raw=bytearray(object_bytes);at=32
            for _ in range(struct.unpack_from('<I',raw,16)[0]):
                command,size=struct.unpack_from('<II',raw,at)
                if command==0x32:struct.pack_into('<III',raw,at+8,identifier,int(minimum)<<16,int(minimum)<<16)
                at+=size
            original.write_bytes(raw)
            (self.root/'libSystem.tbd').write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {target} ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ {target} ]\n    symbols: [ dyld_stub_binder ]\n...\n')
            for mode in [[],['-dylib']]:
                for options,present in [([],default),(['-no_encryption'],False),(['-no_encryption','-encryptable'],True),(['-encryptable','-no_encryption'],False)]:
                    for reference in [False,True]:
                        output=self.link([original],[*mode,*options],reference,platform=(platform,minimum,minimum))
                        image=macho(output)
                        commands=[data for kind,data in image['commands'] if kind==0x2c]
                        self.assertEqual(len(commands),int(present),(platform,mode,options))
                        text=image['sections'][('__TEXT','__text')]
                        self.assertEqual(text[3][:8],bytes.fromhex('00008052c0035fd6'))
                        if present:
                            cryptoff,cryptsize,cryptid,pad=struct.unpack_from('<IIII',commands[0],8)
                            segment=next(data for kind,data in image['commands'] if kind==0x19 and data[8:24].split(b'\0',1)[0]==b'__TEXT')
                            base,_,fileoff,filesize=struct.unpack_from('<QQQQ',segment,24)
                            self.assertEqual(cryptoff,16384)
                            self.assertEqual(cryptoff+cryptsize,fileoff+filesize)
                            self.assertEqual(cryptsize%16384,0)
                            self.assertEqual((cryptid,pad),(0,0))
                            self.assertGreaterEqual(text[0]-base,cryptoff)
    def test_f584_created_pieces_append_to_one_output_section(self):
        source=self.root/'created.s'
        source.write_text('.text\n.globl _entry\n_entry:ret\n.data\n.globl _d\n_d:.byte 1,2,3,4\n.zerofill __DATA,__bss,_z,4,2\n.section __TEXT,__info_plist\n.asciz "obj"\n')
        obj=source.with_suffix('.o');self.run_cmd(['clang-18','-target','arm64-apple-macos13','-c',source,'-o',obj])
        (self.root/'eight').write_bytes(b'ABCDEFGH');(self.root/'two').write_bytes(b'xy')
        cases=[(['-sectcreate','__TEXT','__info_plist','eight'],('__TEXT','__info_plist'),b'obj\0ABCDEFGH'),(['-sectcreate','__TEXT','__info_plist','eight','-sectcreate','__TEXT','__info_plist','two'],('__TEXT','__info_plist'),b'obj\0ABCDEFGHxy'),(['-sectcreate','__DATA','__data','eight'],('__DATA','__data'),bytes([1,2,3,4])+b'ABCDEFGH'),(['-add_empty_section','__TEXT','__info_plist'],('__TEXT','__info_plist'),b'obj\0')]
        for flags,key,expected in cases:
            for reference in [False,True]:
                output=self.link([obj],['-dylib',*flags],reference)
                image=macho(output)
                names=[]
                for kind,command in image['commands']:
                    if kind==0x19:
                        for i in range(struct.unpack_from('<I',command,64)[0]):
                            at=72+80*i
                            names.append(tuple(command[at+n:at+n+16].split(b'\0',1)[0].decode() for n in [16,0]))
                self.assertEqual(names.count(key),1)
                self.assertEqual(image['sections'][key][3],expected)
            # Fixed byte pieces remain exact even when ordinary atoms reserve space.
            output=self.link([obj],['-dylib','--incremental',*flags])
            self.assertEqual(macho(output)['sections'][key][3],expected)
        for reference in [False,True]:
            output=self.link([obj],['-dylib','-sectcreate','__DATA','__bss','eight'],reference)
            image=macho(output)
            self.assertEqual(image['sections'][('__DATA','__bss')][1:3],(12,1))
            self.run_cmd(['llvm-readobj','--file-headers',output])
        common=self.root/'common.s';common.write_text('.comm _common,4,2\n')
        common_obj=common.with_suffix('.o')
        self.run_cmd(['clang-18','-target','arm64-apple-macos13','-c',common,'-o',common_obj])
        for reference in [False,True]:
            output=self.link([common_obj],['-dylib','-sectcreate','__DATA','__common','eight'],reference)
            image=macho(output);self.assertEqual(image['sections'][('__DATA','__common')][1:3],(12,1))
        flags=sum([['-sectcreate','__DATA',f'__piece{i}','two'] for i in range(16)],[])+['-sectcreate','__DATA','__piece0','eight']
        for reference in [False,True]:
            output=self.link([obj],['-dylib',*flags],reference)
            image=macho(output)
            self.assertEqual(image['sections'][('__DATA','__piece0')][3],b'xyABCDEFGH')
            for i in range(1,16):self.assertEqual(image['sections'][('__DATA',f'__piece{i}')][3],b'xy')
    def test_f578_x86_dynamic_executable_sets_lib64(self):
        obj=self.obj('int main(void){return 0;}','x86_64')
        for flags,expected in [([],0x80000003),(['-no_pie'],0x80000003),(['-dylib'],3),(['-platform_version','macos','10.4','10.4'],3)]:
            for reference in [False,True]:
                image=self.link([obj],flags,reference,arch='x86_64')
                self.assertEqual(struct.unpack_from('<I',image.read_bytes(),8)[0],expected)
    def test_f580_export_list_unhides_auto_hidden_but_not_private_weak(self):
        assembly=self.root/'weak.s'
        assembly.write_text('.text\n.globl _x\n.weak_def_can_be_hidden _x\n_x: ret\n.globl _private\n.private_extern _private\n.weak_definition _private\n_private: ret\n')
        obj=assembly.with_suffix('.o')
        self.run_cmd(['clang-18','-target','arm64-apple-macos13','-c',assembly,'-o',obj])
        for reference in [False,True]:
            hidden=self.link([obj],['-dylib'],reference)
            exports=self.run_cmd(['llvm-objdump','--macho','--exports-trie',hidden]).stdout
            self.assertNotIn('_x',exports)
            exposed=self.link([obj],['-dylib','-exported_symbol','_x','-exported_symbol','_private'],reference)
            exports=self.run_cmd(['llvm-objdump','--macho','--exports-trie',exposed]).stdout
            self.assertIn('_x',exports);self.assertNotIn('_private',exports)
            self.assertTrue(struct.unpack_from('<I',exposed.read_bytes(),24)[0]&0x8000)
    def test_f583_tlv_offsets_obey_maximum_template_alignment(self):
        for arch in ['arm64','x86_64']:
            obj=self.obj('_Thread_local int ti=5; _Thread_local long double tb __attribute__((aligned(32))); void *p(void){return &tb;} int *q(void){return &ti;}',arch)
            for reference in [False,True]:
                image=macho(self.link([obj],['-dylib'],reference,arch=arch))
                for kind,command in image['commands']:
                    if kind==0x19:
                        for i in range(struct.unpack_from('<I',command,64)[0]):
                            at=72+80*i
                            if struct.unpack_from('<I',command,at+64)[0]&0xff in [0x11,0x12]:
                                self.assertGreaterEqual(struct.unpack_from('<I',command,at+52)[0],5)
                variables=image['sections'][('__DATA','__thread_vars')]
                template=image['sections'][('__DATA','__thread_data')][0]
                zero=image['sections'][('__DATA','__thread_bss')][0]
                self.assertEqual((zero-template)%32,0)
                for name,alignment in [('_ti',4),('_tb',32)]:
                    start=image['symbols'][name][3]-variables[0]
                    offset=struct.unpack_from('<Q',variables[3],start+16)[0]
                    self.assertEqual(offset%alignment,0)
    def test_f604_explicit_arch_does_not_upgrade_with_one_special_object(self):
        for arch,special,expected in [('arm64','arm64e',0),('x86_64','x86_64h',0x80000003)]:
            ordinary=self.obj('int global; void *ptr=&global; int main(void){return global;}',arch,'main')
            extra=self.obj('int extra(void){return 1;}',special,'extra')
            for reference in [False,True]:
                output=self.link([ordinary,extra],reference=reference,arch=arch)
                self.assertEqual(struct.unpack_from('<I',output.read_bytes(),8)[0],expected)
        for arch in ['i386','armv7','arm64_32','foo']:
            for reference in [False,True]:
                self.link([ordinary],reference=reference,arch=arch,success=False)
        for reference in [False,True]:
            self.run_cmd([reference_lld('ld64.lld') if reference else self.root/'ld64.lld','-dylib',ordinary,'-o','noarch'],False)
    @staticmethod
    def stabs(path):
        data=path.read_bytes();at=32;result=[]
        for _ in range(struct.unpack_from('<I',data,16)[0]):
            kind,size=struct.unpack_from('<II',data,at)
            if kind==2:
                syms,count,strings=struct.unpack_from('<III',data,at+8)
                for i in range(count):
                    name,kind,_,_,_=struct.unpack_from('<IBBHQ',data,syms+16*i)
                    if kind in [0x24,0x26]:result.append(data[strings+name:].split(b'\0',1)[0].decode())
            at+=size
        return result
    def test_f597_local_list_overrides_x_and_drops_matching_stabs(self):
        obj=self.obj('static int s=3; static __attribute__((noinline)) int sfn(int x){return x+s;} int main(int x){return sfn(x);}',debug=True)
        (self.root/'locals.txt').write_text('_s\n_sfn\n')
        for reference in [False,True]:
            kept=self.link([obj],['-x','-non_global_symbols_no_strip_list','locals.txt'],reference)
            self.assertIn('_sfn',macho(kept)['symbols'])
            self.assertIn('_sfn',self.stabs(kept))
            dropped=self.link([obj],['-non_global_symbols_strip_list','locals.txt'],reference)
            self.assertNotIn('_sfn',macho(dropped)['symbols'])
            self.assertNotIn('_sfn',self.stabs(dropped))
            dropped=self.link([obj],['-non_global_symbols_no_strip_list','locals.txt','-x'],reference)
            self.assertNotIn('_sfn',macho(dropped)['symbols'])
    def test_f596_input_and_synthetic_rename_order(self):
        obj=self.obj('extern int ext; int *const cp=&ext; int d=7; int main(void){return *cp+d;}')
        cases=[(['-rename_segment','__DATA','__MYD'],('__MYD','__data'),('__DATA_CONST','__const'),('__DATA_CONST','__got')),
               (['-rename_segment','__DATA_CONST','__RO'],('__DATA','__data'),('__RO','__const'),('__RO','__got')),
               (['-rename_section','__DATA','__const','__DATA','__cx'],('__DATA','__data'),('__DATA','__cx'),('__DATA_CONST','__got')),
               (['-rename_segment','__DATA','__MYD','-rename_segment','__DATA_CONST','__RO'],('__MYD','__data'),('__RO','__const'),('__RO','__got'))]
        for flags,*expected in cases:
            for reference in [False,True]:
                image=macho(self.link([obj],['-undefined','dynamic_lookup',*flags],reference))
                for names in expected:self.assertIn(names,image['sections'])
                bindings=self.run_cmd(['llvm-objdump','--macho','--chained-fixups',self.root/('ref' if reference else 'out')]).stdout
                self.assertIn('_ext',bindings)
        for flags in [['-rename_section','__DATA','__data','__DATA_CONST','__got']]:
            for reference in [False,True]:self.link([obj],['-undefined','dynamic_lookup',*flags],reference,False)
    def test_f596_renamed_pieces_merge_and_relocations_follow(self):
        source=self.root/'rename.s';source.write_text('.text\n.globl _main\n_main: ret\n.data\n.globl _dd\n_dd: .long 8\n.section __DATA,__mydata\n.globl _md\n_md: .long 7\n.section CUSTOM,__custom\n.globl _custom\n_custom: .long 9\n.section __DATA,__ptr\n.globl _pointer\n_pointer: .quad _md\n.section __TEXT,__cstring,cstring_literals\n.globl _string\n_string: .asciz "rename"\n')
        obj=source.with_suffix('.o');self.run_cmd(['clang-18','-target','arm64-apple-macos13','-c',source,'-o',obj])
        for reference in [False,True]:
            image=macho(self.link([obj],['-no_fixup_chains','-rename_section','__DATA','__mydata','__DATA','__data','-rename_segment','CUSTOM','__DATA','-rename_section','__TEXT','__cstring','__DATA','__cs'],reference))
            section=image['sections'][('__DATA','__data')]
            self.assertEqual(section[1],8)
            for name,value in [('_dd',8),('_md',7)]:
                offset=image['symbols'][name][3]-section[0]
                self.assertEqual(struct.unpack_from('<I',section[3],offset)[0],value)
            self.assertEqual(image['sections'][('__DATA','__custom')][3],struct.pack('<I',9))
            pointer=image['sections'][('__DATA','__ptr')]
            self.assertEqual(struct.unpack_from('<Q',pointer[3])[0]&((1<<36)-1),image['symbols']['_md'][3]&((1<<36)-1))
            self.assertEqual(image['sections'][('__DATA','__cs')][3],b'rename\0')
            self.assertNotIn(('__DATA','__mydata'),image['sections'])
            self.assertNotIn(('CUSTOM','__data'),image['sections'])
        # F596 explicitly permits retaining the header-segment rename refusal.
        self.link([obj],['-rename_segment','__TEXT','MOVED'],False,False)
        (self.root/'extra').write_bytes(b'END!')
        output=self.link([obj],['--incremental','-rename_section','__DATA','__mydata','__DATA','__data','-sectcreate','__DATA','__mydata','extra','-no_fixup_chains'])
        image=macho(output);self.assertEqual(image['sections'][('__DATA','__data')][3],struct.pack('<II',8,7)+b'END!')
    def test_f602_default_and_explicit_cstring_namespaces(self):
        source=self.root/'literals.s'
        source.write_text('.section __TEXT,__cstring,cstring_literals\n.globl _plain\n_plain: .asciz "same"\n.section __TEXT,__objc_classname,cstring_literals\n.globl _class\n_class: .asciz "same"\n.section __TEXT,__objc_methtype,cstring_literals\n.globl _type\n_type: .asciz "same"\n.subsections_via_symbols\n')
        obj=source.with_suffix('.o');self.run_cmd(['clang-18','-target','arm64-apple-macos13','-c',source,'-o',obj])
        for flags,separate in [([],False),(['--no-separate-cstring-literal-sections'],False),(['--separate-cstring-literal-sections'],True),(['--separate-cstring-literal-sections','--no-separate-cstring-literal-sections'],False)]:
            for reference in [False,True]:
                image=macho(self.link([obj],['-dylib',*flags],reference))
                addresses={image['symbols'][name][3] for name in ['_plain','_class','_type']}
                self.assertEqual(len(addresses),3 if separate else 1)
                self.assertEqual(image['sections'][('__TEXT','__cstring')][3],b'same\0')
                for name in ['__objc_classname','__objc_methtype']:
                    self.assertEqual(('__TEXT',name) in image['sections'],separate)
    def test_f602_compatible_options_and_effective_lto_override(self):
        obj=self.obj('int root(void){return 42;}')
        for flags in [['--icf=safe_thunks'],['--disable_verify','--cs-profile-generate','--pgo-warn-mismatch','--no-pgo-warn-mismatch','--warn-thin-archive-missing-members'],['-lto_library','/missing/compatibility/libLTO']]:
            for reference in [False,True]:
                output=self.link([obj],['-dylib',*flags],reference)
                self.assertIn('_root',macho(output)['symbols'])
        source=self.root/'lto.c';source.write_text('int root(void){return 42;}')
        bitcode=source.with_suffix('.bc')
        self.run_cmd(['clang-18','-target','arm64-apple-macos13','-O1','-flto','-c',source,'-o',bitcode])
        for reference in [False,True]:
            self.assertIn('_root',macho(self.link([bitcode],['-dylib','-lto_library','/missing/compatibility/libLTO'],reference))['symbols'])
        library=Path('/usr/lib/llvm-18/lib/libLTO.so.18.1')
        self.assertTrue(library.is_file())
        for flags in [['--lto-library',library],['--lto-library='+str(library)]]:
            output=self.link([bitcode],['-dylib',*flags])
            self.assertEqual(output.read_bytes()[:4],b'\xcf\xfa\xed\xfe')
            self.assertIn('_root',macho(output)['symbols'])
        result=self.run_cmd([self.root/'ld64.lld','-arch','arm64','-platform_version','macos','13','13','-dylib',bitcode,'--lto-library=/missing/effective/libLTO','-o',self.root/'bad'],False)
        self.assertIn('/missing/effective/libLTO',result.stderr)
        self.assertNotIn('Coff',result.stderr)
    def test_f602_boolean_joined_spellings_keep_driver_validation(self):
        obj=self.obj('int root(void){return 42;}')
        rejected=['--no-separate-cstring-literal-sections','--separate-cstring-literal-sections',
                  '--warn-thin-archive-missing-members','--disable_verify','--cs-profile-generate',
                  '--pgo-warn-mismatch','--no-pgo-warn-mismatch']
        for flag in rejected:
            for reference in [False,True]:
                result=self.run_cmd([reference_lld('ld64.lld') if reference else self.root/'ld64.lld',
                    '-arch','arm64','-platform_version','macos','13','13','-dylib',obj,
                    flag+'=value','-o',self.root/'bad'],False)
                self.assertIn('unknown argument',result.stderr)
                self.assertIn(flag+'=value',result.stderr)
        for flag in ['--keep-icf-stabs=value','--cs-profile-path=unused']:
            for reference in [False,True]:
                self.assertIn('_root',macho(self.link([obj],['-dylib',flag],reference))['symbols'])

    def test_f598_executable_own_weak_slots_coalesce(self):
        for arch in ['arm64','x86_64']:
            obj=self.obj('__attribute__((weak)) int wv=1; __attribute__((weak)) int wf(void){return 2;} int *pw=&wv; int(*pf)(void)=wf; int main(void){return *pw+pf();}',arch)
            for reference in [False,True]:
                output=self.link([obj],['-no_fixup_chains'],reference,arch=arch)
                self.assertTrue(struct.unpack_from('<I',output.read_bytes(),24)[0]&0x10000)
                weak=self.run_cmd(['llvm-objdump','--macho','--weak-bind',output]).stdout
                self.assertIn('_wv',weak);self.assertIn('_wf',weak)
if __name__=='__main__':unittest.main()
