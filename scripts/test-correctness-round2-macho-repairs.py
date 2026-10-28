#!/usr/bin/env python3
"""Exact Mach-O round-two witnesses, reference and candidate, fresh and retained."""
import struct
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, macho
from reference_lld import rust_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Repairs(Audit):
    def flags(self, arch, dylib=True):
        return ['-arch', arch, '-platform_version', 'macos', '13', '13',
                '-no_uuid', *(['-dylib', '-install_name', '/round2'] if dylib else ['-static', '-e', '_main'])]

    def images(self, objects, flags, success=True):
        ref, reference = self.link('ld64.lld', objects, flags, output='reference', reference=True)
        self.assertEqual(ref.returncode == 0, success, ref.stderr.decode(errors='replace'))
        image, _ = self.compare('ld64.lld', objects, flags, success=success)
        return (macho(reference), macho(image)) if success else (None, None)

    def test_F762_last_icf_option_wins(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('icf', '.text\n.globl _f,_g\n_f: ret\n_g: ret\n.subsections_via_symbols\n', arch+'-apple-macos13')
            for options, equal in [(['--icf=all','-no_deduplicate'], False),
                                   (['-no_deduplicate','--icf=all'], True)]:
                for image in self.images([obj], [*self.flags(arch), *options]):
                    self.assertEqual(image['symbols']['_f'][3] == image['symbols']['_g'][3], equal)

    def test_F767_end_label_does_not_keep_previous_atom(self):
        for arch, body in [('arm64', 'adrp x0, _end@PAGE\nadd x0,x0,_end@PAGEOFF\nret\n_dead: bl _missing\nret'),
                           ('x86_64','leaq _end(%rip),%rax\nret\n_dead: callq _missing\nret')]:
            obj = self.obj('end', '.text\n.globl _main,_end\n_main: '+body+'\n_end:\n.subsections_via_symbols\n', arch+'-apple-macos13')
            for image in self.images([obj], [*self.flags(arch,False), '-dead_strip']):
                self.assertNotIn('_dead', image['symbols'])

    def test_F768_dead_personality_disappears(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('eh', '.text\n.globl _main\n_main: .cfi_startproc\nret\n.cfi_endproc\n_dead: .cfi_startproc\n.cfi_personality 155,_missing\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n.subsections_via_symbols\n', arch+'-apple-macos13')
            self.images([obj], [*self.flags(arch,False), '-dead_strip'])

    def test_F769_weak_data_coalesces_without_gc(self):
        for arch in ['arm64', 'x86_64']:
            weak = self.obj('weak', '.data\n.globl _weak,_other\n.weak_definition _weak\n_weak: .quad _missing\n_other: .quad 42\n.subsections_via_symbols\n', arch+'-apple-macos13')
            strong = self.obj('strong', '.data\n.globl _weak\n_weak: .quad 7\n.subsections_via_symbols\n', arch+'-apple-macos13')
            # Also exercise ordinary full links, because incremental forces splitting.
            for reference in [True, False]:
                result, _ = self.link('ld64.lld', [weak,strong], self.flags(arch), reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
            self.images([weak,strong], self.flags(arch))

    def test_F805_rename_maps_use_last_source_once(self):
        obj = self.obj('rename', '.data\n.globl _g\n_g: .quad 7\n', 'arm64-apple-macos13')
        for flags, expected in [
            (['-rename_segment','__DATA','__D1','-rename_segment','__DATA','__D2'], ('__D2','__data')),
            (['-rename_segment','__DATA','__D1','-rename_segment','__D1','__D2'], ('__D1','__data')),
            (['-rename_section','__DATA','__data','__DATA','__x1','-rename_section','__DATA','__data','__DATA','__x2'], ('__DATA','__x2')),
            (['-rename_section','__DATA','__data','__DATA','__x1','-rename_section','__DATA','__x1','__DATA','__x2'], ('__DATA','__x1'))]:
            for image in self.images([obj], [*self.flags('arm64'), *flags]):
                self.assertIn(expected,image['sections'])

    def test_F808_explicit_platform_required(self):
        obj = self.obj('version', '.text\n.globl _f\n_f: ret\n', 'arm64-apple-macos14')
        self.images([obj], ['-dylib','-arch','arm64'], False)

    def test_F815_spaced_platform_names(self):
        for name, target, platform in [('Mac Catalyst','arm64-apple-ios15-macabi',6),
                                        ('iOS Simulator','arm64-apple-ios15-simulator',7)]:
            obj=self.obj('plat','.text\n.globl _f\n_f: ret\n',target)
            for image in self.images([obj], ['-dylib','-install_name','/round2','-arch','arm64','-platform_version',name,'15','15']):
                self.assertEqual(struct.unpack_from('<I',next(row for cmd,row in image['commands'] if cmd==0x32),8)[0],platform)

    def test_F899_common_visibility_follows_winner(self):
        for first_size, second_size in [(8,4),(4,8),(8,8)]:
            for private in [0,1]:
                objects=[]
                for index,size in enumerate([first_size,second_size]):
                    objects.append(self.obj('c'+str(index),('.private_extern _foo\n' if index==private else '')+f'.comm _foo,{size},3\n','arm64-apple-macos13'))
                ref, got = self.images(objects, self.flags('arm64'))
                self.assertEqual(bool(got['symbols']['_foo'][0]&0x10),bool(ref['symbols']['_foo'][0]&0x10))

    def test_F901_objc_class_symbols_load_archives(self):
        obj = self.obj('objc','.text\n.globl _OBJC_CLASS_$_Foo\n_OBJC_CLASS_$_Foo: ret\n','arm64-apple-macos13')
        archive=self.root/'class.a';self.checked(['llvm-ar','crs',archive,obj])
        for image in self.images([archive],[*self.flags('arm64'),'-ObjC']):
            self.assertIn('_OBJC_CLASS_$_Foo',image['symbols'])

    def test_F904_embedded_llvm_globals_are_discarded(self):
        objects=[self.obj('llvm'+str(n),'.section __LLVM,__bitcode\n.globl _llvm.foo\n_llvm.foo: .byte 0\n','arm64-apple-macos13') for n in range(2)]
        for image in self.images(objects,self.flags('arm64')):
            self.assertNotIn('_llvm.foo',image['symbols'])

    def test_F905_literal_labels_are_not_globals(self):
        one=self.obj('cstring','.section __TEXT,__cstring,cstring_literals\n.globl l_LABEL\n.private_extern l_LABEL\nl_LABEL: .asciz "a"\n','arm64-apple-macos13')
        for section, directive in [('__literal4,4byte_literals','.long 1'),('__literal8,8byte_literals','.quad 1'),('__literal16,16byte_literals','.quad 1,2')]:
            two=self.obj('literal','.section __TEXT,'+section+'\n.globl l_LABEL\n.private_extern l_LABEL\nl_LABEL: '+directive+'\n','arm64-apple-macos13')
            self.images([one,two],self.flags('arm64'))

    def test_F906_builtin_section_renames(self):
        obj=self.obj('builtin','.section __TEXT,__StaticInit,regular,pure_instructions\n.globl _f\n_f: ret\n.section __IMPORT,__pointers,non_lazy_symbol_pointers\n.quad 0\n','arm64-apple-macos13')
        for image in self.images([obj],self.flags('arm64')):
            self.assertNotIn(('__TEXT','__StaticInit'),image['sections'])
            self.assertNotIn(('__IMPORT','__pointers'),image['sections'])
            self.assertIn(('__TEXT','__text'),image['sections'])

    def test_F909_tlv_requires_mov(self):
        obj=self.obj('tlv','.text\n.globl _f\n_f: leaq _x@TLVP(%rip),%rax\nret\n','x86_64-apple-macos13')
        self.images([obj],[*self.flags('x86_64'),'-undefined','dynamic_lookup'],False)


    def test_F770_partial_compact_unwind_falls_back_to_fde(self):
        obj=self.obj('partial','.text\n.globl _f,_p\n_f: .cfi_startproc\n.cfi_personality 0x9b,_p\n.cfi_lsda 0x1b,Lexc\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n_p: ret\n.section __TEXT,__gcc_except_tab\nLexc: .long 0\n.subsections_via_symbols\n','arm64-apple-macos13')
        self.images([obj],self.flags('arm64'))

    def test_F771_direct_got_personality_is_rejected(self):
        for arch in ['arm64','x86_64']:
            obj=self.obj('badpers','.text\n.globl _f,_p\n_f: .cfi_startproc\n.cfi_personality 0x1b,_p\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n_p: ret\n.subsections_via_symbols\n',arch+'-apple-macos13')
            self.images([obj],self.flags(arch),False)

    def test_F809_icf_emits_one_data_in_code_record(self):
        obj=self.obj('dic','.text\n.globl _f,_g\n_f: nop\n.data_region jt32\n.long 1,2\n.end_data_region\nret\n_g: nop\n.data_region jt32\n.long 1,2\n.end_data_region\nret\n.subsections_via_symbols\n','arm64-apple-macos13')
        for image in self.images([obj],[*self.flags('arm64'),'--icf=all']):
            record=next(row for cmd,row in image['commands'] if cmd==0x29)
            self.assertEqual(struct.unpack_from('<I',record,12)[0],8)

    def test_F810_binary_platform_check_accepts_device_simulator_family(self):
        provider=self.obj('provider','.text\n.globl _f\n_f: ret\n','arm64-apple-macos13')
        result,lib=self.link('ld64.lld',[provider],self.flags('arm64'),reference=True,output='lib.dylib')
        self.assertEqual(result.returncode,0,result.stderr)
        client=self.obj('client','.text\n.globl _g\n_g: bl _f\nret\n','arm64-apple-ios16')
        self.images([client,lib],['-dylib','-arch','arm64','-platform_version','ios','16','16'],False)

    def test_F903_load_command_padding_is_accepted(self):
        obj=self.obj('padding','.text\n.globl _f\n_f: ret\n.space 64\n','arm64-apple-macos13')
        data=bytearray(obj.read_bytes())
        size=struct.unpack_from('<I',data,20)[0]
        struct.pack_into('<I',data,20,size+8)
        obj.write_bytes(data)
        self.images([obj],self.flags('arm64'))

    def test_F907_object_framework_is_loaded_once(self):
        folder=self.root/'Foo.framework';folder.mkdir()
        framework=self.obj('framework','.text\n.globl _foo\n_foo: ret\n','arm64-apple-macos13')
        (folder/'Foo').write_bytes(framework.read_bytes())
        client=self.obj('client','.text\n.globl _g\n_g: bl _foo\nret\n.linker_option "-framework", "Foo"\n','arm64-apple-macos13')
        for image in self.images([client],[*self.flags('arm64'),'-F',self.root,'-framework','Foo','-framework','Foo']):
            self.assertIn('_foo',image['symbols'])


    def stabs(self,path):
        data=path.read_bytes(); at=32
        for _ in range(struct.unpack_from('<I',data,16)[0]):
            cmd,size=struct.unpack_from('<II',data,at)
            if cmd==2:
                offset,count,strings=struct.unpack_from('<III',data,at+8)
                return [(kind,data[strings+name:].split(b'\0',1)[0].decode(errors='replace'),value)
                        for name,kind,section,desc,value in
                        [struct.unpack_from('<IBBHQ',data,offset+i*16) for i in range(count)]]
            at+=size
        return []

    def test_F795_dead_objects_have_no_debug_group(self):
        for name,code in [('live','int main(void){return 0;}'),('dead','int dead(void){return 2;}')]:
            source=self.root/(name+'.c');source.write_text(code)
            self.checked(['clang','--target=arm64-apple-macos13','-g','-c',source,'-o',source.with_suffix('.o')])
        self.images([self.root/'live.o',self.root/'dead.o'],[*self.flags('arm64',False),'-dead_strip'])
        for path in [self.root/'reference',self.root/'out']:
            groups=[name for kind,name,_ in self.stabs(path) if kind==0x66]
            self.assertEqual(len(groups),1,groups)
            self.assertTrue(groups[0].endswith('live.o'),groups)

    def test_F796_common_debug_map_has_one_winner(self):
        for first,second in [(4,8),(8,4),(8,8)]:
            objects=[]
            for i,size in enumerate([first,second]):
                source=self.root/f'common{i}.c';source.write_text(f'int cm[{size}]; int f{i}(void){{return cm[0];}}')
                self.checked(['clang','--target=arm64-apple-macos13','-g','-fcommon','-c',source,'-o',source.with_suffix('.o')]);objects.append(source.with_suffix('.o'))
            self.images(objects,self.flags('arm64'))
            for path in [self.root/'reference',self.root/'out']:
                owner=None;owners=[]
                for kind,name,_ in self.stabs(path):
                    if kind==0x66: owner=Path(name).name
                    if kind==0x20 and name=='_cm': owners.append(owner)
                self.assertEqual(owners,['common'+str(0 if first>second else 1)+'.o'])

    def provider(self,name,symbol,install=None,extra=()):
        obj=self.obj(name,'.text\n.globl '+symbol+'\n'+symbol+': ret\n','arm64-apple-macos13')
        result,path=self.link('ld64.lld',[obj],[*self.flags('arm64'),'-install_name',install or str(self.root/(name+'.dylib')),*extra],reference=True,output=name+'.dylib')
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        return path

    def test_F894_symlink_loader_path_uses_real_directory(self):
        real=self.root/'real';real.mkdir();link=self.root/'links';link.mkdir()
        c=self.provider('C','_foo','@loader_path/C.dylib');(real/'C.dylib').write_bytes(c.read_bytes())
        b=self.provider('B','_bar','/B',['-reexport_library',c]);(real/'B.dylib').write_bytes(b.read_bytes())
        (link/'B.dylib').symlink_to(real/'B.dylib')
        client=self.obj('client','.text\n.globl _g\n_g: bl _foo\nret\n','arm64-apple-macos13')
        self.images([client,link/'B.dylib'],self.flags('arm64'))

    def test_F895_output_rpaths_find_reexports(self):
        real=self.root/'real';real.mkdir()
        c=self.provider('C','_foo','@rpath/C.dylib');(real/'C.dylib').write_bytes(c.read_bytes());c.unlink()
        # The provider was removed only after the umbrella was linked.
        c.write_bytes((real/'C.dylib').read_bytes())
        b=self.provider('B','_bar','/B',['-reexport_library',c]);c.unlink()
        client=self.obj('client','.text\n.globl _g\n_g: bl _foo\nret\n','arm64-apple-macos13')
        self.images([client,b],[*self.flags('arm64'),'-rpath',real])

    def test_F896_missing_binary_reexport_is_an_error(self):
        c=self.provider('C','_foo');b=self.provider('B','_bar','/B',['-reexport_library',c]);c.unlink()
        client=self.obj('client','.text\n.globl _g\n_g: ret\n','arm64-apple-macos13')
        self.images([client,b],self.flags('arm64'),False)

    def test_F811_flat_namespace_loads_binary_dependencies(self):
        c=self.provider('C','_foo')
        obj=self.obj('dep','.text\n.globl _bar\n_bar: bl _foo\nret\n','arm64-apple-macos13')
        result,b=self.link('ld64.lld',[obj,c],self.flags('arm64'),reference=True,output='B.dylib')
        self.assertEqual(result.returncode,0,result.stderr)
        client=self.obj('client','.text\n.globl _g\n_g: bl _foo\nret\n','arm64-apple-macos13')
        self.images([client,b],[*self.flags('arm64'),'-flat_namespace'])

    def test_F814_dtrace_calls_are_rewritten(self):
        for arch,call in [('arm64','bl'),('x86_64','callq')]:
            obj=self.obj('dtrace','.text\n.globl _f\n_f: '+call+' "___dtrace_isenabled$prov$probe$v1"\n'+call+' "___dtrace_probe$prov$probe$v1"\nret\n',arch+'-apple-macos13')
            images=self.images([obj],self.flags(arch))
            expected=images[0]['sections'][('__TEXT','__text')][3]
            self.assertEqual(expected,images[1]['sections'][('__TEXT','__text')][3][:len(expected)])

    def test_F821_sectcreate_file_is_a_dependency(self):
        obj=self.obj('main','.text\n.globl _f\n_f: ret\n','arm64-apple-macos13')
        payload=self.root/'payload';payload.write_bytes(b'round2')
        for reference in [True,False]:
            result,path=self.link('ld64.lld',[obj],[*self.flags('arm64'),'-sectcreate','__TEXT','__info_plist',payload,'-dependency_info',self.root/'deps'],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn(b'\x10'+str(payload).encode()+b'\0',(self.root/'deps').read_bytes())


    def test_F900_bundle_loader_precedes_dylibs(self):
        obj=self.obj('loader','.text\n.globl _main,_foo\n_main: ret\n_foo: ret\n','arm64-apple-macos13')
        result,loader=self.link('ld64.lld',[obj],[*self.flags('arm64',False),'-export_dynamic'],reference=True,output='loader')
        self.assertEqual(result.returncode,0,result.stderr)
        lib=self.provider('lib','_foo')
        client=self.obj('client','.text\n.globl _g\n_g: bl _foo\nret\n','arm64-apple-macos13')
        for image in self.images([client,lib],['-arch','arm64','-bundle','-platform_version','macos','13','13','-bundle_loader',loader]):
            self.assertEqual(image['symbols']['_foo'][2]>>8,0xff)

    def test_F888_branch_addend_uses_local_body(self):
        for arch,body in [('arm64','nop\nnop\nnop\nnop\nret\n_c: bl _t\nbl _t+16\nret'),('x86_64','nop\nnop\nnop\nnop\nret\n_c: callq _t\ncallq _t+4\nret')]:
            obj=self.obj('addend','.text\n.globl _t,_c\n.weak_definition _t\n_t: '+body+'\n.subsections_via_symbols\n',arch+'-apple-macos13')
            for image in self.images([obj],self.flags(arch)):
                section=image['sections'][('__TEXT','__text')];offset=image['symbols']['_c'][3]-section[0]
                if arch=='arm64':
                    insn=struct.unpack_from('<I',section[3],offset+4)[0];delta=(insn&0x3ffffff)<<2
                    if delta&(1<<27):delta-=1<<28
                    target=image['symbols']['_c'][3]+4+delta
                    self.assertEqual(target,image['symbols']['_t'][3]+16)
                else:
                    delta=struct.unpack_from('<i',section[3],offset+6)[0]
                    self.assertEqual(image['symbols']['_c'][3]+10+delta,image['symbols']['_t'][3]+4)


    def test_F890_start_lib_keeps_unneeded_objects_lazy(self):
        main=self.obj('main','.text\n.globl _f\n_f: ret\n','arm64-apple-macos13')
        unused=self.obj('unused','.text\n.globl _unused\n_unused: bl _missing\nret\n','arm64-apple-macos13')
        for image in self.images([main,'--start-lib',unused,'--end-lib'],self.flags('arm64')):
            self.assertNotIn('_unused',image['symbols'])
        used=self.obj('used','.text\n.globl _g\n_g: bl _f\nret\n','arm64-apple-macos13')
        for image in self.images([used,'--start-lib',main,'--end-lib'],self.flags('arm64')):
            self.assertIn('_f',image['symbols'])

    def test_F813_cfstrings_are_coalesced_by_default(self):
        for arch in ['arm64','x86_64']:
            objects=[]
            for name in ['a','b']:
                path=self.root/(name+'.m');path.write_text('const void *'+name+'(void){ return @"hello"; }')
                self.checked(['clang','--target='+arch+'-apple-macos13','-O1','-c',path,'-o',path.with_suffix('.o')]);objects.append(path.with_suffix('.o'))
            flags=[*self.flags(arch),'-undefined','dynamic_lookup']
            for reference in [True,False]:
                result,path=self.link('ld64.lld',objects,flags,reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                self.assertEqual(macho(path)['sections'][('__DATA_CONST','__cfstring')][1],32)
            self.images(objects,flags)


    def test_F897_imported_entry_uses_a_stub(self):
        lib=self.provider('entrylib','_entry')
        obj=self.obj('client','.text\n.globl _f\n_f: ret\n','arm64-apple-macos13')
        for entry,extra in [('_entry',[]),('_dummy',['-U','_dummy']),('_dynamic',['-undefined','dynamic_lookup'])]:
            flags=['-arch','arm64','-platform_version','macos','13','13','-e',entry,*extra]
            for image in self.images([obj,lib],flags):
                command=next(row for cmd,row in image['commands'] if cmd==0x80000028)
                offset=struct.unpack_from('<Q',command,8)[0]
                stub=image['sections'][('__TEXT','__stubs')]
                self.assertTrue(stub[0] <= 0x100000000+offset < stub[0]+stub[1])


    def test_F812_stub_platform_exemptions_keep_architecture_and_ownership(self):
        for platform,target,child,child_target,expected in [
            ('ios','arm64-apple-ios15','/usr/lib/system/libsystem_kernel.dylib','arm64-macos',True),
            ('ios','arm64-apple-ios15','/private/libOther.dylib','arm64-macos',False),
            ('mac-catalyst','arm64-apple-ios15-macabi','/private/libOther.dylib','arm64-macos',True),
            ('mac-catalyst','arm64-apple-ios15-macabi','/private/libOther.dylib','x86_64-macos',False),
        ]:
            wanted='arm64-'+('maccatalyst' if platform=='mac-catalyst' else platform)
            obj=self.obj('client','.data\n.globl _root\n_root: .quad _foo\n',target)
            flags=['-dylib','-install_name','/round2','-arch','arm64','-platform_version',platform,'15','15','-L',self.root]
            def document(install,arch,symbols=(),edges=()):
                result=f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch} ]\ninstall-name: {install}\n'
                if symbols:result+=f'exports:\n  - targets: [ {arch} ]\n    symbols: [ '+', '.join(symbols)+' ]\n'
                if edges:result+=f'reexported-libraries:\n  - targets: [ {arch} ]\n    libraries: [ '+', '.join(edges)+' ]\n'
                return result
            for style in ['yaml','properties','json']:
                for external in [False,True]:
                    with self.subTest(platform=platform,child=child,arch=child_target,style=style,external=external):
                        stub=self.root/'umbrella.tbd';dependency=self.root/(Path(child).stem+'.tbd')
                        if style=='json':
                            def library(name,arch,symbols=(),edges=()):
                                return {'install_names':[{'name':name}],'target_info':[{'target':arch,'min_deployment':'13.0'}],
                                        'exported_symbols':[{'targets':[arch],'data':{'global':list(symbols)}}],
                                        'reexported_libraries':[{'targets':[arch],'names':list(edges)}]}
                            main=library('/root',wanted,edges=[child]);dep=library(child,child_target,['_foo'])
                            stub.write_text(json.dumps({'tapi_tbd_version':5,'main_library':main,'libraries':[] if external else [dep]}))
                            dependency.write_text(json.dumps({'tapi_tbd_version':5,'main_library':dep}))
                        else:
                            main=document('/root',wanted,edges=[child]);dep=document(child,child_target,['_foo'])
                            if style=='properties':main=main.replace('install-name: /root','install-name: &root /root');dep=dep.replace('install-name: '+child,'install-name: &child '+child)
                            stub.write_text(main+(dep if not external else '')+'...\n');dependency.write_text(dep+'...\n')
                        self.images([obj,stub],flags,expected)


    def test_F898_alias_strength_precedes_all_consumers(self):
        for arch in ['arm64','x86_64']:
            a=self.obj('alias1','.globl _x\n_x = _w1\n',arch+'-apple-macos13')
            b=self.obj('alias2','.globl _x\n_x = _w2\n',arch+'-apple-macos13')
            for strong in [False,True]:
                definitions=self.obj('defs','.text\n.globl _w1,_w2\n.weak_definition _w1\n'+('' if strong else '.weak_definition _w2\n')+'_w1: nop\nret\n_w2: nop\nnop\nret\n.subsections_via_symbols\n',arch+'-apple-macos13')
                for objects,extra,winner in [([a,b,definitions],[],'_w2' if strong else '_w1'),([b,a,definitions],[],'_w2'),([a,definitions],['-alias','_w2','_x'],'_w2')]:
                    for image_index,image in enumerate(self.images(objects,[*self.flags(arch),*extra])):
                        self.assertEqual(image['symbols']['_x'][3],image['symbols'][winner][3],f'{arch} strong={strong} {objects} {extra} image={image_index}')
                        self.assertEqual(bool(image['symbols']['_x'][2]&0x80),not (strong and winner=='_w2'))
            call='bl' if arch=='arm64' else 'callq'
            weak=self.obj('weak-global','.text\n.globl _x\n.weak_definition _x\n_x: '+call+' _missing\nret\n.subsections_via_symbols\n',arch+'-apple-macos13')
            strong=self.obj('strong','.text\n.globl _s\n_s: ret\n.subsections_via_symbols\n',arch+'-apple-macos13')
            for gc in [[],['-dead_strip']]:
                self.images([weak,strong],[*self.flags(arch),'-alias','_s','_x',*gc])


    def bitcode(self,name,body,arch='arm64'):
        source=self.root/(name+'.ll');source.write_text('target datalayout = "e-m:o-i64:64-i128:128-n32:64-S128"\ntarget triple = "'+arch+'-apple-macosx13.0.0"\n'+body+'\n')
        output=source.with_suffix('.bc');self.checked(['llvm-as',source,'-o',output]);return output

    def lto_flags(self):
        try:directory=subprocess.check_output([os.environ.get('LLVM_CONFIG','llvm-config'),'--libdir'],text=True).strip()
        except (FileNotFoundError,subprocess.CalledProcessError):self.skipTest('LLVM SDK unavailable')
        library=Path(directory)/('libLTO.dylib' if sys.platform=='darwin' else 'libLTO.so')
        if not library.exists():self.skipTest('libLTO unavailable')
        return ['-lto_library',library]

    def test_F889_bitcode_autolinks_reach_native_and_bitcode_providers(self):
        main=self.bitcode('root','declare i32 @foo()\ndefine i32 @root(){ %r = call i32 @foo()\nret i32 %r }\n!llvm.linker.options = !{!0}\n!0 = !{!"-lprovider"}')
        native=self.obj('provider','.text\n.globl _foo\n_foo: ret\n','arm64-apple-macos13')
        archive=self.root/'libprovider.a';self.checked(['llvm-ar','crs',archive,native])
        for image in self.images([main],[*self.flags('arm64'),'-L',self.root,*self.lto_flags()]):self.assertIn('_foo',image['symbols'])
        self.images([main],[*self.flags('arm64'),'-L',self.root,'-ignore_auto_link',*self.lto_flags()],False)
        # The same option can load a bitcode provider, including a second LTO wave.
        ir=self.bitcode('ir-provider','define i32 @foo(){ ret i32 3 }')
        archive.unlink();self.checked(['llvm-ar','crs',archive,ir])
        for image in self.images([main],[*self.flags('arm64'),'-L',self.root,*self.lto_flags()]):self.assertIn('_foo',image['symbols'])
        framework=self.root/'Example.framework';framework.mkdir()
        (framework/'Example.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /Example.framework/Example\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n...\n')
        client=self.bitcode('framework-root','declare i32 @foo()\ndefine i32 @root(){ %r=call i32 @foo()\nret i32 %r }\n!llvm.linker.options = !{!0}\n!0 = !{!"-framework", !"Example"}')
        for image in self.images([client],[*self.flags('arm64'),'-F',self.root,*self.lto_flags()]):
            self.assertTrue(any(cmd==0xc and b'/Example.framework/Example\0' in row for cmd,row in image['commands']))
        # A selected bitcode archive member can introduce the only library option.
        member=self.bitcode('member','declare i32 @foo()\ndefine i32 @bar(){ %r = call i32 @foo()\nret i32 %r }\n!llvm.linker.options = !{!0}\n!0 = !{!"-lprovider"}')
        members=self.root/'members.a';self.checked(['llvm-ar','crs',members,member])
        client=self.obj('client','.text\n.globl _root\n_root: bl _bar\nret\n','arm64-apple-macos13')
        self.images([client,members],[*self.flags('arm64'),'-L',self.root,*self.lto_flags()])

    def test_F893_hidden_archive_mode_is_first_mention_and_survives_lto(self):
        for ir in [False,True]:
            provider=self.bitcode('hidden','define i32 @foo() noinline { call void asm sideeffect "", ""()\nret i32 7 }') if ir else self.obj('hidden','.text\n.globl _foo\n_foo: ret\n','arm64-apple-macos13')
            archive=self.root/'hidden.a';archive.unlink(missing_ok=True);self.checked(['llvm-ar','crs',archive,provider])
            client=self.bitcode('client','declare i32 @foo()\ndefine i32 @root(){ %r=call i32 @foo()\nret i32 %r }') if ir else self.obj('client','.text\n.globl _root\n_root: bl _foo\nret\n','arm64-apple-macos13')
            for inputs,private in [([client,archive,'-load_hidden',archive],False),([client,'-load_hidden',archive,archive],True),([client,'-load_hidden',archive],True)]:
                for image_index,image in enumerate(self.images(inputs,[*self.flags('arm64'),*self.lto_flags()])):
                    self.assertIn('_foo',image['symbols'],f'ir={ir} {inputs} image={image_index} symbols={image["symbols"]}')
                    self.assertEqual(bool(image['symbols']['_foo'][0]&1),not private,f'ir={ir} {inputs} image={image_index} symbol={image["symbols"]["_foo"]}')

    def test_F902_llvm23_indexed_temporal_profile(self):
        profdata=Path(os.environ.get('LLVM_PROFDATA',rust_lld().with_name('llvm-profdata')))
        if not profdata.exists():self.skipTest('LLVM 23 llvm-profdata unavailable')
        text=self.root/'temporal.txt';indexed=self.root/'temporal.profdata'
        text.write_text(':ir\n:temporal_prof_traces\n1\n1\n1\nfoo,bar\n\nfoo\n0\n1\n1\n\nbar\n0\n1\n1\n')
        self.checked([profdata,'merge',text,'-o',indexed])
        self.assertEqual(struct.unpack_from('<Q',indexed.read_bytes(),8)[0]&0xffffffff,14)
        obj=self.obj('profile','.text\n.globl _foo,_bar\n_foo: ret\n_bar: ret\n.subsections_via_symbols\n','arm64-apple-macos13')
        for profile in [text,indexed]:
            for image in self.images([obj],[*self.flags('arm64'),'--irpgo-profile='+str(profile),'--bp-startup-sort=function']):
                self.assertTrue({'_foo','_bar'} <= set(image['symbols']))

    def test_F901_bitcode_class_symbol_forces_objc_extraction(self):
        provider=self.bitcode('objc-class','@"OBJC_CLASS_$_Foo" = global i8 0')
        archive=self.root/'objc.a';self.checked(['llvm-ar','crs',archive,provider])
        for image in self.images([archive],[*self.flags('arm64'),'-ObjC',*self.lto_flags()]):
            self.assertIn('_OBJC_CLASS_$_Foo',image['symbols'])

if __name__ == '__main__':
    unittest.main()
