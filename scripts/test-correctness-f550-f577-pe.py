#!/usr/bin/env python3
"""Frozen F550–577 PE differentials. GNU references: BALD_REFERENCE_PE_GNU{,32}."""
from pathlib import Path
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from reference_lld import reference_lld
from correctness_pe_image import Pe
BINARY = Path(sys.argv.pop(1)).resolve()

class Policies(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-f550-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ['ld', 'ld.lld', 'lld-link']:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def tool(self, args, ok=True):
        r = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env, capture_output=True, timeout=90)
        if ok is not None:
            self.assertEqual(r.returncode == 0, ok, (args, r.stdout, r.stderr))
        self.assertNotIn(b'panicked at', r.stderr)
        return r

    def obj(self, name, source, triple='x86_64-w64-windows-gnu', extra=()):
        path = self.root / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        self.tool(['clang-18', '-target', triple, '-O1', *extra, '-c', path, '-o', output])
        return output

    def link(self, inputs, flags=(), reference=False, mode='i386pep', entry='mainCRTStartup', ok=True):
        tool = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
        output = self.root / ('ref.exe' if reference else 'out.exe')
        self.tool([tool, '-m', mode, *(['-e', entry] if entry else []), *inputs, *flags, '-o', output], ok)
        return output

    def exports(self, output):
        text = self.tool(['llvm-readobj-18', '--coff-exports', output]).stdout.decode()
        return {name: int(ordinal) for ordinal, name in re.findall(r'Ordinal: (\d+)\n\s*Name: ([^\n]*)', text) if name}

    def run_image(self, output):
        # Execute CRT-free x64 code using the repository's PE loader model.
        emulator = Path(__file__).resolve().with_name('pe-emulate.py')
        return self.tool(['uv', '--no-config', 'run', '--no-project', emulator, output, '--json']).stdout

    def test_f550_mingw_weak_alias_keeps_archive_lazy(self):
        weak = self.obj('weak', '__attribute__((weak)) int wf(void){return 3;} __attribute__((weak)) int wv=30;')
        entry = self.obj('entry', 'int wf(void);extern int wv; int mainCRTStartup(void){return wf()*100+wv;}')
        strong = self.obj('strong', 'int wf(void){return 4;}int wv=40;')
        self.tool(['llvm-ar-18', 'rcs', self.root / 'strong.a', strong])
        values = []
        for reference in [False, True]:
            output = self.link([weak, entry, self.root / 'strong.a'], reference=reference)
            values.append(self.run_image(output))
        self.assertEqual(values[0], values[1])
        self.assertIn(b'330', values[0])

    def test_f551_repeated_object_identity(self):
        entry = self.obj('entry', 'int mainCRTStartup(void){return 17;}')
        for alternate in [entry, './entry.o']:
            for reference in [False, True]:
                self.link([entry, alternate], reference=reference)
        self.tool([self.root / 'ld', '-m', 'i386pep', entry, entry, '-e', 'mainCRTStartup', '-o', self.root / 'gnu.exe'], ok=False)
        for thin in [False, True]:
            self.tool(['clang-18', '-target', 'x86_64-w64-windows-gnu', '-O1', '-flto=thin' if thin else '-flto', '-c', self.root / 'entry.c', '-o', self.root / 'entry.bc'])
            for reference in [False, True]:
                self.link([self.root / 'entry.bc', './entry.bc'], [] if reference else ['--lto-library=/usr/lib/llvm-18/lib/libLTO.so'], reference=reference)

    def test_f552_export_ordinals_follow_explicit_max(self):
        obj = self.obj('exports', 'int cf(void){return 1;} int gv; int pr(void){return 2;} int sf(void){return 3;}')
        definition = self.root / 'exports.def'
        definition.write_text('EXPORTS\ncf @5\ngv DATA\npr\nsf @2\n')
        maps = [self.exports(self.link([obj, definition], ['--shared'], reference=r, entry='cf')) for r in [False, True]]
        self.assertEqual(maps[0], maps[1])
        self.assertEqual(maps[0], {'cf':5,'gv':6,'pr':7,'sf':2})

    def test_f553_kill_at_import_members_use_killed_c_names(self):
        obj = self.obj('conventions', 'int __stdcall sf(int a,int b){return a+b;} int __fastcall ff(int a,int b){return a-b;} int __vectorcall vf(int a,int b){return a*b;}', 'i686-pc-windows-msvc')
        client = self.obj('client', 'int sf(int,int);int ff(int,int);int vf(int,int);int x2(int,int);int mainCRTStartup(void){return sf(1,2)+ff(3,4)+vf(5,6)+x2(7,8);}', 'i686-pc-windows-msvc')
        for mingw in [False,True]:
            for reference in [False,True]:
                tool = reference_lld('lld-link') if reference else self.root / 'lld-link'
                library = self.root / 'k.lib'
                self.tool([tool,'/dll','/noentry','/nodefaultlib','/machine:x86',*(['/lldmingw'] if mingw else []),obj,'-kill-at','/export:sf','/export:ff','/export:vf','/export:x2=sf','/out:'+str(self.root/'k.dll'),'/implib:'+str(library)])
                symbols=self.tool(['llvm-nm-18',library]).stdout
                for name in [b'_sf',b'_ff',b'_vf',b'_x2',b'__imp__sf',b'__imp__ff',b'__imp__vf']:
                    self.assertRegex(symbols,rb'(?m) [TID] '+name+rb'$')
                self.tool([reference_lld('lld-link'),'/nodefaultlib','/entry:mainCRTStartup','/subsystem:console',client,library,'/out:'+str(self.root/'client.exe')])

    def test_f553_gnu_and_lld_mingw_kill_at_implib(self):
        obj = self.obj('stdcall', '__declspec(dllexport) int __stdcall sf(int a,int b){return a+b;}int DllMainCRTStartup(void){return 1;}', 'i686-w64-windows-gnu')
        client = self.obj('client', 'int sf(int,int);int mainCRTStartup(void){return sf(1,2);}', 'i686-pc-windows-msvc')
        for flavor in ['ld','ld.lld']:
            library=self.root/'gnu.lib'
            self.tool([self.root/flavor,'-m','i386pe','--shared','-e','DllMainCRTStartup',obj,'--kill-at','--out-implib',library,'-o',self.root/'gnu.dll'])
            symbols=self.tool(['llvm-nm-18',library]).stdout
            self.assertRegex(symbols,rb'(?m) [TID] _sf$')
            self.assertNotIn(b'_sf@8',symbols)
            self.tool([reference_lld('lld-link'),'/nodefaultlib','/entry:mainCRTStartup','/subsystem:console',client,library,'/out:'+str(self.root/'client.exe')])
            if reference := os.environ.get('BALD_REFERENCE_PE_GNU32'):
                native=self.root/'bfd.lib'
                self.tool([reference,'-m','i386pe','--shared','-e','_DllMainCRTStartup',obj,'--kill-at','--out-implib',native,'-o',self.root/'bfd.dll'])
                symbols=self.tool(['llvm-nm-18',native]).stdout
                self.assertRegex(symbols,rb'(?m) [TID] _sf$')
                self.assertNotIn(b'_sf@8',symbols)
                self.tool([reference,'-m','i386pe','-e','_mainCRTStartup',client,library,'-o',self.root/'bfd-client.exe'])

    def test_f560_vectorcall_suffix_is_stripped_completely(self):
        obj=self.obj('vectorcall','__declspec(dllexport) int __vectorcall vfa(int a){return a;} int DllMainCRTStartup(void){return 1;}','i686-w64-windows-gnu')
        for flag in ['--kill-at']:
            tables=[]
            for reference in ([False,True] if flag == '--kill-at' else [False]):
                if flag == '--add-stdcall-alias':
                    output=self.root/'alias.dll'
                    self.tool([self.root/'ld','-m','i386pe','-e','DllMainCRTStartup','--shared',flag,obj,'-o',output])
                else:
                    output=self.link([obj],['--shared',flag],reference=reference,mode='i386pe',entry='DllMainCRTStartup')
                tables.append(self.exports(output))
            if len(tables)==2:self.assertEqual(tables[0],tables[1])
            self.assertIn('vfa',tables[0])
            self.assertNotIn('vfa@',tables[0])

    def test_f555_bare_objects_search_library_paths(self):
        directory = self.root / 'dd'
        directory.mkdir()
        entry = self.obj('entry', 'int helper(void);int mainCRTStartup(void){return helper();}')
        helper = self.obj('helper', 'int helper(void){return 17;}')
        entry.rename(directory / 'entry.obj')
        helper.rename(directory / 'helper.o')
        for reference in [False, True]:
            self.link(['entry', 'helper.o'], ['-Ldd'], reference=reference)

    def test_f556_lld_module_definition_grammar(self):
        obj = self.obj('exports', 'int cf(void){return 1;}')
        definition = self.root / 'exports.def'
        for suffix, ok in [('cf @010',True),('cf @0x10',False),("'cf'",False),('cf NONAME',False),('cf\nSECTIONS\n.data READ WRITE',False)]:
            definition.write_text('EXPORTS\n' + suffix + '\n')
            for reference in [False, True]:
                output = self.link([obj, definition], ['--shared'], reference=reference, entry='cf', ok=ok)
                if ok:self.assertEqual(self.exports(output)['cf'], 10)

    def test_f557_subsystem_entry_uses_lld_startup(self):
        obj = self.obj('entry', 'int mainCRTStartup(void){return 31;}int NtProcessStartup(void){return 51;}int __PosixProcessStartup(void){return 71;}')
        for subsystem in ['native','posix']:
            results = [self.run_image(self.link([obj], ['--subsystem',subsystem],reference=r,entry=None)) for r in [False,True]]
            self.assertEqual(results[0],results[1])
            self.assertIn(b'31',results[0])

    def test_f558_noseh_header_matches_lld(self):
        for triple, mode in [('x86_64-w64-windows-gnu','i386pep'),('i686-w64-windows-gnu','i386pe'),('aarch64-w64-windows-gnu','arm64pe')]:
            obj = self.obj('entry', 'int mainCRTStartup(void){return 0;}',triple)
            bits=[]
            for reference in [False,True]:
                output=self.link([obj],['--no-seh'],reference=reference,mode=mode)
                image=Pe(output)
                bits.append(struct.unpack_from('<H',image.data,image.nt+24+70)[0]&0x400)
            self.assertEqual(bits[0],bits[1])

    def mlink(self, objects, flags=(), reference=False, ok=True):
        tool=reference_lld('lld-link') if reference else self.root/'lld-link'
        output=self.root/'msvc.exe'
        self.tool([tool,'/nodefaultlib','/entry:mainCRTStartup','/subsystem:console',*objects,*flags,'/out:'+str(output)],ok)
        return output

    def test_f554_reference_pointers_use_import_slots(self):
        for triple, mode in [('x86_64-w64-windows-gnu','i386pep'),('aarch64-w64-windows-gnu','arm64pe')]:
            provider=self.obj('provider', '__declspec(dllexport) int fooD=7;__declspec(dllexport) int fooArr[8]={1,2,3};int DllMainCRTStartup(void){return 1;}',triple)
            lib=self.root/'foo.lib'
            self.link([provider],['--shared','--out-implib='+str(lib)],reference=True,mode=mode,entry='DllMainCRTStartup')
            caller=self.obj('caller','extern int fooD;extern int fooArr[];int mainCRTStartup(void){return fooD+fooArr[2];}',triple)
            for reference in [False,True]:
                for msvc in [False,True]:
                    output=self.mlink([caller,lib],['-lldmingw'],reference=reference) if msvc else self.link([caller,lib],mode=mode,reference=reference)
                    image=Pe(output)
                    self.assertEqual({name for _,name in image.imports().values()},{'fooD','fooArr'})
                    self.assertEqual(image.directory(5)[1],0,'refptr needs no base relocation')

    def test_f554_ineligible_reference_pointer_requires_runtime_relocator(self):
        provider=self.obj('provider','__declspec(dllexport) int fooD=7;int DllMainCRTStartup(void){return 1;}')
        lib=self.root/'foo.lib'
        self.link([provider],['--shared','--out-implib='+str(lib)],reference=True,entry='DllMainCRTStartup')
        asm=self.root/'bad.s'
        asm.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: movq .refptr.fooD(%rip),%rax\nmovl (%rax),%eax\nret\n.section .rdata$.refptr.fooD,"dr"\n.globl .refptr.fooD\n.refptr.fooD: .quad fooD\n.quad 0\n')
        self.tool(['clang-18','-target','x86_64-w64-windows-gnu','-c',asm,'-o',self.root/'bad.o'])
        for reference in [False,True]:
            self.link([self.root/'bad.o',lib],reference=reference,ok=False)

    def test_f573_discarded_definitions_resolve_before_archive_extraction(self):
        first=self.obj('discard', '#pragma section(".abc",read)\n__declspec(allocate(".abc")) const int ab=4;const int *volatile p=&ab;int mainCRTStartup(void){return *p;}','x86_64-windows-msvc')
        replacement=self.obj('replacement','const int ab=77;','x86_64-windows-msvc')
        lib=self.root/'replacement.lib'
        self.tool(['llvm-ar-18','rcs',lib,replacement])
        for reference in [False,True]:
            output=self.mlink([first,lib],['/discard-section:.abc'],reference=reference)
            self.assertIn(b'77',self.run_image(output))
            self.assertNotIn(b'.abc',Pe(output).sections)
            self.mlink([first],['/discard-section:.abc'],reference=reference,ok=False)
        unused=self.obj('unused','#pragma section(".abc",read)\n__declspec(allocate(".abc")) const int unused=4;int mainCRTStartup(void){return 3;}','x86_64-windows-msvc')
        for reference in [False,True]:
            self.mlink([unused],['/discard-section:.abc'],reference=reference,ok=False)
        # Archive members are rewritten by the same early input policy.
        archive=self.root/'discard.lib'
        self.tool(['llvm-ar-18','rcs',archive,first])
        for reference in [False,True]:
            self.mlink([archive,lib],['/discard-section:.abc'],reference=reference,ok=False)

    def test_f574_dllimport_calls_use_native_wrapper(self):
        definition=self.root/'msvcrt.def'
        definition.write_text('LIBRARY msvcrt.dll\nEXPORTS\nabs\n')
        lib=self.root/'msvcrt.lib'
        self.tool([reference_lld('lld-link'),'/dll','/noentry','/nodefaultlib','/machine:x64','/def:'+str(definition),'/out:'+str(self.root/'msvcrt.dll'),'/implib:'+str(lib)])
        for triple in ['x86_64-windows-msvc','x86_64-w64-windows-gnu']:
            obj=self.obj('wrapped','__declspec(dllimport) int abs(int);int __real_abs(int);int __wrap_abs(int x){return __real_abs(x)+100;}int mainCRTStartup(void){return abs(-1);}',triple,extra=['-fno-builtin'])
            for reference in [False,True]:
                output=self.mlink([obj,lib],['/wrap:abs','/WX'],reference=reference)
                self.assertIn(b'101',self.run_image(output))
                self.assertEqual({name for _,name in Pe(output).imports().values()},{'abs'})
                if triple.endswith('gnu'):
                    output=self.link([obj,lib],['--wrap=abs'],reference=reference)
                    self.assertIn(b'101',self.run_image(output))
        plain=self.obj('plain','__declspec(dllimport) int abs(int);int mainCRTStartup(void){return abs(-1);}',extra=['-fno-builtin'])
        for reference in [False,True]:
            output=self.mlink([plain,lib],['/wrap:abs','/WX'],reference=reference)
            self.assertIn(b'1',self.run_image(output))
            self.assertEqual(Pe(output).directory(5)[1],0)

    def test_f574_imported_wrapper_uses_its_import_slot(self):
        definition=self.root/'wrapped.def'
        definition.write_text('LIBRARY wrapped.dll\nEXPORTS\nabs\n__wrap_abs\n')
        lib=self.root/'wrapped.lib'
        self.tool([reference_lld('lld-link'),'/dll','/noentry','/nodefaultlib','/machine:x64','/def:'+str(definition),'/out:'+str(self.root/'wrapped.dll'),'/implib:'+str(lib)])
        obj=self.obj('caller','__declspec(dllimport) int abs(int);int mainCRTStartup(void){return abs(-1);}',extra=['-fno-builtin'])
        names=[]
        for reference in [False,True]:
            image=Pe(self.mlink([obj,lib],['/wrap:abs','/include:__wrap_abs','/WX'],reference=reference))
            names.append({name for _,name in image.imports().values()})
            self.assertEqual(image.directory(5)[1],0)
        self.assertEqual(names[0],names[1])
        self.assertEqual(names[0],{'__wrap_abs'})

    def test_f559_gnu_noinhibit_preserves_bfd_undefined_relocations(self):
        obj=self.obj('undefined','extern int missing;int *p=&missing;int mainCRTStartup(void){return 0;}')
        output=self.root/'undefined.exe'
        result=self.tool([self.root/'ld','-m','i386pep','-e','mainCRTStartup',obj,'--noinhibit-exec','-o',output])
        self.assertIn(b'undefined',result.stderr)
        image=Pe(output)
        self.assertEqual(image.integer(image.sections[b'.data'][1]),image.base+image.sections[b'.data'][1])
        if reference := os.environ.get('BALD_REFERENCE_PE_GNU'):
            gnu=self.root/'gnu-undefined.exe'
            result=self.tool([reference,'-m','i386pep','-e','mainCRTStartup',obj,'--noinhibit-exec','-o',gnu])
            self.assertIn(b'undefined',result.stderr)
            Pe(gnu)  # BFD also writes a parseable partial image and exits successfully.
        self.tool([self.root/'ld','-m','i386pep','-e','mainCRTStartup',obj,'-o',self.root/'reject.exe'],ok=False)
        for extra in ['--error-unresolved-symbols','--warn-unresolved-symbols']:
            for tool in [self.root/'ld',*([reference] if reference else [])]:
                self.tool([tool,'-m','i386pep','-e','mainCRTStartup',obj,'--noinhibit-exec',extra,'-o',output])

    def test_f559_absolute_relative_and_addend_sites_follow_output_section(self):
        for bits in [32,64]:
            prefix='_' if bits==32 else ''
            word='.long' if bits==32 else '.quad'
            triple='i686-w64-windows-gnu' if bits==32 else 'x86_64-w64-windows-gnu'
            mode='i386pe' if bits==32 else 'i386pep'
            assembly=self.root/'partial.s'
            assembly.write_text(f'.text\n.globl {prefix}mainCRTStartup\n{prefix}mainCRTStartup: call {prefix}missing\nret\n.globl zero\n.set zero,0\n.data\n{word} {prefix}missing\n{word} {prefix}missing+5\n.rva {prefix}missing\n.secrel32 {prefix}missing\n.secidx {prefix}missing\n{word} zero\n.section .one,"dw"\n{word} {prefix}missing+3\n')
            obj=self.root/'partial.o'
            self.tool(['clang-18','-target',triple,'-c',assembly,'-o',obj])
            pre=self.root/'prefix.s'
            pre.write_text('.text\n.fill 16,1,0x90\n.data\n'+word+' 0x1234\n.section .one,"dw"\n'+word+' 0x1234\n')
            first=self.root/'prefix.o'
            self.tool(['clang-18','-target',triple,'-c',pre,'-o',first])
            reference=os.environ.get('BALD_REFERENCE_PE_GNU32' if bits==32 else 'BALD_REFERENCE_PE_GNU')
            for tool in [self.root/'ld',*([reference] if reference else [])]:
                output=self.root/'partial.exe'
                self.tool([tool,'-m',mode,'-e',prefix+'mainCRTStartup','--noinhibit-exec',first,obj,'-o',output])
                image=Pe(output);width=bits//8
                text=image.sections[b'.text'][1]
                entry=struct.unpack_from('<I',image.data,image.nt+24+16)[0]
                displacement=int.from_bytes(image.memory[entry+1:entry+5],'little',signed=True)
                self.assertEqual(entry+5+displacement,text)
                data=image.sections[b'.data'][1];at=data+width
                self.assertEqual(image.integer(at,width),image.base+data)
                self.assertEqual(image.integer(at+width,width),image.base+data+5)
                self.assertEqual(image.integer(at+2*width,4),data)
                self.assertEqual(image.integer(at+2*width+4,4),(data-text if bits==32 else image.base+data)&0xffffffff)
                self.assertEqual(image.integer(at+2*width+8,2),0)
                self.assertEqual(image.integer(at+2*width+10,width),0)
                one=image.sections[b'.one'][1]
                self.assertEqual(image.integer(one+width,width),image.base+one+3)
                symbols=self.tool(['llvm-nm-18',output]).stdout
                self.assertRegex(symbols,rb'(?m) U '+prefix.encode()+rb'missing$')
                sites=image.rebase(0x400000)
                self.assertIn(at,sites)
                self.assertEqual(image.integer(at,width),image.base+data)

    def test_f572_manifest_uac_only_uses_last_option(self):
        obj=self.obj('entry','int mainCRTStartup(void){return 0;}','x86_64-pc-windows-msvc')
        cases=[(['/manifestuac:no',"/manifestuac:level='requireAdministrator'"],b'requireAdministrator',b'false'),(["/manifestuac:level='requireAdministrator'","/manifestuac:uiAccess='true'"],b'asInvoker',b'true'),(['/manifestuac:no','/manifestuac:'],b'asInvoker',b'false')]
        for flags,level,access in cases:
            for reference in [False,True]:
                output=self.mlink([obj],['/manifest',*flags],reference=reference)
                text=Path(str(output)+'.manifest').read_bytes()
                self.assertIn(b'trustInfo',text)
                self.assertIn(level,text)
                element=next(e for e in ET.fromstring(text).iter() if e.tag.endswith('requestedExecutionLevel'))
                self.assertEqual(element.attrib, {'level':level.decode(), 'uiAccess':access.decode()})

    def test_f575_empty_joined_options_are_accepted(self):
        obj=self.obj('entry','int mainCRTStartup(void){return 0;}','x86_64-pc-windows-msvc')
        options='libpath defaultlib implib pdbaltpath manifestfile manifestdependency manifestuac natvis wholearchive ignore pdbsourcepath print-symbol-order lldltocache discard-section winsysroot exclude-symbols includeoptional includeglob dwodir pdbstripped linkrepro pdbpagesize lto-obj-path winsdkdir vctoolsdir diasdkdir pdbstream arm64xsameaddress defarm64native wrap'.split()
        for option in options:
            with self.subTest(option=option):
                for reference in [False,True]:
                    self.mlink([obj],['/'+option+':'],reference=reference)

        for option in ['winsysroot','vctoolsdir','winsdkdir','diasdkdir']:
            for reference in [False,True]:
                self.mlink([obj],['/'+option+':missing-sdk','/'+option+':'],reference=reference)

    def test_f576_warning_policy_controls_wx(self):
        obj=self.obj('entry','int mainCRTStartup(void){return 0;}','x86_64-pc-windows-msvc')
        order=self.root/'order.txt'
        order.write_text('missing_order\n')
        cases=[(['/order:@'+str(order)],False),(['/order:@'+str(order),'/ignore:4037'],True),(['/aligncomm:zz,2'],False),(['/align:4096'],False),(['/align:4096','/driver'],True),(['/incremental','/opt:ref'],False),(['/incremental','/opt:noref'],True)]
        for flags,ok in cases:
            with self.subTest(flags=flags):
                for reference in [False,True]:
                    self.mlink([obj],['/WX',*flags],reference=reference,ok=ok)

    def test_f576_ignore_missing_type_server_debug_warning(self):
        assembly=self.root/'typeserver.s'
        assembly.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: xor %eax,%eax\nret\n.section .debug$T,"dr"\n.long 4\n.short 34\n.short 0x1515\n.zero 16\n.long 1\n.asciz "missing.pdb"\n')
        obj=self.root/'typeserver.obj'
        self.tool(['clang-18','-target','x86_64-pc-windows-msvc','-c',assembly,'-o',obj])
        for ignore in [False,True]:
            for reference in [False,True]:
                self.mlink([obj],['/debug','/WX',*(['/ignore:4099'] if ignore else [])],reference=reference,ok=ignore)

    def test_f577_invalid_lld_link_options_and_ctor_synthetics(self):
        obj=self.obj('entry','int mainCRTStartup(void){return 0;}','x86_64-pc-windows-msvc')
        for reference in [False,True]:
            self.mlink([obj],['/subsystem:windowsce'],reference=reference,ok=False)
        definition=self.root/'sections.def'
        definition.write_text('LIBRARY d.dll\nSECTIONS\n.data READ WRITE SHARED\n')
        for reference in [False,True]:
            self.mlink([obj],['/dll','/noentry','/def:'+str(definition)],reference=reference,ok=False)
        arm=self.obj('arm','int mainCRTStartup(void){return 0;}','aarch64-pc-windows-msvc')
        for reference in [False,True]:
            self.mlink([arm],['/functionpadmin'],reference=reference,ok=False)
            self.mlink([arm],['/functionpadmin:8'],reference=reference)
        for name in ['__CTOR_LIST__','__DTOR_LIST__']:
            obj=self.obj('ctors',f'extern int {name};int *volatile p=&{name};int mainCRTStartup(void){{return 0;}}','x86_64-pc-windows-msvc')
            for reference in [False,True]:
                self.mlink([obj],reference=reference,ok=False)
                self.mlink([obj],['/lldmingw'],reference=reference)

    def test_f577_header_aliases_and_pseudo_bounds_follow_personality(self):
        for name in ['__image_base__','___ImageBase','__RUNTIME_PSEUDO_RELOC_LIST__','__RUNTIME_PSEUDO_RELOC_LIST_END__']:
            obj=self.obj('symbols',f'extern int {name};int *volatile p=&{name};int mainCRTStartup(void){{return 0;}}','x86_64-pc-windows-msvc')
            for reference in [False,True]:
                self.mlink([obj],reference=reference,ok=False)
                self.mlink([obj],['/lldmingw'],reference=reference,ok=name.startswith('__RUNTIME'))
                self.link([obj],reference=reference,ok=name!='___ImageBase')
        for triple in ['x86_64-pc-windows-msvc','i686-pc-windows-msvc']:
            obj=self.obj('imagebase','extern int __ImageBase;int *volatile p=&__ImageBase;int mainCRTStartup(void){return 0;}',triple)
            for reference in [False,True]:
                self.mlink([obj],reference=reference)

if __name__ == '__main__':
    unittest.main()
