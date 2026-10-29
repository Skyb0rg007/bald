#!/usr/bin/env python3
"""Whole-frontend regressions for the frozen 2026-10-29 argument scope."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tarfile
import unittest

PARSER=argparse.ArgumentParser(description=__doc__)
PARSER.add_argument('--bin-dir',type=Path,required=True)
PARSER.add_argument('--reference-dir',type=Path,default=Path('/root/projects/bald/target/reference-lld/7adf2479d6108373'))
PARSER.add_argument('--work',type=Path)
PARSER.add_argument('--report',type=Path)
PARSER.add_argument('--reference-only',action='store_true')
ARGS,REST=PARSER.parse_known_args()
ARGS.bin_dir=ARGS.bin_dir.resolve()
ARGS.work=(ARGS.work or Path(tempfile.mkdtemp(prefix='bald-open41-args-'))).resolve()
ARGS.work.mkdir(parents=True,exist_ok=True)
DESTINATION=ARGS.report or ARGS.work/'report.json'
MANIFEST=json.loads((ARGS.bin_dir/'artifacts.json').read_text())
def digest(path):
    with Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
IDENTITIES={name:digest(ARGS.bin_dir/name) for name in MANIFEST['binaries']}
assert all(IDENTITIES[name]==row['sha256'] for name,row in MANIFEST['binaries'].items())
REPORT=dict(source=MANIFEST['source'],status='running',binaries=IDENTITIES,harness_sha256=digest(__file__),cases=[],reference_only=ARGS.reference_only)
def save():DESTINATION.write_text(json.dumps(REPORT,indent=2)+'\n')

class Arguments(unittest.TestCase):
    def setUp(self):
        self.root=ARGS.work/self._testMethodName;self.root.mkdir(parents=True,exist_ok=True)
    def tool(self,command,env=None,cwd=None):
        environment=dict(os.environ,BALD_CACHE='off');environment.pop('LINK',None);environment.pop('_LINK_',None)
        environment.update(env or {})
        result=subprocess.run(list(map(str,command)),cwd=cwd or self.root,env=environment,capture_output=True,timeout=120)
        REPORT['cases'].append(dict(test=self._testMethodName,command=list(map(str,command)),environment=env or {},exit=result.returncode,stderr=result.stderr.decode(errors='replace')));save()
        return result
    def good(self,command,env=None):
        result=self.tool(command,env);self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'));return result
    def obj(self,name,source,target='x86_64-linux-gnu'):
        path=self.root/(name+'.s');path.write_text(source);out=path.with_suffix('.o')
        self.good(['clang','--target='+target,'-c',path,'-o',out]);return out
    def driver(self,flavor,binary):
        folder=self.root/binary;folder.mkdir(exist_ok=True);path=folder/flavor
        if not path.exists():path.symlink_to(ARGS.bin_dir/binary)
        return [path,'--no-fork','--threads=1']
    def test_f1243_remap_equals_and_reproducer_round_trip(self):
        payload=b'payload\0\xffbinary'
        for flavor in ['ld','ld.lld']:
            routes=[('reference',['/usr/bin/ld' if flavor=='ld' else ARGS.reference_dir/flavor])]
            if not ARGS.reference_only:routes.extend((binary,self.driver(flavor,binary)) for binary in ['bald-elf','bald'])
            for route,driver in routes:
                for file_rule in [False,True]:
                    chosen=self.root/('chosen.bin' if file_rule else 'chosen=payload.bin');chosen.write_bytes(payload)
                    rule='missing.bin='+chosen.name;remaps=self.root/'rules.txt';remaps.write_text(rule+'\n')
                    option=['--remap-inputs-file='+str(remaps)] if file_rule else ['--remap-inputs='+rule]
                    output=self.root/f'{route}-{flavor}-{file_rule}.o'
                    result=self.tool([*driver,'-m','elf_x86_64','-r','-b','binary',*option,'missing.bin','-o',output])
                    if flavor=='ld.lld' and not file_rule:
                        self.assertNotEqual(result.returncode,0);self.assertIn(b'remap',result.stderr.lower());continue
                    self.assertEqual(result.returncode,0,result.stderr)
                    raw=output.with_suffix('.bin');self.good(['objcopy','-j','.data','-O','binary',output,raw]);self.assertEqual(raw.read_bytes(),payload)
        if ARGS.reference_only:return
        # Escaped '=' in a generated glob is Bald's exact-replay grammar;
        # pinned LLD rejects all multiple-'=' spellings, including this one.
        for flavor in ['ld','ld.lld']:
            for binary in ['bald-elf','bald']:
                driver=self.driver(flavor,binary)
                for index,name in enumerate(['a=b.bin','glob[*?]=é.bin',r'back\slash=part.bin']):
                    source=self.root/name;source.write_bytes(payload+bytes([index]))
                    stem=f'repro-{flavor}-{binary}-{index}';archive=self.root/(stem+'.tar');output=self.root/(stem+'.o')
                    self.good([*driver,'-m','elf_x86_64','-r','-b','binary',name,'--reproduce='+str(archive),'-o',output.name])
                    expected=output.read_bytes();source.rename(source.with_name(source.name+'.removed'))
                    extracted=self.root/(stem+'-unpacked');extracted.mkdir()
                    with tarfile.open(archive) as tar:tar.extractall(extracted,filter='data')
                    replay=extracted/stem
                    result=self.tool([*driver,'@response.txt'],cwd=replay);self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual((replay/output.name).read_bytes(),expected)

    def test_f1244_lld_response_quoting_modes_and_arity(self):
        source='.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n'
        windows=self.obj("apostrophe's",source);posix=self.obj('posix space',source)
        routes=[('reference',[ARGS.reference_dir/'ld.lld'])]
        if not ARGS.reference_only:
            routes.extend((binary,self.driver('ld.lld',binary)) for binary in ['bald-elf','bald'])
            routes.append(('flavor',[ARGS.bin_dir/'bald','-flavor','gnu','--no-fork','--threads=1']))
        for route,driver in routes:
            for mode,obj in [('windows',windows),('posix',posix)]:
                inner=self.root/(mode+'-inner.rsp');inner.write_text(obj.name if mode=='windows' else '"'+obj.name+'"')
                outer=self.root/(mode+'-outer.rsp');outer.write_text('@'+inner.name)
                for spelling in [["--rsp-quoting="+mode],["--rsp-quoting",mode]]:
                    output=self.root/(route+'-'+mode+'.elf');self.good([*driver,*spelling,'@'+outer.name,'-o',output]);self.good([output])
            for flags in [['--rsp-quoting=bogus'],['--rsp-quoting','bogus'],['--rsp-quoting']]:
                result=self.tool([*driver,*flags]);self.assertNotEqual(result.returncode,0)
        gnu=[('reference',['/usr/bin/ld'])]
        if not ARGS.reference_only:gnu.extend((binary,self.driver('ld',binary)) for binary in ['bald-elf','bald'])
        for route,driver in gnu:
            for flags in [['--rsp-quoting=posix'],['--rsp-quoting=windows'],['--rsp-quoting','posix']]:
                result=self.tool([*driver,*flags,posix,'-o',self.root/'gnu-negative']);self.assertNotEqual(result.returncode,0)
                self.assertIn(b'unrecognized option',result.stderr.lower())

    def test_f1256_gnu_partial_link_does_not_extract_backward_archive(self):
        user=self.obj('user','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.data\n.quad xa\n.section .note.GNU-stack,"",@progbits\n')
        member=self.obj('member','.text\n.globl archive_ctor\narchive_ctor:ret\n.data\n.globl xa\nxa:.quad 0x111\n.section .init_array,"aw"\n.quad archive_ctor\n.section .note.GNU-stack,"",@progbits\n')
        replacement=self.obj('replacement','.data\n.globl xa\nxa:.quad 0x222\n.section .note.GNU-stack,"",@progbits\n')
        archive=self.root/'libmember.a';self.good(['ar','rcs',archive,member])
        for flavor in ['ld','ld.lld']:
            routes=[('reference',['/usr/bin/ld' if flavor=='ld' else ARGS.reference_dir/flavor])]
            if not ARGS.reference_only:routes.extend((binary,self.driver(flavor,binary)) for binary in ['bald-elf','bald'])
            for route,driver in routes:
                for order in ['backward','forward','group']:
                    inputs=[archive,user] if order=='backward' else [user,archive]
                    if order=='group':inputs=['--start-group',archive,user,'--end-group']
                    output=self.root/f'{flavor}-{route}-{order}.o';self.good([*driver,'-r',*inputs,'-o',output])
                    symbols=self.good(['nm',output]).stdout
                    extracted=flavor=='ld.lld' or order!='backward'
                    self.assertEqual(b'archive_ctor' in symbols,extracted)
                    self.assertEqual(b' U xa' in symbols,not extracted)
                    final=self.root/f'{flavor}-{route}-{order}.elf'
                    if not extracted:
                        self.good([*driver,output,replacement,'-o',final]);self.good([final])
                    else:
                        self.assertNotEqual(self.tool([*driver,output,replacement,'-o',final]).returncode,0)

    def elf_routes(self,flavor):
        routes=[('reference',['/usr/bin/ld' if flavor=='ld' else ARGS.reference_dir/flavor])]
        if not ARGS.reference_only:routes.extend((binary,self.driver(flavor,binary)) for binary in ['bald-elf','bald'])
        return routes
    def facts(self,output):
        result=self.good(['nm',output]).stdout.decode();symbols={}
        for line in result.splitlines():
            fields=line.split()
            if len(fields)==3:symbols[fields[2]]=(int(fields[0],16),fields[1])
            elif len(fields)==2:symbols[fields[1]]=(None,fields[0])
        xa=symbols.get('xa')
        return dict(ctor='archive_ctor' in symbols,xa_kind=xa[1] if xa else None,
                    absolute=xa[0] if xa and xa[1].upper()=='A' else None)
    def archive_fixture(self):
        user=self.obj('user','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.data\n.quad xa\n.section .note.GNU-stack,"",@progbits\n')
        member=self.obj('member','.text\n.globl archive_ctor\narchive_ctor:ret\n.data\n.globl xa\nxa:.quad 0x111\n.section .init_array,"aw"\n.quad archive_ctor\n.section .note.GNU-stack,"",@progbits\n')
        archive=self.root/'libmember.a';self.good(['ar','rcs',archive,member]);return user,archive
    def test_f1253_explicit_providers_observe_opening_demand(self):
        user,archive=self.archive_fixture()
        scripts=['SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } .init_array : { *(.init_array) } PROVIDE(xa = 0x1234); }',
                 'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) PROVIDE(xa = 0x1234); } .init_array : { *(.init_array) } }',
                 'SECTIONS { PROVIDE(xa = 0x1234); } INSERT AFTER .text;']
        for flavor in ['ld','ld.lld']:
            for index,text in enumerate(scripts):
                script=self.root/f'provider-{index}.ld';script.write_text(text)
                for order in ['before','middle','after']:
                    inputs=['-T',script,user,archive] if order=='before' else [user,'-T',script,archive] if order=='middle' else [user,archive,'-T',script]
                    expected=None
                    for route,driver in self.elf_routes(flavor):
                        out=self.root/f'{flavor}-{route}-{index}-{order}.elf';self.good([*driver,*inputs,'-o',out]);facts=self.facts(out)
                        if expected is None:
                            expected=facts;self.assertEqual(facts['ctor'],flavor=='ld.lld' or order!='middle')
                        self.assertEqual(facts,expected);self.good([out])
    def test_f1254_implicit_assignments_are_positional_definitions(self):
        user,archive=self.archive_fixture()
        statements=['xa = 0x1234;', 'HIDDEN(xa = 0x1234);','PROVIDE(xa = 0x1234);','PROVIDE_HIDDEN(xa = 0x1234);',
                    'SECTIONS { PROVIDE(xa = 0x1234); } INSERT AFTER .text;']
        for flavor in ['ld','ld.lld']:
            for index,text in enumerate(statements):
                script=self.root/f'assignment-{index}.ld';script.write_text(text)
                for order in ['before','middle','after']:
                    inputs=[script,user,archive] if order=='before' else [user,script,archive] if order=='middle' else [user,archive,script]
                    expected=None
                    for route,driver in self.elf_routes(flavor):
                        out=self.root/f'{flavor}-{route}-{index}-{order}.elf';self.good([*driver,*inputs,'-o',out]);facts=self.facts(out)
                        if expected is None:expected=facts
                        self.assertEqual(facts,expected);self.good([out])
    def test_f1257_implicit_extern_keeps_weakness_and_gc_roots(self):
        _,archive=self.archive_fixture()
        for binding in ['.weak xa', '.globl xa']:
            user=self.obj('weak' if binding.startswith('.weak') else 'strong',binding+'\n.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.data\n.quad xa\n.section .note.GNU-stack,"",@progbits\n')
            script=self.root/'extern.ld';script.write_text('EXTERN(xa)')
            for flavor in ['ld','ld.lld']:
                for order in ['before','middle','after']:
                    inputs=[script,user,archive] if order=='before' else [user,script,archive] if order=='middle' else [user,archive,script]
                    for gc in [False,True]:
                        expected=None
                        for route,driver in self.elf_routes(flavor):
                            out=self.root/f'{flavor}-{route}-{binding[1:5]}-{order}-{gc}.elf';self.good([*driver,*(['--gc-sections'] if gc else []),*inputs,'-o',out]);facts=self.facts(out)
                            if flavor=='ld' and binding=='.weak xa' and not facts['ctor']:
                                # GNU omits this unused UND WEAK, whereas the frozen
                                # Bald baseline already retained it without EXTERN.
                                # Check the binding and relocated value, not optional
                                # static symbol-table membership.
                                self.assertIn(facts['xa_kind'],[None,'w'])
                                if facts['xa_kind']=='w':
                                    rows=self.good(['readelf','--wide','--symbols',out]).stdout.decode().splitlines()
                                    row=next(line for line in rows if line.split()[-1:] == ['xa'])
                                    self.assertIn('WEAK',row);self.assertIn('UND',row)
                                raw=out.with_suffix('.data.bin')
                                self.good(['objcopy','-j','.data','-O','binary',out,raw])
                                self.assertEqual(raw.read_bytes(),b'' if gc else bytes(8))
                                facts=dict(facts,xa_kind='undefined-weak')
                            if expected is None:expected=facts
                            self.assertEqual(facts,expected);self.good([out])
        # A later weak definition is still an EXTERN GC root; the earlier weak
        # undefined must not be promoted merely to preserve its section.
        weak=self.obj('weak-reference','.weak xa\n.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.data\n.quad xa\n.section .note.GNU-stack,"",@progbits\n')
        for kind in ['.weak','.globl']:
            definition=self.obj('later-'+kind[1:],kind+' xa\n.section .keep,"aw"\nxa:.quad 17\n.section .note.GNU-stack,"",@progbits\n')
            for order in ['before','after']:
                script=self.root/'extern.ld';script.write_text('EXTERN(xa)')
                inputs=[weak,script,definition] if order=='before' else [weak,definition,script]
                expected=None
                for route,driver in self.elf_routes('ld'):
                    out=self.root/f'gc-{route}-{kind[1:]}-{order}.elf';self.good([*driver,'--gc-sections',*inputs,'-o',out]);facts=self.facts(out)
                    if expected is None:expected=facts;self.assertIsNotNone(facts['xa_kind'])
                    self.assertEqual(facts,expected)
        # A GNU expression lookup also preserves a pre-existing weak undefined.
        for flavor in ['ld','ld.lld']:
            for route,driver in self.elf_routes(flavor):
                out=self.root/f'alias-{flavor}-{route}.elf'
                result=self.tool([*driver,weak,'--defsym=zz=xa',archive,'-o',out])
                if flavor=='ld':
                    message=result.stderr.lower()
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn(b'xa',message);self.assertIn(b'undefined',message)
                    self.assertTrue(b'target symbol' in message or b'undefined symbol' in message)
                    self.assertNotIn(b'unknown argument',message)
                else:
                    self.assertEqual(result.returncode,0,result.stderr);self.assertTrue(self.facts(out)['ctor'])

        # Already-defined expression lookups must not manufacture a second
        # archive demand merely because an earlier object was weak.
        strong=self.obj('strong-expression','.data\n.globl xa\nxa:.quad 7\n.section .note.GNU-stack,"",@progbits\n')
        for order in ['before','after']:
            inputs=[weak,strong,'--defsym=zz=xa',archive] if order=='before' else [weak,'--defsym=zz=xa',strong,archive]
            for route,driver in self.elf_routes('ld'):
                out=self.root/f'defined-expression-{route}-{order}.elf'
                self.good([*driver,*inputs,'-o',out]);self.assertFalse(self.facts(out)['ctor']);self.good([out])

    def test_f1261_implicit_entry_does_not_extract_gnu_archive(self):
        user=self.obj('start','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        member=self.obj('entry','.globl xe,archive_ctor\nxe:mov $60,%eax;mov $19,%edi;syscall\narchive_ctor:ret\n.section .init_array,"aw"\n.quad archive_ctor\n.section .note.GNU-stack,"",@progbits\n')
        archive=self.root/'libentry.a';self.good(['ar','rcs',archive,member]);script=self.root/'entry.ld';script.write_text('ENTRY(xe)')
        for flavor in ['ld','ld.lld']:
            for mode in ['implicit','explicit','override']:
                inputs=[user,script,archive] if mode=='implicit' else [user,'-T',script,archive]
                if mode=='override':inputs=[*inputs,'-e','_start']
                expected=None
                for route,driver in self.elf_routes(flavor):
                    out=self.root/f'{flavor}-{route}-{mode}.elf';r=self.good([*driver,'-Ttext=0x401000',*inputs,'-o',out]);facts=self.facts(out);facts['exit']=self.tool([out]).returncode
                    if expected is None:
                        expected=facts
                        self.assertEqual(facts['ctor'],mode=='explicit' or mode=='implicit' and flavor=='ld.lld')
                    self.assertEqual(facts,expected)

    def test_positional_script_cache_null_edit_and_fresh(self):
        if ARGS.reference_only:self.skipTest('candidate cache contract; reference semantics covered above')
        user,archive=self.archive_fixture()
        weak=self.obj('cached-weak','.weak xa\n.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.data\n.quad xa\n.section .note.GNU-stack,"",@progbits\n')
        entry_user=self.obj('cached-entry','.globl _start,later_entry\n_start:mov $60,%eax;xor %edi,%edi;syscall\nlater_entry:mov $60,%eax;mov $3,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        entry_member=self.obj('cached-entry-member','.globl xe,archive_ctor\nxe:ret\narchive_ctor:ret\n.section .init_array,"aw"\n.quad archive_ctor\n.section .note.GNU-stack,"",@progbits\n')
        entry_archive=self.root/'libcachedentry.a';self.good(['ar','rcs',entry_archive,entry_member])
        policies=[('F1253',user,archive,True,'SECTIONS { PROVIDE(xa = 0x1234); } INSERT AFTER .text;','SECTIONS { PROVIDE(xa = 0x2345); } INSERT AFTER .text;'),
                  ('F1254',user,archive,False,'xa = 0x1234;','xa = 0x2345;'),
                  ('F1257',weak,archive,False,'EXTERN(xa)','EXTERN(xa archive_ctor)'),
                  ('F1261',entry_user,entry_archive,False,'ENTRY(xe)','ENTRY(later_entry)')]
        for flavor in ['ld','ld.lld']:
            for binary in ['bald-elf','bald']:
                for issue,obj,library,explicit,before,after in policies:
                    folder=self.root/f'{flavor}-{binary}-{issue}';folder.mkdir();script=folder/'script.ld';script.write_text(before)
                    output=folder/'out';driver=self.driver(flavor,binary);cache=folder/'cache';env={'BALD_CACHE':str(cache)}
                    inputs=[obj,*(['-T',script] if explicit else [script]),library]
                    flags=['--build-id=none','-Ttext=0x401000']
                    command=[*driver,'--stats','--incremental','--spare-program-headers=4',*flags,*inputs,'-o',output]
                    self.good(command,env);first=output.read_bytes()
                    r=self.good(command,env);self.assertIn(b'null-link:',r.stderr);self.assertEqual(output.read_bytes(),first)
                    script.write_text(after)
                    r=self.good(command,env);self.assertNotIn(b'null-link:',r.stderr)
                    edited=output.read_bytes()
                    r=self.good(command,env);self.assertIn(b'null-link:',r.stderr);self.assertEqual(output.read_bytes(),edited)
                    fresh=folder/'fresh';fresh.mkdir();fresh_output=fresh/'out'
                    self.good([*command[:-1],fresh_output],{'BALD_CACHE':str(fresh/'cache')});self.assertEqual(fresh_output.read_bytes(),edited)
                    reference=['/usr/bin/ld' if flavor=='ld' else ARGS.reference_dir/flavor]
                    oracle=folder/'oracle';self.good([*reference,*flags,*inputs,'-o',oracle]);self.assertEqual(self.facts(output),self.facts(oracle))
                    self.assertEqual(self.tool([output]).returncode,self.tool([oracle]).returncode)
                    # Restore the original script: the already-retained generation
                    # must return to its original bindings and complete output.
                    script.write_text(before);r=self.good(command,env);self.assertNotIn(b'null-link:',r.stderr)
                    self.assertEqual(output.read_bytes(),first)

    def test_f1275_link_environment_precedes_command_line(self):
        obj=self.obj('entry','.text\n.globl mainCRTStartup\nmainCRTStartup:ret\n','x86_64-pc-windows-msvc')
        routes=[('reference',[ARGS.reference_dir/'lld-link'])]
        if not ARGS.reference_only:
            routes.extend([('native',self.driver('lld-link','bald-pe')),('universal',self.driver('lld-link','bald')),('flavor',[ARGS.bin_dir/'bald','-flavor','link','--no-fork','--threads=1'])])
        response=self.root/'command options.rsp';response.write_text('/stack:0x900000 /base:0x190000000')
        policies=[({'_LINK_':'/stack:0x300000 /base:0x160000000'},['/stack:0x500000','/base:0x180000000'],(0x500000,0x180000000)),
                  ({'LINK':'/stack:0x300000 /base:0x160000000','_LINK_':'/stack:0x600000 /base:0x170000000'},[],(0x300000,0x160000000)),
                  ({'LINK':'','_LINK_':''},['/stack:0x700000','/base:0x180000000'],(0x700000,0x180000000)),
                  ({'LINK':'/stack:0x300000 /base:0x160000000'},[],(0x300000,0x160000000)),
                  ({'LINK':'/out:"environment name.exe" /stack:0x300000','_LINK_':'/out:"other name.exe" /stack:0x600000'},['@'+str(response)],(0x900000,0x190000000))]
        for route,driver in routes:
            for index,(env,flags,expected) in enumerate(policies):
                with self.subTest(route=route,policy=index):
                    out=self.root/f'{route}-{index}.exe'
                    self.good([*driver,'/nodefaultlib','/subsystem:console',obj,*flags,'/out:'+str(out)],env)
                    data=out.read_bytes();pe=struct.unpack_from('<I',data,0x3c)[0];optional=pe+24
                    self.assertEqual(data[pe:pe+4],b'PE\0\0');self.assertEqual(struct.unpack_from('<H',data,optional)[0],0x20b)
                    self.assertEqual((struct.unpack_from('<Q',data,optional+72)[0],struct.unpack_from('<Q',data,optional+24)[0]),expected)
                    self.assertFalse((self.root/'environment name.exe').exists())
                    self.assertFalse((self.root/'other name.exe').exists())
        # Non-COFF frontends must never consume LINK or _LINK_.
        elf=self.obj('elf','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        if not ARGS.reference_only:
            for binary in ['bald-elf','bald']:
                out=self.root/(binary+'.elf');self.good([*self.driver('ld',binary),elf,'-o',out],{'LINK':'/unsupported-link-environment','_LINK_':'/also-unsupported'})
                self.good([out])

if __name__=='__main__':
    result=unittest.main(argv=[sys.argv[0],*REST],exit=False).result
    REPORT['status']='passed' if result.wasSuccessful() else 'failed';REPORT['tests_run']=result.testsRun
    REPORT['binaries_after']={name:digest(ARGS.bin_dir/name) for name in IDENTITIES};assert REPORT['binaries_after']==IDENTITIES
    save();raise SystemExit(not result.wasSuccessful())
