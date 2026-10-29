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
