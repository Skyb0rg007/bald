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
    def tool(self,command,env=None):
        environment=dict(os.environ,BALD_CACHE='off');environment.pop('LINK',None);environment.pop('_LINK_',None)
        environment.update(env or {})
        result=subprocess.run(list(map(str,command)),cwd=self.root,env=environment,capture_output=True,timeout=120)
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
