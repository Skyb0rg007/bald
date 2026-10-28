#!/usr/bin/env python3
"""Executable regressions for the frozen oldest50 argument/LTO/report scope."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf

PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument('--bin-dir', type=Path, required=True)
PARSER.add_argument('--reference-dir', type=Path, default=Path('/root/projects/bald/target/reference-lld/7adf2479d6108373'))
PARSER.add_argument('--work', type=Path)
PARSER.add_argument('--report', type=Path)
ARGS, REST = PARSER.parse_known_args()
ARGS.bin_dir = ARGS.bin_dir.resolve()
ARGS.work = (ARGS.work or Path(tempfile.mkdtemp(prefix='bald-oldest50-args-'))).resolve()
ARGS.work.mkdir(parents=True, exist_ok=True)
DESTINATION = ARGS.report or ARGS.work / 'report.json'
MANIFEST = json.loads((ARGS.bin_dir / 'artifacts.json').read_text())


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


IDENTITIES = {name:digest(ARGS.bin_dir/name) for name in MANIFEST['binaries']}
assert all(IDENTITIES[name] == row['sha256'] for name,row in MANIFEST['binaries'].items())
REPORT = dict(source=MANIFEST['source'], status='running', binaries=IDENTITIES,
              harness_sha256=digest(__file__), cases=[], tests=[])


def save():
    DESTINATION.write_text(json.dumps(REPORT, indent=2)+'\n')


class Arguments(unittest.TestCase):
    def setUp(self):
        self.root = ARGS.work / self._testMethodName
        self.root.mkdir(parents=True, exist_ok=True)
        self.drivers = self.root / 'drivers'
        self.drivers.mkdir(exist_ok=True)
        for flavor,binary in [('ld','bald-elf'),('ld.lld','bald-elf'),('ld64.lld','bald-macho'),('wasm-ld','bald-wasm')]:
            path=self.drivers/flavor
            if path.is_symlink():path.unlink()
            path.symlink_to(ARGS.bin_dir/binary)

    def tool(self, command, *, cache=False):
        result=subprocess.run(list(map(str,command)),cwd=self.root,capture_output=True,timeout=120,
                              env=dict(os.environ,BALD_CACHE=str(self.root/'cache') if cache else 'off'))
        REPORT['cases'].append(dict(test=self._testMethodName,command=list(map(str,command)),exit=result.returncode,
                                    stderr=result.stderr.decode(errors='replace')))
        save()
        return result

    def obj(self,name,source,target='x86_64-linux-gnu',flags=()):
        path=self.root/(name+'.s');path.write_text(source)
        obj=path.with_suffix('.o')
        result=self.tool(['clang','--target='+target,*flags,'-c',path,'-o',obj])
        self.assertEqual(result.returncode,0,result.stderr)
        return obj

    def link(self,flavor,objects,flags=(),*,reference=False,label='out',cache=False):
        binary=(getattr(self,'gnu','/usr/bin/ld') if flavor=='ld' else ARGS.reference_dir/flavor) if reference else self.drivers/flavor
        control=(getattr(self,'gnu_flags',[]) if flavor=='ld' else []) if reference else ['--no-fork','--threads=1','--stats']
        if cache and not reference:control+=['--incremental','--spare-program-headers=4']
        output=self.root/label
        result=self.tool([binary,*control,*flags,*objects,'-o',output],cache=cache)
        return result,output

    def good(self,*args,**kwargs):
        result,path=self.link(*args,**kwargs)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        return path

    def test_f1057_gnu_equals_is_long_candidate_before_joined_short(self):
        obj=self.obj('start','.globl _start\n_start:ret\n.section .note.GNU-stack,"",@progbits\n')
        for reference in [True,False]:
            for flag in ['-o=out','-e=f','-u=g','-h=x','-f=x']:
                with self.subTest(reference=reference,flag=flag):
                    result,_=self.link('ld',[obj],[flag],reference=reference)
                    self.assertNotEqual(result.returncode,0,result.stderr)
            for flag in ['-b=sha1','-ofoo=bar','-eNTRy=f','-L=x']:
                self.good('ld',[obj],[flag],reference=reference)
            for flag in ['-o=out','-e=f','-u=g','-h=x']:
                self.good('ld.lld',[obj],[flag],reference=reference)
        self.assertFalse((self.root/'=out').exists())

    def test_f1068_gnu_require_defined_vocabulary_and_missing_diagnostic(self):
        obj=self.obj('start','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        for reference in [True,False]:
            for flags in [['--require-defined=_start'],['--require-defined','_start']]:
                path=self.good('ld',[obj],flags,reference=reference)
                self.assertEqual(self.tool([path]).returncode,0)
            for flags in [['--require-defined=missing'],['--require-defined','missing']]:
                result,_=self.link('ld',[obj],flags,reference=reference)
                self.assertNotEqual(result.returncode,0)
                text=result.stderr.decode().lower()
                self.assertIn('missing',text)
                self.assertTrue('required' in text or 'require-defined' in text,text)
                self.assertNotIn('unknown argument',text)
                self.assertNotIn('unrecognized option',text)
            result,_=self.link('ld.lld',[obj],['--require-defined=_start'],reference=reference)
            self.assertNotEqual(result.returncode,0)

    def test_f1064_lld_image_bases_and_low_section_addresses(self):
        for target,big,code,emulator in [
            ('x86_64-linux-gnu',False,'mov $60,%eax;mov $7,%edi;syscall',None),
            ('aarch64-linux-gnu',False,'mov x8,#93;mov x0,#7;svc #0','qemu-aarch64-static'),
            ('aarch64_be-linux-gnu',True,'mov x8,#93;mov x0,#7;svc #0','qemu-aarch64_be-static'),
        ]:
            self.gnu='/usr/bin/ld' if target.startswith('x86_64') else 'aarch64-linux-gnu-ld'
            self.gnu_flags=['-EB'] if big else []
            obj=self.obj(target,'.globl _start\n_start:'+code+'\n.section .note.GNU-stack,"",%progbits\n',target)
            for reference in [True,False]:
                for flavor,base in [('ld.lld',0x200000),('ld',0x400000)]:
                    path=self.good(flavor,[obj],reference=reference)
                    image=Elf(path)
                    self.assertEqual(min(p[3] for p in image.segments if p[0]==1),base)
                    command=[path] if emulator is None else [emulator,'-cpu','max',path]
                    self.assertEqual(self.tool(command).returncode,7)
                for flags in [['-Ttext=0x300000'],['--image-base=0x400000']]:
                    path=self.good('ld.lld',[obj],flags,reference=reference)
                    image=Elf(path)
                    if flags[0].startswith('-Ttext'):self.assertEqual(image.sections['.text'][3],0x300000)
                    else:self.assertEqual(min(p[3] for p in image.segments if p[0]==1),0x400000)
                    result,_=self.link('ld.lld',[obj],['--image-base=0x400000','-Ttext=0x300000'],reference=reference)
                    self.assertNotEqual(result.returncode,0)
            flags=['-Ttext=0x300000']
            warm=self.good('ld.lld',[obj],flags,label='retained',cache=True)
            null,_=self.link('ld.lld',[obj],flags,label='retained',cache=True)
            self.assertEqual(null.returncode,0,null.stderr)
            self.assertIn(b'null-link:',null.stderr)
            fresh=self.good('ld.lld',[obj],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
            self.assertEqual(warm.read_bytes(),fresh.read_bytes())

    def test_f1065_lld_default_call_graph_sort_is_cache_directed(self):
        source=''
        for index in range(40):
            source+=f'.section .text.f{index},"ax",@progbits\n.globl f{index}\n.type f{index},@function\nf{index}:ret\n'
        rng=random.Random(29)
        for _ in range(100):source+=f'.cg_profile f{rng.randrange(40)},f{rng.randrange(40)},{rng.randrange(1,10000)}\n'
        source+='.section .note.GNU-stack,"",@progbits\n'
        obj=self.obj('graph',source)
        def order(reference,flags,flavor='ld.lld'):
            image=Elf(self.good(flavor,[obj],['-e','f0',*flags],reference=reference))
            return [name for name,value in sorted(image.symbols().items(),key=lambda p:p[1][0]) if re.fullmatch('f[0-9]+',name)]
        expected_cd=order(True,['--call-graph-profile-sort=cdsort'])
        expected_hf=order(True,['--call-graph-profile-sort=hfsort'])
        self.assertNotEqual(expected_cd,expected_hf)
        self.assertEqual(order(True,[]),expected_cd)
        self.assertEqual(order(False,[]),expected_cd)
        self.assertEqual(order(False,['--call-graph-profile-sort=cdsort']),expected_cd)
        self.assertEqual(order(False,['--call-graph-profile-sort=hfsort']),expected_hf)
        self.assertEqual(order(False,[],flavor='ld'),order(False,['--call-graph-profile-sort=hfsort'],flavor='ld'))


if __name__=='__main__':
    result=unittest.main(argv=[sys.argv[0],*REST],exit=False).result
    REPORT['status']='passed' if result.wasSuccessful() else 'failed'
    REPORT['tests_run']=result.testsRun
    REPORT['binaries_after']={name:digest(ARGS.bin_dir/name) for name in IDENTITIES}
    assert REPORT['binaries_after']==IDENTITIES
    save()
    raise SystemExit(not result.wasSuccessful())
