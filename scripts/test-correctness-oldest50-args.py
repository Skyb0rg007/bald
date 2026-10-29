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
import threading
import unittest
from correctness_elf_support import Elf
from correctness_completion_support import macho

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
        control=(getattr(self,'gnu_flags',[]) if flavor=='ld' else []) if reference else [*([] if flavor=='wasm-ld' else ['--no-fork']),'--threads=1','--stats']
        if cache and not reference:control+=['--incremental',*(['--spare-program-headers=4'] if flavor in ['ld','ld.lld'] else [])]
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

    def cref_rows(self, text):
        text=text.decode() if isinstance(text,bytes) else text
        table=text.split('Cross Reference Table',1)[1].splitlines()
        result={};name=None
        for line in table:
            if line.startswith('Symbol') or not line.strip():continue
            if line[:50].strip():name=line[:50].strip()
            self.assertIsNotNone(name,line)
            result.setdefault(name,[]).append(Path(line[50:].strip()).name)
        return result

    def test_f594_duplicate_definitions_keep_first_with_precise_severity(self):
        start=self.obj('duplicate_start','.globl _start\n_start:call dupe;mov %eax,%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
        native=[]
        for name,value in [('first',7),('second',9)]:
            native.append(self.obj(name,'.globl dupe\n.type dupe,@function\ndupe:mov $'+str(value)+',%eax;ret\n.section .note.GNU-stack,"",@progbits\n'))
        pairs=[('native',native)]
        for thin in [False,True]:
            modules=[]
            for name,value in [('first',7),('second',9)]:
                source=self.root/(name+'.c');source.write_text('int dupe(void){return '+str(value)+';}')
                obj=self.root/(name+str(thin)+'.o')
                self.assertEqual(self.tool(['clang','-O2','-flto=thin' if thin else '-flto','-c',source,'-o',obj]).returncode,0)
                modules.append(obj)
            pairs.extend([(f'IR-{thin}',modules),(f'native-IR-{thin}',[native[0],modules[1]]),(f'IR-native-{thin}',[modules[0],native[1]])])
        for flavor in ['ld','ld.lld']:
            for reference in [True,False]:
                for kind,pair in pairs:
                    plugin=['-plugin','/usr/lib/llvm-18/lib/LLVMgold.so'] if reference and flavor=='ld' and kind!='native' else []
                    for flags,success,reported in [([],False,True),(['--warn-unresolved-symbols'],False,True),
                            (['--noinhibit-exec'],True,True),(['--allow-multiple-definition'],True,False),
                            (['--noinhibit-exec','--fatal-warnings'],flavor=='ld',True),
                            (['--noinhibit-exec','--fatal-warnings','--no-warnings'],True,False),
                            (['--noinhibit-exec','--error-unresolved-symbols'],True,True)]:
                        with self.subTest(flavor=flavor,reference=reference,kind=kind,flags=flags):
                            result,out=self.link(flavor,[start,*pair],[*plugin,*flags],reference=reference)
                            self.assertEqual(result.returncode==0,success,result.stderr)
                            self.assertEqual(b'dupe' in result.stderr,reported,result.stderr)
                            if success:self.assertEqual(self.tool([out]).returncode,7)
        for flavor in ['ld','ld.lld']:
            flags=['--noinhibit-exec',*(['--fatal-warnings'] if flavor=='ld' else [])]
            out=self.good(flavor,[start,*native],flags,label='retained',cache=True)
            self.assertEqual(self.tool([out]).returncode,7)
            result,_=self.link(flavor,[start,*native],flags,label='retained',cache=True)
            self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'null-link:',result.stderr);self.assertIn(b'dupe',result.stderr)
            self.obj('first','.globl dupe\n.type dupe,@function\ndupe:mov $11,%eax;ret\n.section .note.GNU-stack,"",@progbits\n')
            out=self.good(flavor,[start,*native],flags,label='retained',cache=True)
            self.assertEqual(self.tool([out]).returncode,11)
            fresh=self.good(flavor,[start,*native],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
            self.assertEqual(out.read_bytes(),fresh.read_bytes())
            result,_=self.link(flavor,[start,*native],[],label='retained',cache=True)
            self.assertNotEqual(result.returncode,0);self.assertNotIn(b'null-link:',result.stderr)
            self.obj('first','.globl dupe\n.type dupe,@function\ndupe:mov $7,%eax;ret\n.section .note.GNU-stack,"",@progbits\n')

    def test_f594_protected_and_untyped_recovery_preserves_other_sites(self):
        dso=self.obj('recover_dso','.globl bar,zed\n.protected bar\n.type bar,@function\nbar:mov $7,%eax;ret\n.size bar,.-bar\n.data\nzed:.quad 123\n.size zed,.-zed\n.section .note.GNU-stack,"",@progbits\n')
        library=self.root/'librecover.so'
        result=self.tool(['/usr/bin/ld','-shared',dso,'-soname',library.name,'-o',library]);self.assertEqual(result.returncode,0,result.stderr)
        main_source='.globl _start,badslots,sizes\n_start:call bar@PLT;mov bar@GOTPCREL(%rip),%rax;test %rax,%rax;jz bad;mov zed@GOTPCREL(%rip),%rax;cmpq $123,(%rax);jne bad;cmpl $6,sizes(%rip);jne bad;cmpl $8,sizes+4(%rip);jne bad;xor %edi,%edi;jmp done\nbad:mov $1,%edi\ndone:mov $60,%eax;syscall\n.section .rodata,"a",@progbits\nbadslots:.long bar-.,zed-.\n.data\nsizes:.long bar@SIZE,zed@SIZE\n.section .note.GNU-stack,"",@progbits\n'
        main=self.obj('recover_main',main_source)
        valid=self.obj('recover_valid',main_source.replace('badslots:.long bar-.,zed-.','badslots:.long 0,0'))
        flags=['--dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        def inspect(out):
            image=Elf(out);symbols=image.symbols();dynamic=image.symbols(dynamic=True)
            self.assertEqual(image.bytes_at(symbols['badslots'][0],8),bytes(8))
            self.assertEqual(image.bytes_at(symbols['sizes'][0],8),bytes(8))
            self.assertEqual(dynamic['bar'][0],0);self.assertEqual(dynamic['zed'][0],0)
            self.assertEqual(self.tool([out]).returncode,0)
        for reference in [True,False]:
            for flavor in ['ld.lld','ld']:
                for policy in [[],['--noinhibit-exec']]:
                    valid_out=self.good(flavor,[valid,library],[*flags,*policy],reference=reference)
                    inspect(valid_out)
                for policy,success,warning in [([],False,False),(['--warn-unresolved-symbols'],False,False),
                        (['--noinhibit-exec'],flavor=='ld.lld',True),
                        (['--noinhibit-exec','--fatal-warnings'],False,True),
                        (['--noinhibit-exec','--no-warnings'],flavor=='ld.lld',False)]:
                    with self.subTest(reference=reference,flavor=flavor,policy=policy):
                        result,out=self.link(flavor,[main,library],[*flags,*policy],reference=reference)
                        self.assertEqual(result.returncode==0,success,result.stderr)
                        if success:
                            inspect(out)
                            self.assertEqual(b'bar' in result.stderr,warning,result.stderr)
                            self.assertEqual(b'zed' in result.stderr,warning,result.stderr)
        version=self.root/'recover.versions';version.write_text('V { global: bar; zed; };')
        versioned=self.root/'libversioned.so'
        result=self.tool(['/usr/bin/ld','-shared',dso,'--version-script='+str(version),'-soname',versioned.name,'-o',versioned]);self.assertEqual(result.returncode,0,result.stderr)
        version_main=self.obj('recover_versioned',main_source+'\n.symver bar,bar@V\n.symver zed,zed@V\n')
        for reference in [True,False]:
            with self.subTest(reference=reference,versioned=True):
                result,out=self.link('ld.lld',[version_main,versioned],[*flags,'--noinhibit-exec'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr);inspect(out)
        flags+=['--noinhibit-exec']
        out=self.good('ld.lld',[main,library],flags,label='retained',cache=True);inspect(out)
        result,_=self.link('ld.lld',[main,library],flags,label='retained',cache=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'null-link:',result.stderr)
        self.assertIn(b'bar',result.stderr);self.assertIn(b'zed',result.stderr)
        self.obj('recover_main',main_source.replace('_start:','_start:nop;nop;'))
        result,out=self.link('ld.lld',[main,library],flags,label='retained',cache=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertNotIn(b'null-link:',result.stderr);inspect(out)
        fresh=self.good('ld.lld',[main,library],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
        self.assertEqual(out.read_bytes(),fresh.read_bytes())
        for policy,success in [(['--fatal-warnings'],False),(['--no-warnings'],True)]:
            result,_=self.link('ld.lld',[main,library],[*flags,*policy],label='retained',cache=True)
            self.assertEqual(result.returncode==0,success,result.stderr)
            if success:self.assertNotIn(b'bar',result.stderr);self.assertNotIn(b'zed',result.stderr)
        result,_=self.link('ld.lld',[main,library],flags[:-1],label='retained',cache=True)
        self.assertNotEqual(result.returncode,0);self.assertNotIn(b'null-link:',result.stderr)

    def test_f594_discarded_local_recovery_keeps_addend_and_warning_replay(self):
        first=self.obj('comdat_first','.section .text.bar,"axG",@progbits,bar,comdat\n.globl bar\nbar:ret\n.section .note.GNU-stack,"",@progbits\n')
        def second(addend):
            return self.obj('comdat_second','.section .text.bar,"axG",@progbits,bar,comdat\n.globl bar\nbar:ret\n.local discarded\ndiscarded:ret\n.section .data.slot,"aw",@progbits\n.globl slot\nslot:.quad discarded+'+str(addend)+'\n.section .note.GNU-stack,"",@progbits\n')
        other=second(7)
        start=self.obj('comdat_start','.globl _start\n_start:mov slot(%rip),%rdi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
        flags=['--gc-sections']
        no_effect=self.obj('comdat_none',(self.root/'comdat_second.s').read_text().replace(
            'slot:.quad discarded+7','slot:.quad 0\n.reloc slot,R_X86_64_NONE,discarded'))
        for reference in [True,False]:
            result,out=self.link('ld.lld',[start,first,no_effect],[*flags,'--noinhibit-exec','--fatal-warnings'],reference=reference)
            self.assertNotEqual(result.returncode,0,result.stderr)
            self.assertIn(b'discarded section',result.stderr)
        for reference in [True,False]:
            for policy,success,warning in [([],False,True),(['--warn-unresolved-symbols'],False,True),
                    (['--noinhibit-exec'],True,True),(['--noinhibit-exec','--fatal-warnings'],False,True),
                    (['--noinhibit-exec','--no-warnings'],True,False)]:
                with self.subTest(reference=reference,policy=policy):
                    result,out=self.link('ld.lld',[start,first,other],[*flags,*policy],reference=reference)
                    self.assertEqual(result.returncode==0,success,result.stderr)
                    self.assertEqual(b'discarded section' in result.stderr,warning,result.stderr)
                    if success:
                        image=Elf(out);self.assertEqual(image.bytes_at(image.symbols()['slot'][0],8),(8).to_bytes(8,'little'))
                        self.assertEqual(self.tool([out]).returncode,8)
        flags+=['--noinhibit-exec']
        out=self.good('ld.lld',[start,first,other],flags,label='retained',cache=True)
        result,_=self.link('ld.lld',[start,first,other],flags,label='retained',cache=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'null-link:',result.stderr);self.assertIn(b'discarded section',result.stderr)
        second(11)
        out=self.good('ld.lld',[start,first,other],flags,label='retained',cache=True)
        self.assertEqual(self.tool([out]).returncode,12)
        fresh=self.good('ld.lld',[start,first,other],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
        self.assertEqual(out.read_bytes(),fresh.read_bytes())
        result,_=self.link('ld.lld',[start,first,other],flags+['--fatal-warnings'],label='retained',cache=True)
        self.assertNotEqual(result.returncode,0)
        result,_=self.link('ld.lld',[start,first,other],flags[:-1],label='retained',cache=True)
        self.assertNotEqual(result.returncode,0);self.assertNotIn(b'null-link:',result.stderr)

    def test_f1067_gnu_remap_rules_follow_input_positions(self):
        def start(value):return '.globl _start\n_start:mov $60,%eax;mov $'+str(value)+',%edi;syscall\n.section .note.GNU-stack,"",@progbits\n'
        original=self.obj('original',start(1));replacement=self.obj('replacement',start(2))
        rules=self.root/'rules.txt';rules.write_text(str(original)+'='+str(replacement)+'\n')
        variants=[['--remap-inputs='+str(original)+'='+str(replacement)],
                  ['--remap-inputs',str(original)+'='+str(replacement)],
                  ['--remap-inputs-file='+str(rules)],['--remap-inputs-file',rules]]
        implicit=self.root/'input.t';implicit.write_text('INPUT('+str(original)+')')
        archive=self.root/'original.a'
        self.assertEqual(self.tool(['llvm-ar','rcsT',archive,original]).returncode,0)
        for flavor in ['ld','ld.lld']:
            for reference in [True,False]:
                for remap in variants:
                    if flavor=='ld.lld' and remap[0]=='--remap-inputs-file':
                        result,_=self.link(flavor,[original],remap,reference=reference)
                        self.assertNotEqual(result.returncode,0)
                        self.assertIn(b'unknown argument',result.stderr)
                        continue
                    for before in [False,True]:
                        flags=[*remap,original] if before else [original,*remap]
                        out=self.good(flavor,[],flags,reference=reference)
                        self.assertEqual(self.tool([out]).returncode,2 if before or flavor=='ld.lld' else 1)
                    flags=['--allow-multiple-definition',original,*remap,original]
                    out=self.good(flavor,[],flags,reference=reference)
                    self.assertEqual(self.tool([out]).returncode,2 if flavor=='ld.lld' else 1)
                    for before in [False,True]:
                        flags=[*remap,implicit] if before else [implicit,*remap]
                        out=self.good(flavor,[],flags,reference=reference)
                        self.assertEqual(self.tool([out]).returncode,2)
                    for before in [False,True]:
                        flags=[*remap,'-T',implicit] if before else ['-T',implicit,*remap]
                        out=self.good(flavor,[],[*flags,'-Ttext=0x300000'],reference=reference)
                        self.assertEqual(self.tool([out]).returncode,2 if before or flavor=='ld.lld' else 1)
                    for before in [False,True]:
                        flags=[*remap,archive] if before else [archive,*remap]
                        out=self.good(flavor,[],flags,reference=reference)
                        # These options remap explicit paths, not the archive's external members.
                        self.assertEqual(self.tool([out]).returncode,1)
        caller=self.obj('caller','.globl _start\n_start:call val;mov %eax,%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
        values=[self.obj('val'+str(value),'.globl val\nval:mov $'+str(value)+',%eax;ret\n.section .note.GNU-stack,"",@progbits\n') for value in [7,9,11]]
        for flavor in ['ld','ld.lld']:
            rules.write_text(str(values[0])+'='+str(values[1])+'\n')
            flags=[caller,'--remap-inputs-file='+str(rules),values[0]]
            out=self.good(flavor,[],flags,label='retained',cache=True)
            self.assertEqual(self.tool([out]).returncode,9)
            result,_=self.link(flavor,[],flags,label='retained',cache=True)
            self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'null-link:',result.stderr)
            rules.write_text(str(values[0])+'='+str(values[2])+'\n')
            out=self.good(flavor,[],flags,label='retained',cache=True)
            self.assertEqual(self.tool([out]).returncode,11)
            fresh=self.good(flavor,[],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
            self.assertEqual(out.read_bytes(),fresh.read_bytes())
            moved=[caller,values[0],'--remap-inputs-file='+str(rules)]
            out=self.good(flavor,[],moved,label='retained',cache=True)
            self.assertEqual(self.tool([out]).returncode,11 if flavor=='ld.lld' else 7)

    def archive_member_offsets(self,archive):
        data=archive.read_bytes();self.assertEqual(data[:8],b'!<arch>\n')
        at=8;long_names=b'';rows=[]
        while at<len(data):
            header=data[at:at+60];self.assertEqual(header[58:60],b'`\n')
            size=int(header[48:58]);name=header[:16].rstrip();body=data[at+60:at+60+size]
            if name==b'//':long_names=body
            elif name.startswith(b'#1/'):
                length=int(name[3:]);label=body[:length].rstrip(b'\0')
                if not label.startswith(b'__.SYMDEF'):rows.append((label.decode(),at))
            elif name.startswith(b'/') and name[1:].isdigit():
                offset=int(name[1:]);label=long_names[offset:].split(b'/\n',1)[0]
                rows.append((label.decode(),at))
            elif name not in [b'/',b'/SYM64/']:
                rows.append((name.rstrip(b'/').decode(),at))
            at=(at+60+size+1)&~1
        self.assertEqual(at,len(data));return rows

    def test_f609_thinlto_archive_identifiers_and_skipped_companions(self):
        for port,target in [('ld.lld','x86_64-linux-gnu'),('ld64.lld','arm64-apple-macos11'),('wasm-ld','wasm32-unknown-unknown')]:
            with self.subTest(port=port):
                folder=self.root/port;folder.mkdir()
                objects=[]
                for name,source in [('a','extern int b(void);int a(void){return b()+1;}'),('b','int b(void){return 6;}'),('unused','int unused(void){return 99;}')]:
                    path=folder/(name+'.c');path.write_text(source)
                    obj=path.with_suffix('.o')
                    result=self.tool(['clang','--target='+target,'-O2','-flto=thin','-c',path,'-o',obj])
                    self.assertEqual(result.returncode,0,result.stderr);objects.append(obj)
                archive=folder/'libmembers.a'
                self.assertEqual(self.tool(['llvm-ar','rcs',archive,*objects[1:]]).returncode,0)
                offsets=dict(self.archive_member_offsets(archive))
                def identifier(member):
                    return str(archive)+('('+member+')'+str(offsets[member]) if port=='ld64.lld' else '('+member+' at '+str(offsets[member])+')')
                if port=='ld64.lld':
                    stub=folder/'system.tbd'
                    stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\n...\n')
                    base=['-arch','arm64','-platform_version','macos','11','11','-dylib','-u','_b',stub]
                elif port=='wasm-ld':base=['--no-entry','--export=a']
                else:base=['-e','a']
                for archive_first in [False,True]:
                    inputs=[archive,objects[0]] if archive_first else [objects[0],archive]
                    expected=None
                    for reference in [True,False]:
                        for path in [*folder.glob('*.thinlto.bc'),*folder.glob('*.imports')]:path.unlink()
                        index=folder/'index.txt'
                        if index.exists():index.unlink()
                        flags=[*base,'--thinlto-index-only='+str(index),'--thinlto-emit-imports-files']
                        if not reference and port!='ld.lld':flags+=['--lto-library=/usr/lib/llvm-18/lib/libLTO.so']
                        out=self.good(port,inputs,flags,reference=reference,label=str(folder/'out'))
                        self.assertFalse(out.exists())
                        lines=index.read_text().splitlines()
                        self.assertEqual(set(lines),{str(objects[0]),identifier('b.o')})
                        if port=='ld64.lld' and archive_first:self.assertEqual(lines[0],identifier('b.o'))
                        files=sorted(path.name for path in [*folder.glob('*.thinlto.bc'),*folder.glob('*.imports')])
                        self.assertIn(Path(identifier('b.o')+'.thinlto.bc').name,files)
                        if port=='ld.lld':
                            skipped=Path(identifier('unused.o')+'.thinlto.bc')
                            self.assertTrue(skipped.exists())
                            self.assertEqual(Path(identifier('unused.o')+'.imports').read_bytes(),b'')
                            dump=self.tool(['llvm-bcanalyzer','-dump',skipped])
                            self.assertEqual(dump.returncode,0,dump.stderr)
                            self.assertRegex(dump.stdout.decode(),r'FLAGS[^\n]*op0=2')
                        facts=(lines,files)
                        if reference:expected=facts
                        else:self.assertEqual(facts,expected)

                if port=='ld.lld':
                    for shape,members,direct,early in [('late-root',[objects[0]],[objects[1]],False),
                                                        ('early-root',[objects[0]],[objects[1]],True),
                                                        ('reverse-member-order',[objects[1],objects[0]],[],False)]:
                        selected_archive=folder/(shape+'.a')
                        self.assertEqual(self.tool(['llvm-ar','rcs',selected_archive,*members]).returncode,0)
                        positions=dict(self.archive_member_offsets(selected_archive))
                        def selected_id(member):return str(selected_archive)+'('+member+' at '+str(positions[member])+')'
                        wanted=[selected_id('a.o'),str(objects[1]) if direct else selected_id('b.o')]
                        if direct and not early:wanted.reverse()
                        for reference in [True,False]:
                            index=folder/(shape+'.index')
                            self.good(port,[selected_archive,*direct],[*base,*(['-u','a'] if early else []),'--thinlto-index-only='+str(index)],reference=reference,label=str(folder/'out'))
                            self.assertEqual(index.read_text().splitlines(),wanted)

    def test_f611_version_names_survive_lto_internalization(self):
        start=self.obj('version_start','.globl _start\n_start:call a3;mov %eax,%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
        source=self.root/'versions.c'
        source.write_text('int a1(void){return 1;} int a2(void){return 2;} int a3(void){return 3;} extern int declaration(void); int never_call_declaration(void){return 0;}')
        script=self.root/'versions.map'
        for thin in [False,True]:
            obj=self.root/f'versions-{thin}.o'
            result=self.tool(['clang','-O2','-fPIC','-flto=thin' if thin else '-flto','-c',source,'-o',obj])
            self.assertEqual(result.returncode,0,result.stderr)
            for reference in [True,False]:
                script.write_text('V1 { a1; }; V2 { local: a2; };')
                out=self.good('ld.lld',[obj],['-shared','--version-script='+str(script)],reference=reference)
                symbols=Elf(out).symbols(dynamic=True)
                self.assertIn('a1',symbols);self.assertIn('a3',symbols);self.assertNotIn('a2',symbols)
                script.write_text('V1 { global: a1; local: *; };')
                out=self.good('ld.lld',[start,obj],['--version-script='+str(script)],reference=reference)
                self.assertEqual(self.tool([out]).returncode,3)
                for missing in ['missing','declaration']:
                    script.write_text('V1 { local: '+missing+'; };')
                    result,_=self.link('ld.lld',[obj],['-shared','--version-script='+str(script)],reference=reference)
                    self.assertNotEqual(result.returncode,0,result.stderr)
                    self.assertIn(missing.encode(),result.stderr)
            ir=self.root/'available.ll'
            ir.write_text('target triple = "x86_64-unknown-linux-gnu"\ndefine available_externally i32 @unemitted() { ret i32 9 }\ndefine i32 @a1() { ret i32 1 }\n')
            available=self.root/'available.o'
            self.assertEqual(self.tool(['clang','-x','ir','-flto=thin' if thin else '-flto','-emit-llvm','-c',ir,'-o',available]).returncode,0)
            script.write_text('V1 { local: unemitted; };')
            for reference in [True,False]:
                result,_=self.link('ld.lld',[available],['-shared','--version-script='+str(script)],reference=reference)
                self.assertNotEqual(result.returncode,0,result.stderr)
                self.assertIn(b'unemitted',result.stderr)
            # A native prevailing definition still satisfies the script after
            # its weak IR copy loses; this must not accidentally preserve/export a2.
            native=self.obj('native_winner','.globl a2\n.type a2,@function\na2:mov $9,%eax;ret\n.section .note.GNU-stack,"",@progbits\n')
            weak=self.root/'weak.c';weak.write_text('__attribute__((weak)) int a2(void){return 2;} int a1(void){return 1;}')
            weak_obj=weak.with_suffix('.o')
            self.assertEqual(self.tool(['clang','-O2','-fPIC','-flto=thin' if thin else '-flto','-c',weak,'-o',weak_obj]).returncode,0)
            script.write_text('V1 { global: a1; local: a2; };')
            for reference in [True,False]:
                out=self.good('ld.lld',[native,weak_obj],['-shared','--version-script='+str(script)],reference=reference)
                self.assertNotIn('a2',Elf(out).symbols(dynamic=True))
            archive_source=self.root/'archive_unused.c';archive_source.write_text('int archive_unused(void){return 9;}')
            archived=self.root/'archive_unused.o'
            self.assertEqual(self.tool(['clang','-O2','-flto=thin' if thin else '-flto','-c',archive_source,'-o',archived]).returncode,0)
            lazy_archive=self.root/'unselected.a'
            self.assertEqual(self.tool(['llvm-ar','rcs',lazy_archive,archived]).returncode,0)
            script.write_text('V1 { local: archive_unused; };')
            for reference in [True,False]:
                result,_=self.link('ld.lld',[obj,lazy_archive],['-shared','--version-script='+str(script)],reference=reference)
                # LLD validates known lazy names, but the version rule must
                # neither select the member nor retain it as emitted IR.
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertNotIn('archive_unused',Elf(self.root/'out').symbols())
            native_entry=self.obj('native_entry','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
            for reference in [True,False]:
                out=self.good('ld.lld',[native_entry,lazy_archive],['--version-script='+str(script)],reference=reference)
                self.assertNotIn('archive_unused',Elf(out).symbols())
                self.assertEqual(self.tool([out]).returncode,0)
            script.write_text('V1 { a1; }; V2 { local: a2; };')
            flags=['-shared','-soname','libversions.so','--version-script='+str(script)]
            retained=self.good('ld.lld',[obj],flags,label='retained',cache=True)
            result,_=self.link('ld.lld',[obj],flags,label='retained',cache=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn(b'null-link:',result.stderr)
            fresh=self.good('ld.lld',[obj],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
            self.assertEqual(retained.read_bytes(),fresh.read_bytes())

    def test_f1045_partial_defsym_symbol_arithmetic_and_final_execution(self):
        obj=self.obj('partial_input','.text\n.space 15\n.globl foo\n.type foo,@function\nfoo:mov $7,%eax;ret\n.size foo,.-foo\n.section .note.GNU-stack,"",@progbits\n')
        start=self.obj('partial_start','.globl _start\n_start:call alias;mov %eax,%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
        for flavor in ['ld','ld.lld']:
            for expression,expected in [('foo+1',16),('foo-1',14),('1+foo',16),('(foo+4)-3',16)]:
                facts=[]
                for reference in [True,False]:
                    out=self.good(flavor,[obj],['-r','--defsym','alias='+expression],reference=reference)
                    value,size,kind,binding,section,other=Elf(out).symbols()['alias']
                    self.assertEqual(value,expected)
                    self.assertEqual(section==0xfff1,flavor=='ld')
                    self.assertEqual(kind,2 if flavor=='ld' else 0)
                    facts.append((value,size,kind,binding,section==0xfff1,other))
                self.assertEqual(*facts)
            for reference in [True,False]:
                # Arithmetic cancels to foo, so both personalities' -r outputs
                # must remain linkable and execute through the derived alias.
                partial=self.good(flavor,[obj],['-r','--defsym','alias=(foo+1)-1'],reference=reference,label='partial.o')
                if flavor=='ld.lld':
                    final=self.good(flavor,[start,partial],reference=reference,label='program')
                    self.assertEqual(self.tool([final]).returncode,7)
                for text in ['missing+1']:
                    result,_=self.link(flavor,[obj],['-r','--defsym','bad='+text],reference=reference)
                    self.assertNotEqual(result.returncode,0,result.stderr)
        flags=['-r','--defsym','alias=foo+1','--defsym','alias=foo+2']
        warm=self.good('ld.lld',[obj],flags,label='retained.o',cache=True)
        result,_=self.link('ld.lld',[obj],flags,label='retained.o',cache=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'null-link:',result.stderr)
        fresh=self.good('ld.lld',[obj],[*flags,'--incremental','--spare-program-headers=4'],label='fresh.o')
        self.assertEqual(warm.read_bytes(),fresh.read_bytes())

    def test_f1047_numeric_defsym_follows_explicit_script_order(self):
        obj=self.obj('start','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        script=self.root/'values.t'
        for body in ['a = 5;','SECTIONS { a = 5; .text 0x300000 : { *(.text) } }',
                     'SECTIONS { .text 0x300000 : { *(.text) } } a = 5;']:
            script.write_text(body)
            for flavor in ['ld','ld.lld']:
                for reference in [True,False]:
                    for before in [False,True]:
                        flags=['--defsym','a=0x100','-T',script] if before else ['-T',script,'--defsym','a=0x100']
                        out=self.good(flavor,[],[obj,*flags],reference=reference)
                        self.assertEqual(Elf(out).symbols()['a'][0],5 if before else 256)
                    out=self.good(flavor,[],[obj,'--defsym','a=0x100','-T',script,'--defsym','a=0x200'],reference=reference)
                    self.assertEqual(Elf(out).symbols()['a'][0],512)
        script.write_text('SECTIONS { .text 0x300000 : { *(.text) } } a = 5;')
        flags=[obj,'-T',script,'--defsym','a=0x100']
        warm=self.good('ld',[],flags,label='retained',cache=True)
        result,_=self.link('ld',[],flags,label='retained',cache=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertIn(b'null-link:',result.stderr)
        script.write_text(script.read_text().replace('a = 5','a = 9'))
        warm=self.good('ld',[],flags,label='retained',cache=True)
        self.assertEqual(Elf(warm).symbols()['a'][0],256)
        fresh=self.good('ld',[],[*flags,'--incremental','--spare-program-headers=4'],label='fresh')
        self.assertEqual(warm.read_bytes(),fresh.read_bytes())

    def test_f1050_lld_positional_streams_and_gnu_rejection(self):
        obj=self.obj('stream_start','.globl _start\n_start:mov $60,%eax;mov $7,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        large=self.obj('large_stream','.globl _start\n_start:mov $60,%eax;mov $9,%edi;syscall\n.space 200000\n.section .note.GNU-stack,"",@progbits\n')
        fifo=self.root/'input.fifo';os.mkfifo(fifo)
        def feed(data):
            def write():
                try:
                    with fifo.open('wb') as stream:stream.write(data)
                except BrokenPipeError:pass
            writer=threading.Thread(target=write,daemon=True);writer.start()
            return writer
        for reference in [True,False]:
            for flavor in ['ld.lld','ld']:
                for objects,payload,expected in [([fifo],obj.read_bytes(),7),([fifo],large.read_bytes(),9),
                        ([obj,fifo],b'SECTIONS { .text 0x300000 : { *(.text) } }',7)]:
                    writer=feed(payload)
                    result,out=self.link(flavor,objects,reference=reference)
                    writer.join(2);self.assertFalse(writer.is_alive())
                    self.assertEqual(result.returncode==0,flavor=='ld.lld',result.stderr)
                    if flavor=='ld.lld':self.assertEqual(self.tool([out]).returncode,expected)
        # Reusing the same FIFO must consume its new generation, never a null
        # result based on stable path timestamps or the FIFO's nominal zero size.
        for payload,expected in [(obj.read_bytes(),7),(obj.read_bytes(),7),(large.read_bytes(),9)]:
            writer=feed(payload)
            result,out=self.link('ld.lld',[fifo],label='retained',cache=True)
            writer.join(2);self.assertFalse(writer.is_alive())
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn(b'null-link:',result.stderr)
            self.assertEqual(self.tool([out]).returncode,expected)

        # A formerly regular cached pathname can become a FIFO. Cache proof
        # must decline from stat metadata without consuming its only writer.
        fifo.unlink();fifo.write_bytes(obj.read_bytes())
        out=self.good('ld.lld',[fifo],label='swapped',cache=True)
        self.assertEqual(self.tool([out]).returncode,7)
        fifo.unlink();os.mkfifo(fifo)
        writer=feed(large.read_bytes())
        result,out=self.link('ld.lld',[fifo],label='swapped',cache=True)
        writer.join(2);self.assertFalse(writer.is_alive())
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertNotIn(b'null-link:',result.stderr)
        self.assertEqual(self.tool([out]).returncode,9)
        # The universal frontend's initial format probe must leave the stream
        # untouched: reopening after a short probe can consume a generation.
        dispatcher=self.root/'universal';dispatcher.mkdir()
        (dispatcher/'ld.lld').symlink_to(ARGS.bin_dir/'bald')
        previous=self.drivers
        try:
            self.drivers=dispatcher
            for payload,expected in [(obj.read_bytes(),7),(large.read_bytes(),9)]:
                writer=feed(payload)
                result,out=self.link('ld.lld',[fifo],label='universal-retained',cache=True)
                writer.join(2);self.assertFalse(writer.is_alive())
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertNotIn(b'null-link:',result.stderr)
                self.assertEqual(self.tool([out]).returncode,expected)
        finally:self.drivers=previous

    def test_f612_objc_extracts_bitcode_classes_and_categories_only(self):
        library='/usr/lib/llvm-18/lib/libLTO.so'
        for arch in ['x86_64','arm64']:
            target=arch+'-apple-macos11'
            stub=self.root/(arch+'.tbd')
            stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ '+arch+'-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ '+arch+'-macos ]\n    symbols: [ __objc_empty_cache, _OBJC_CLASS_$_Bar ]\n...\n')
            native=self.obj('native-'+arch,'.globl _native\n_native:ret\n',target)
            for thin in [False,True]:
                folder=self.root/f'{arch}-{thin}';folder.mkdir()
                members=[]
                sources=[('class','__attribute__((objc_root_class)) @interface Foo @end @implementation Foo +(int)val{return 3;} @end','m'),
                         ('category','@interface Bar @end @interface Bar(Cat) +(int)answer; @end @implementation Bar(Cat) +(int)answer{return 7;} @end','m'),
                         ('unrelated','int unrelated(void){return 91;}','c')]
                for name,code,ext in sources:
                    source=folder/(name+'.'+ext);source.write_text(code)
                    obj=source.with_suffix('.o')
                    result=self.tool(['clang','--target='+target,'-O2','-flto=thin' if thin else '-flto','-c',source,'-o',obj])
                    self.assertEqual(result.returncode,0,result.stderr);members.append(obj)
                archive=folder/'objc.a'
                self.assertEqual(self.tool(['llvm-ar','rcs',archive,*members]).returncode,0)
                base=['-arch',arch,'-platform_version','macos','11','11','-dylib','-install_name','/objc.dylib','-no_uuid',stub]
                for reference in [True,False]:
                    for mode in [[],['-ObjC'],['-all_load']]:
                        flags=[*base,*mode,*([] if reference else ['--lto-library='+library])]
                        path=self.good('ld64.lld',[native,archive],flags,reference=reference,label=str(folder/f'out-{reference}-{len(mode) if not mode else mode[0]}'))
                        image=macho(path)
                        self.assertEqual('_OBJC_CLASS_$_Foo' in image['symbols'],bool(mode))
                        self.assertEqual('+[Bar(Cat) answer]' in image['symbols'],bool(mode))
                        self.assertEqual('_unrelated' in image['symbols'],mode==['-all_load'])
                        cats=[value for (segment,name),value in image['sections'].items() if name=='__objc_catlist']
                        self.assertEqual(bool(cats),bool(mode))
                        if mode==['-ObjC']:self.assertEqual(sum(row[1] for row in cats),8)
                flags=[*base,'-ObjC','--lto-library='+library]
                retained=self.good('ld64.lld',[native,archive],flags,label=str(folder/'retained'),cache=True)
                result,_=self.link('ld64.lld',[native,archive],flags,label=str(folder/'retained'),cache=True)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn(b'null-link:',result.stderr)
                old=retained.read_bytes()
                source=folder/'category.m';source.write_text(sources[1][1].replace('return 7','return 19'))
                self.assertEqual(self.tool(['clang','--target='+target,'-O2','-flto=thin' if thin else '-flto','-c',source,'-o',members[1]]).returncode,0)
                self.assertEqual(self.tool(['llvm-ar','rcs',archive,*members]).returncode,0)
                retained=self.good('ld64.lld',[native,archive],flags,label=str(folder/'retained'),cache=True)
                self.assertNotEqual(old,retained.read_bytes())
                fresh=self.good('ld64.lld',[native,archive],[*flags,'--incremental'],label=str(folder/'fresh'))
                self.assertEqual(retained.read_bytes(),fresh.read_bytes())

    def test_f1059_lld_plugin_alias_artifacts_and_native_execution(self):
        start=self.obj('native_start','.globl _start\n_start:call a;mov %eax,%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
        for thin in [False,True]:
            for reference in [True,False]:
                for alias in [['--plugin-opt=emit-asm'],['-plugin-opt=emit-asm'],['--plugin-opt','emit-asm'],['-plugin-opt','emit-asm']]:
                    folder=self.root/f'asm-{thin}-{reference}-{len(REPORT["cases"])}';folder.mkdir()
                    objects=[]
                    for name,code in [('a','extern int b(void);int a(void){return b()+1;}'),('b','int b(void){return 6;}')]:
                        source=folder/(name+'.c');source.write_text(code)
                        obj=source.with_suffix('.o')
                        result=self.tool(['clang','-O2','-flto=thin' if thin else '-flto','-c',source,'-o',obj])
                        self.assertEqual(result.returncode,0,result.stderr);objects.append(obj)
                    result,out=self.link('ld.lld',objects,['-e','a',*alias],reference=reference,label=str(folder/'out'))
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertFalse(out.exists())
                    assembly=sorted(folder.glob('out.lto*.s'))
                    self.assertEqual([p.name for p in assembly],['out.lto.a.s','out.lto.b.s'] if thin else ['out.lto.s'])
                    # Reference LLVM23 emits .prefalign, which host clang18
                    # cannot assemble. Candidate assembly is reassembled and
                    # executed; both emitted bitcode paths execute below.
                    self.assertTrue(any('a:' in path.read_text() for path in assembly))
                    if not reference:
                        native=[]
                        for index,path in enumerate(assembly):
                            obj=folder/f'assembly{index}.o';result=self.tool(['clang','-c',path,'-o',obj]);self.assertEqual(result.returncode,0,result.stderr);native.append(obj)
                        executable=self.good('ld.lld',[start,*native],reference=True,label=str(folder/'executable'))
                        self.assertEqual(self.tool([executable]).returncode,7)
                folder=self.root/f'llvm-{thin}-{reference}';folder.mkdir()
                objects=[]
                for name,code in [('a','extern int b(void);int a(void){return b()+1;}'),('b','int b(void){return 6;}')]:
                    source=folder/(name+'.c');source.write_text(code);obj=source.with_suffix('.o')
                    result=self.tool(['clang','-O2','-flto=thin' if thin else '-flto','-c',source,'-o',obj]);self.assertEqual(result.returncode,0,result.stderr);objects.append(obj)
                llvm_inputs=objects
                if thin:
                    # LLD23 writes each ThinLTO module to the same emit-llvm
                    # destination. One unit gives a well-defined round trip.
                    combined=folder/'combined.c';combined.write_text('int b(void){return 6;} int a(void){return b()+1;}')
                    combined_object=combined.with_suffix('.o')
                    self.assertEqual(self.tool(['clang','-O2','-flto=thin','-c',combined,'-o',combined_object]).returncode,0)
                    llvm_inputs=[combined_object]
                bitcode=self.good('ld.lld',llvm_inputs,['-r','-u','a','--plugin-opt=emit-llvm'],reference=reference,label=str(folder/'bitcode'))
                self.assertTrue(bitcode.read_bytes().startswith(b'BC\xc0\xde'))
                executable=self.good('ld.lld',[start,bitcode],reference=True,label=str(folder/'executable'))
                self.assertEqual(self.tool([executable]).returncode,7)
                trace=folder/'trace.json'
                self.good('ld.lld',[start,*objects],['--plugin-opt=time-trace='+str(trace)],reference=reference,label=str(folder/'traced'))
                self.assertIsInstance(json.loads(trace.read_text())['traceEvents'],list)
                if thin:
                    self.good('ld.lld',objects,['--plugin-opt=thinlto-index-only','--plugin-opt=thinlto-emit-index-files'],reference=reference,label=str(folder/'index'))
                    for obj in objects:self.assertTrue(Path(str(obj)+'.thinlto.bc').is_file())

        # More than nine Thin tasks exposes lexical filename selection, and
        # two regular partitions verify the reserved numeric task offset.
        stress=self.root/'llvm-task-ids';stress.mkdir()
        modules=[]
        for index in range(11):
            name='a' if index==10 else 'f'+str(index)
            source=stress/(name+'.c');source.write_text('int '+name+'(void){return '+str(7 if name=='a' else index)+';}')
            obj=source.with_suffix('.o')
            self.assertEqual(self.tool(['clang','-O2','-flto=thin','-c',source,'-o',obj]).returncode,0)
            modules.append(obj)
        for partitions in [1,2]:
            for reference in [True,False]:
                folder=stress/(str(partitions)+'-'+str(reference));folder.mkdir()
                bitcode=self.good('ld.lld',modules,['-r','-u','a','--plugin-opt=emit-llvm',
                    '--thinlto-jobs=1','--lto-partitions='+str(partitions)],reference=reference,label=str(folder/'bitcode'))
                executable=self.good('ld.lld',[start,bitcode],reference=True,label=str(folder/'executable'))
                self.assertEqual(self.tool([executable]).returncode,7)
                self.assertEqual(list(folder.glob('bitcode[0-9]*')),[])
                original=bitcode.read_bytes()
                malformed=folder/'malformed.o';malformed.write_bytes(b'BC\xc0\xde\x01')
                result,_=self.link('ld.lld',[malformed],['-r','--plugin-opt=emit-llvm'],reference=reference,label=str(bitcode))
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(bitcode.read_bytes(),original)

    def test_f1060_cref_uses_map_sink_or_stdout(self):
        main=self.obj('main','.globl _start\n_start:call foo;mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        provider=self.obj('provider','.globl foo\nfoo:ret\n.section .note.GNU-stack,"",@progbits\n')
        for flavor in ['ld','ld.lld']:
            for reference in [True,False]:
                mapfile=self.root/('reference.map' if reference else 'candidate.map')
                result,_=self.link(flavor,[main,provider],['--cref','-Map='+str(mapfile)],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout,b'')
                mapped=self.cref_rows(mapfile.read_bytes())
                self.assertEqual(mapped['foo'],['provider.o','main.o'])
                result,_=self.link(flavor,[main,provider],['--cref'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(self.cref_rows(result.stdout),mapped)
                result,_=self.link(flavor,[main,provider],['--cref','-M'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.count(b'Cross Reference Table'),1)
                self.assertEqual(self.cref_rows(result.stdout),mapped)

    def test_f1061_cref_dso_definers_versions_and_selection(self):
        main=self.obj('main','.globl _start\n_start:call foo;mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        plain=self.obj('plain','.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        provider=self.obj('provider','.globl foo,unused\n.type foo,@function\nfoo:ret\n.type unused,@function\nunused:ret\n.section .note.GNU-stack,"",@progbits\n')
        version=self.root/'v.map';version.write_text('V1 { global: foo; }; V2 { global: unused; } V1;\n')
        library=self.root/'libcref.so'
        result=self.tool(['/usr/bin/ld','-shared',provider,'--version-script='+str(version),'-soname','libcref.so','-o',library])
        self.assertEqual(result.returncode,0,result.stderr)
        for flavor in ['ld','ld.lld']:
            for reference in [True,False]:
                result,path=self.link(flavor,[main,library],['--cref','--dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(self.tool([path]).returncode,0)
                rows=self.cref_rows(result.stdout)
                self.assertEqual(rows['foo'],['libcref.so','main.o'])
                for name in ['unused','unused@V2','unused@@V2']:self.assertNotIn(name,rows)
                for name in ['V1','V2','foo@V1','foo@@V1']:
                    if flavor=='ld':self.assertEqual(rows[name],['libcref.so'])
                    else:self.assertNotIn(name,rows)
                result,_=self.link(flavor,[plain,'--as-needed',library],['--cref'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertNotIn('V1',self.cref_rows(result.stdout))
                self.assertNotIn('foo',self.cref_rows(result.stdout))
        other=self.root/'libother.so'
        result=self.tool(['/usr/bin/ld','-shared',provider,'-soname','libother.so','-o',other])
        self.assertEqual(result.returncode,0,result.stderr)
        for flavor in ['ld','ld.lld']:
            for reference in [True,False]:
                result,_=self.link(flavor,[main,library,other],['--cref'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                expected=['libcref.so','libother.so','main.o'] if flavor=='ld' else ['libcref.so','main.o']
                self.assertEqual(self.cref_rows(result.stdout)['foo'],expected)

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
