#!/usr/bin/env python3
"""Destination identity, stream publication and both Wasm writer routes."""
import json
import os
import platform
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

from reference_lld import reference_lld
BALD=str(Path(sys.argv.pop(1)).resolve());LLD=str(reference_lld('ld.lld'));WASM=str(reference_lld('wasm-ld'))

@unittest.skipUnless(sys.platform=='linux' and platform.machine()=='x86_64', 'requires x86-64 Linux toolchains')
class Publication(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix='bald-f156-');self.addCleanup(t.cleanup);self.root=Path(t.name)
        for n in ['ld','ld.lld','wasm-ld']:(self.root/n).symlink_to(BALD)

    def run_tool(self,args,ok=True,cache=None,**kwargs):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,timeout=45,
                         env=dict(os.environ,BALD_CACHE=str(cache) if cache else '0'),**kwargs)
        if ok:self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        if cache and os.environ.get('BALD_AUDIT_LOG'):
            with open(os.environ['BALD_AUDIT_LOG'],'ab') as log:log.write(r.stderr+b'\n')
        return r

    def elf(self):
        p=self.root/'entry.s';p.write_text('.text\n.globl _start\n_start: xor %edi,%edi\nmov $60,%eax\nsyscall\n')
        o=p.with_suffix('.o');self.run_tool(['clang','-c',p,'-o',o]);return o

    def fixture(self,folder,kind):
        folder.mkdir();out=folder/'out';target=folder/'target';alias=folder/'alias'
        if kind in ['regular','hard','link']:
            target.write_bytes(b'previous target')
            if kind=='regular':out.write_bytes(b'previous output')
            elif kind=='hard':os.link(target,out);os.link(target,alias)
            else:out.symlink_to('target')
        elif kind=='dangling':out.symlink_to('target')
        elif kind=='cycle':out.symlink_to('out')
        elif kind=='directory':out.mkdir()
        return out,target,alias

    def facts(self,out,target,alias):
        def kind(p):
            try:m=p.lstat().st_mode
            except FileNotFoundError:return 'absent'
            return 'link' if stat.S_ISLNK(m) else 'directory' if stat.S_ISDIR(m) else 'file'
        return dict(output=kind(out),target=kind(target),
                    target_preserved=not target.exists() or target.read_bytes()==b'previous target',
                    alias_preserved=not alias.exists() or alias.read_bytes()==b'previous target')

    def test_main_and_map_object_semantics_against_references(self):
        obj=self.elf()
        for lld in [False,True]:
            reference=[LLD] if lld else ['ld'];candidate=[self.root/('ld.lld' if lld else 'ld'),'--no-fork','--stats']
            for side in [False,True]:
                for kind in ['regular','hard','link','dangling','cycle','directory']:
                    outcomes=[]
                    for label,cmd in [('reference',reference),('candidate',candidate)]:
                        folder=self.root/f'{lld}-{side}-{kind}-{label}';out,target,alias=self.fixture(folder,kind)
                        flags=['-Map',out,'-o',folder/'image'] if side else ['-o',out]
                        r=self.run_tool([*cmd,obj,*flags],False)
                        facts=self.facts(out,target,alias);facts['success']=r.returncode==0;outcomes.append(facts)
                        if r.returncode==0 and label=='candidate' and kind!='directory':
                            first=out.read_bytes();self.run_tool([*cmd,obj,*flags],cache=folder/'cache')
                            self.run_tool([*cmd,obj,*flags],cache=folder/'cache');self.assertEqual(out.read_bytes(),first)
                    if not side:
                        self.assertEqual(outcomes[0],outcomes[1],(lld,side,kind,outcomes))
                    else:
                        # Bald's transactional reports replace their pathname;
                        # reference fopen writes through aliases. Preserve this
                        # deliberate ownership policy and record the split.
                        expected=dict(output='directory' if kind=='directory' else 'file',
                                      target='file' if kind in ['regular','hard','link'] else 'absent',
                                      target_preserved=True,alias_preserved=True,success=kind!='directory')
                        if kind!='directory':self.assertEqual(outcomes[1],expected,(lld,side,kind,outcomes))
                        else:self.assertEqual(outcomes[0],outcomes[1],(lld,side,kind,outcomes))

    def test_failed_links_follow_reference_destination_cleanup(self):
        missing=self.root/'missing.s';missing.write_text('.text\n.globl _start\n_start: call missing\n')
        obj=missing.with_suffix('.o');self.run_tool(['clang','-c',missing,'-o',obj])
        for lld in [False,True]:
            for kind in ['regular','hard','link','dangling','cycle','directory']:
                outcomes=[]
                for label,cmd in [('reference',[LLD] if lld else ['ld']),
                                  ('candidate',[self.root/('ld.lld' if lld else 'ld'),'--no-fork'])]:
                    folder=self.root/f'failure-{lld}-{kind}-{label}';out,target,alias=self.fixture(folder,kind)
                    r=self.run_tool([*cmd,obj,'-o',out],False)
                    self.assertNotEqual(r.returncode,0)
                    outcomes.append(self.facts(out,target,alias))
                if not lld and kind=='dangling':
                    # Transactional publication never creates a dangling
                    # symlink's target just to remove a failed link.
                    self.assertEqual(outcomes[1],dict(output='link',target='absent',target_preserved=True,alias_preserved=True))
                else:
                    self.assertEqual(outcomes[0],outcomes[1],(lld,kind,outcomes))

    def test_map_streams_and_late_report_failure_restore_main_output(self):
        obj=self.elf()
        for binary in [self.root/'ld',self.root/'ld.lld']:
            pipe=self.root/'map.pipe';os.mkfifo(pipe);identity=pipe.lstat().st_ino;received=[]
            reader=threading.Thread(target=lambda: received.append(pipe.read_bytes()),daemon=True);reader.start()
            self.run_tool([binary,'--no-fork',obj,'-Map',pipe,'-o',self.root/'image'])
            reader.join(10);self.assertFalse(reader.is_alive());self.assertIn(b'_start',received[0])
            self.assertEqual(pipe.lstat().st_ino,identity);pipe.unlink()
            out=self.root/'preserved-image';out.write_bytes(b'previous image')
            report=self.root/'missing-parent'/'map-file'
            r=self.run_tool([binary,'--no-fork',obj,'-Map',report,'-o',out],False)
            self.assertNotEqual(r.returncode,0)
            if binary.name=='ld.lld':
                self.assertEqual(out.read_bytes(),b'previous image')
            else:
                self.assertFalse(out.exists()) # GNU failed links remove stale main outputs.

    def wasm(self,size):
        p=self.root/f'data{size}.c';p.write_text(f'volatile unsigned char data[{size}]={{[0]=42,[{size-1}]=1}}; int value(void){{return data[0]+data[{size-1}];}}')
        obj=p.with_suffix('.o');self.run_tool(['clang','--target=wasm32','-O0','-c',p,'-o',obj]);return obj

    def validate_wasm(self,data):
        self.assertTrue(data.startswith(b'\0asm'));p=self.root/'check.wasm';p.write_bytes(data)
        r=self.run_tool(['node','-e','const fs=require("fs");const m=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])));if(m.exports.value()!=43)process.exit(1)',p])

    def test_wasm_streams_and_actual_buffered_and_staged_routes(self):
        for size in [1024,2*1024*1024]:
            obj=self.wasm(size);flags=['--no-entry','--export=value','--strip-all',obj]
            for driver,cmd in [('reference',[WASM]),('candidate',[self.root/'wasm-ld','--threads=1'])]:
                regular=self.root/'regular.wasm';self.run_tool([*cmd,*flags,'-o',regular]);expected=regular.read_bytes();self.validate_wasm(expected)
                for destination in ['-','/dev/stdout','/proc/self/fd/1','/dev/fd/1']:
                    r=self.run_tool([*cmd,*flags,'-o',destination],cache=self.root/'stream-cache')
                    self.assertEqual(r.stdout,expected,(size,driver,destination));self.assertFalse((self.root/'stream-cache').exists())
                for destination in ['/dev/stdout','/proc/self/fd/1','/dev/fd/1']:
                    if driver=='reference' and destination=='/dev/stdout' and os.geteuid()==0:
                        continue # As root, LLD renames its staged file over the host's /dev/stdout.
                    sink=self.root/'redirected';sink.write_bytes(b'old contents')
                    identity=sink.stat().st_ino
                    with sink.open('r+b') as output:
                        child=subprocess.run(list(map(str,[*cmd,*flags,'-o',destination])),cwd=self.root,
                            env=dict(os.environ,BALD_CACHE='0'),stdout=output,stderr=subprocess.PIPE,timeout=45)
                    if driver=='reference' and child.returncode!=0:
                        # LLD's regular-file writer tries to stage beside the
                        # /dev or /proc alias, which this unprivileged host
                        # refuses. Bald supports writing through the held fd.
                        self.assertIn(b'cannot open output',child.stderr)
                        self.assertEqual(sink.read_bytes(),b'old contents')
                    else:
                        self.assertEqual(child.returncode,0,child.stderr)
                        self.assertEqual(sink.read_bytes(),expected)
                    self.assertEqual(sink.stat().st_ino,identity)
                for report in ['--print-map','--trace','--verbose','--Map=-']:
                    mixed=self.run_tool([*cmd,*flags,report,'-o','-']).stdout
                    start=mixed.find(b'\0asm');self.assertGreaterEqual(start,0,(driver,report))
                    self.assertEqual(mixed[start:start+len(expected)],expected,(driver,report))
                old=os.stat('/dev/null');self.run_tool([*cmd,*flags,'-o','/dev/null'])
                self.assertEqual((os.stat('/dev/null').st_dev,os.stat('/dev/null').st_ino),(old.st_dev,old.st_ino))
                pipe=self.root/'pipe';os.mkfifo(pipe);old=pipe.lstat();received=[]
                reader=threading.Thread(target=lambda: received.append(pipe.read_bytes()),daemon=True);reader.start()
                self.run_tool([*cmd,*flags,'-o',pipe],cache=self.root/'pipe-cache');reader.join(10)
                self.assertFalse(reader.is_alive());self.assertEqual(received,[expected]);self.assertEqual(pipe.lstat().st_ino,old.st_ino);self.assertFalse((self.root/'pipe-cache').exists())
                pipe.unlink()
                # Closing the consumer causes a diagnosed error, without a
                # named output/cache sidecar or leftover tempfile publication.
                read_fd,write_fd=os.pipe();os.close(read_fd)
                child=subprocess.Popen(list(map(str,[*cmd,*flags,'-o','-'])),cwd=self.root,
                                       env=dict(os.environ,BALD_CACHE='0'),stdout=write_fd,stderr=subprocess.PIPE)
                os.close(write_fd);_,error=child.communicate(timeout=30);status=child.returncode
                self.assertNotEqual(status,0,(size,driver,error))
                if driver=='candidate':self.assertTrue(error)
                if driver=='candidate':
                    trace=self.root/f'trace-{size}'
                    r=self.run_tool(['strace','-f','-o',trace,'-e','trace=openat,read,write,copy_file_range',*cmd,*flags,'-o','-'])
                    self.assertEqual(r.stdout,expected)
                    text=trace.read_text()
                    # Staged::finish reopens its NamedTempFile for copy_into;
                    # the buffered stdout path never creates/reopens one.
                    created=set(re.findall(r'openat\([^\n]*?"([^"\n]*\.tmp[^"\n]*)"[^\n]*O_CREAT',text))
                    reopened={p for p in created if re.search(re.escape('"'+p+'"')+r', O_RDONLY',text)}
                    self.assertEqual(bool(reopened),size>=1024*1024,text[-3000:])
                    if os.environ.get('BALD_AUDIT_TRACE_DIR'):
                        import gzip
                        directory=Path(os.environ['BALD_AUDIT_TRACE_DIR']);directory.mkdir(parents=True,exist_ok=True)
                        with gzip.open(directory/f'wasm-{size}.strace.gz','wt') as saved:saved.write(text)
                        (directory/f'wasm-{size}.json').write_text(json.dumps(dict(size=size,created=sorted(created),reopened=sorted(reopened)),indent=2)+'\n')

if __name__=='__main__':unittest.main()
