#!/usr/bin/env python3
"""Matched PE controls for many identities, dense relocations and full/ThinLTO."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess
from bench_env import controlled_environment

p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path);p.add_argument('--output',type=Path,required=True);p.add_argument('--samples',type=int,default=15);p.add_argument('--cpu',type=int,default=max(os.sched_getaffinity(0)));p.add_argument('--case', action='append', help='run only named cases');a=p.parse_args()
root=a.output.resolve();root.mkdir(parents=True,exist_ok=True)
os.sched_setaffinity(0,{a.cpu});env=controlled_environment();env['BALD_CACHE']='off'
binaries={name:path.resolve() for name,path in [('baseline',a.baseline),('candidate',a.candidate)]}
def run(args):
 r=subprocess.run(list(map(str,args)),cwd=root,env=env,capture_output=True,timeout=90)
 if r.returncode:raise RuntimeError(str(args)+'\n'+r.stderr.decode())
 return r
for arm,binary in binaries.items():
 folder=root/arm;folder.mkdir(exist_ok=True)
 for mode in ['lld-link','ld.lld']:
  path=folder/mode;path.unlink(missing_ok=True);path.symlink_to(binary)
fixtures={}
start=root/'main.s';start.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup:mov $42,%eax\nret\n')
run(['llvm-mc','-triple=x86_64-windows-msvc','-filetype=obj',start,'-o','main.obj'])
objects=[root/'main.obj']
for i in range(256):
 src=root/f'part{i}.s';src.write_text(f'.text\n.globl function{i}\nfunction{i}:mov ${i},%eax\nret\n')
 out=src.with_suffix('.obj');run(['llvm-mc','-triple=x86_64-windows-msvc','-filetype=obj',src,'-o',out]);objects.append(out)
fixtures['many-objects']=objects
empty=root/'empty.s';empty.write_text('.text\n')
run(['llvm-mc','-triple=x86_64-windows-msvc','-filetype=obj',empty,'-o','empty.obj'])
empty_bytes=(root/'empty.obj').read_bytes();empty_objects=[]
for i in range(256):
 out=root/f'empty{i}.obj';out.write_bytes(empty_bytes);empty_objects.append(out)
fixtures['identical-empty-objects']=[root/'main.obj',*empty_objects]
payload=root/'payload.s';payload.write_text('.section .foo,"dr"\n.zero 128\n')
run(['llvm-mc','-triple=x86_64-windows-msvc','-filetype=obj',payload,'-o','payload.obj'])
payload_bytes=(root/'payload.obj').read_bytes();section_count=struct.unpack_from('<H',payload_bytes,2)[0]
word=next(struct.unpack_from('<I',payload_bytes,20+i*40+20)[0] for i in range(section_count) if payload_bytes[20+i*40:28+i*40].rstrip(b'\0')==b'.foo')+16
payload_objects=[];sample_keys=set()
for i in range(256):
 data=bytearray(payload_bytes);struct.pack_into('<I',data,word,i);out=root/f'payload{i}.obj';out.write_bytes(data);payload_objects.append(out)
 middle=(len(data)-8)//2;sample_keys.add(bytes(data[:8]+data[middle:middle+8]+data[-16:]))
assert len(sample_keys)==1
fixtures['colliding-unequal-content']=[root/'main.obj',*payload_objects]
src=root/'relocations.s';src.write_text(start.read_text()+'.data\n.globl target\ntarget:.quad 7\n'+'.quad target\n'*8192)
run(['llvm-mc','-triple=x86_64-windows-msvc','-filetype=obj',src,'-o','relocations.obj'])
fixtures['dense-relocations']=[root/'relocations.obj']
for mode in ['full','thin']:
 objs=[]
 for name,source in [('caller','int f(int);int mainCRTStartup(void){return f(41);}'),('callee','int f(int x){return x+1;}')]:
  src=root/(mode+name+'.c');src.write_text(source);out=src.with_suffix('.obj')
  run(['clang','--target=x86_64-pc-windows-msvc','-O2','-flto'+('=thin' if mode=='thin' else ''),'-c',src,'-o',out]);objs.append(out)
 fixtures[mode+'-lto']=objs

def fact(path,case):
 data=path.read_bytes();pe=struct.unpack_from('<I',data,60)[0];entry=struct.unpack_from('<I',data,pe+40)[0]
 count=struct.unpack_from('<H',data,pe+6)[0];table=pe+24+struct.unpack_from('<H',data,pe+20)[0]
 payload_fact={}
 if case=='colliding-unequal-content':
  for i in range(count):
   if data[table+i*40:table+i*40+8].rstrip(b'\0')==b'.foo':
    size,rva,raw_size,raw=struct.unpack_from('<4I',data,table+i*40+8)
    words=[struct.unpack_from('<I',data,raw+128*n+16)[0] for n in range(256)]
    assert words==list(range(256)),words
    payload_fact={'preserved_distinct_payload_words':len(words),'payload_word_sum':sum(words)}
    break
  assert payload_fact
 for i in range(count):
  size,rva,raw_size,raw=struct.unpack_from('<4I',data,table+i*40+8)
  if rva<=entry<rva+min(size,raw_size):
   at=raw+entry-rva;assert data[at:at+6]==bytes.fromhex('b82a000000c3'),data[at:at+16].hex();return {'entry_returns':42,**payload_fact}
 raise AssertionError('entry unbacked')
report={'cpu':a.cpu,'counter':'instructions:u','samples':a.samples,'artifacts':{arm:{'path':str(binary),'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()} for arm,binary in binaries.items()},'rows':[]}
for mode in ['lld-link','ld.lld']:
 for case,objects in fixtures.items():
  if a.case and case not in a.case: continue
  values={arm:[] for arm in binaries};facts={}
  for sample in range(a.samples):
   for arm in (['baseline','candidate'] if sample%2==0 else ['candidate','baseline']):
    out=root/(arm+'-'+mode+'-'+case+'.exe');log=root/(arm+'-'+mode+'-'+case+'-'+str(sample)+'.perf')
    flags=['/entry:mainCRTStartup','/subsystem:console','/nodefaultlib','/timestamp:0','/out:'+str(out)] if mode=='lld-link' else ['-m','i386pep','-e','mainCRTStartup','-o',out]
    run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',log,'--',root/arm/mode,'--no-fork','--threads=1',*flags,*objects])
    values[arm].append(int(re.search(r'^(\d+);[^\n]*instructions:u',log.read_text(),re.M)[1]));facts[arm]=fact(out,case)
  assert facts['baseline']==facts['candidate']
  change=(statistics.median(values['candidate'])/statistics.median(values['baseline'])-1)*100
  report['rows'].append({'mode':mode,'case':case,'samples':values,'percent_change':change,'facts':facts})
  (root/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(mode,case,f'{change:+.6f}%',flush=True)
