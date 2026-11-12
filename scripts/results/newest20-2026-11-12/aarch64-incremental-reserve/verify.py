#!/usr/bin/env python3
"""Verify AArch64 small-PIC IFUNC reach beside incremental protected reserve."""
import argparse, hashlib, json, os, pathlib, re, struct, subprocess
p=argparse.ArgumentParser();p.add_argument('label');p.add_argument('binary',type=pathlib.Path);p.add_argument('output',type=pathlib.Path)
p.add_argument('--expect-failure',action='store_true');p.add_argument('--require-room',action='store_true');a=p.parse_args()
root=a.output.resolve();assert not root.exists();root.mkdir(parents=True)
sha=lambda path:hashlib.sha256(path.read_bytes()).hexdigest()
report=dict(label=a.label,binary=str(a.binary.resolve()),binary_sha256=sha(a.binary.resolve()),harness_sha256=sha(pathlib.Path(__file__)),cases=[])
def save(): (root/'results.json').write_text(json.dumps(report,indent=2)+'\n')
for hosted in (False,True):
 d=root/('hosted-got8192' if hosted else 'generated-got');d.mkdir();cmds=[]
 def run(cmd):
  r=subprocess.run(list(map(str,cmd)),capture_output=True,env=dict(os.environ,BALD_CACHE=str(d/'cache'),LC_ALL='C'),timeout=90)
  cmds.append(dict(command=list(map(str,cmd)),exit=r.returncode,stdout=r.stdout.decode(errors='replace'),stderr=r.stderr.decode(errors='replace')))
  return r
 s='.text\n.globl _start\n_start: adrp x0, _GLOBAL_OFFSET_TABLE_\n'+''.join(f'ldr x1,[x0,:gotpage_lo15:f{i}]\n' for i in range(1024))+'ret\nimpl: ret\n'
 s+=''.join(f'.globl f{i}\n.type f{i},@gnu_indirect_function\nf{i}: adr x0,impl\nret\n' for i in range(1024))
 s+='.section .data.rel.ro,"aw",@progbits\n.zero 65536\n'
 if hosted:s+='.section .got,"aw",@progbits\n.zero 8192\n'
 src=d/'input.s';obj=d/'input.o';image=d/'out';src.write_text(s)
 r=run(['clang','--target=aarch64-linux-gnu','-c',src,'-o',obj]);assert r.returncode==0,cmds[-1]
 r=run([a.binary.resolve(),'-m','aarch64elf','--incremental','--no-fork','--threads=1','-pie','--no-relax','-z','relro','-z','lazy','-z','max-page-size=65536',obj,'-o',image])
 case=dict(hosted_got=hosted,input_sha256=sha(src),object_sha256=sha(obj),commands=cmds)
 if a.expect_failure:
  assert r.returncode!=0 and b'GOT slot beyond the 15-bit page-relative range' in r.stderr,cmds[-1]
  case['expected_rejection']=True;report['cases'].append(case);save();continue
 assert r.returncode==0,cmds[-1]
 symbols=run(['readelf','-sW',image]);sections=run(['readelf','-SW',image]);assert symbols.returncode==sections.returncode==0
 def symbol(name):
  return int(next(line.split()[1] for line in symbols.stdout.decode().splitlines() if line.split() and line.split()[-1]==name),16)
 match=re.search(r'\[\s*\d+\]\s+\.igot\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)',sections.stdout.decode());assert match
 slots,slot_file,size=map(lambda word:int(word,16),match.groups());assert size==8192
 anchor=symbol('_GLOBAL_OFFSET_TABLE_');entry=symbol('_start');data=image.read_bytes();phoff=struct.unpack_from('<Q',data,32)[0];stride,count=struct.unpack_from('<HH',data,54)
 segments=[struct.unpack_from('<IIQQQQQQ',data,phoff+i*stride) for i in range(count)]
 segment=next(s for s in segments if s[0]==1 and s[3]<=entry and entry+4100<=s[3]+s[5]);offset=segment[2]+entry-segment[3]
 loads=struct.unpack_from('<1024I',data,offset+4);addresses={(anchor&~4095)+((word>>10)&4095)*8 for word in loads}
 assert len(addresses)==1024 and min(addresses)>=slots and max(addresses)+8<=slots+size
 record=d/'cache.elf-room'
 room=None
 if a.require_room:
  content=record.read_bytes();assert len(content)==40 and content[:8]==b'BALDROOM'
  at,capacity=struct.unpack_from('<QQ',content,24);assert at!=0
  assert capacity==0 if hosted else 0<capacity<32768
  room=dict(start=at,capacity=capacity,sha256=sha(record))
 case.update(passed=True,image_sha256=sha(image),got_anchor=anchor,ifunc_slots=dict(start=slots,size=size,first_load=min(addresses),last_load=max(addresses)),room=room)
 report['cases'].append(case);save()
report['passed']=True;save();print(json.dumps(dict(label=a.label,passed=True,expected_rejection=a.expect_failure)))
