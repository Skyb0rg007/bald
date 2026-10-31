#!/usr/bin/env python3
"""Matched whole-link Callgrind controls; no wall-time equivalence claim."""
import argparse, gzip, hashlib, json, os, re, statistics, subprocess
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path);p.add_argument('destination',type=Path);a=p.parse_args()
a.baseline=a.baseline.resolve();a.candidate=a.candidate.resolve();root=a.destination.resolve();root.mkdir(parents=True,exist_ok=True)
env=dict(os.environ,BALD_CACHE='off',RAYON_NUM_THREADS='1',VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
def run(cmd):return subprocess.run(list(map(str,cmd)),env=env,cwd=root,capture_output=True,check=True)
def obj(name,source,target='x86_64-linux-gnu'):
 s=root/(name+'.s');s.write_text(source);o=s.with_suffix('.o');run(['clang','--target='+target,'-c',s,'-o',o]);return o
controls=[]
for count in [8,512]:
 elf=obj('elf'+str(count),'.text\n.globl _start\n_start: ret\n'+''.join(f'.section .text.f{i},"ax",@progbits\n.globl f{i}\n.type f{i},@function\nf{i}: ret\n' for i in range(count)))
 for flavor,flags in [('bald',[]),('ld.lld',[]),('bald',['-shared']),('bald',['--gc-sections']),('bald',['-r']),('bald',['--emit-relocs'])]:
  controls.append((f'elf-{count}-{flavor}-'+('-'.join(flags) or 'plain'),flavor,[elf,*flags]))
 for arch in ['x86_64','arm64']:
  macho=obj(f'macho{count}{arch}','.text\n.globl _main\n_main: ret\n'+''.join(f'_f{i}: .cfi_startproc\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n' for i in range(count))+'.subsections_via_symbols\n',arch+'-apple-macos13')
  for flags in [[],['-dead_strip'],['-alias','_main','_main_alias']]:
   controls.append((f'macho-{count}-{arch}-'+('alias' if '-alias' in flags else 'gc' if flags else 'all'),'ld64.lld',[macho,'-arch',arch,'-platform_version','macos','13.0','13.0','-static','-e','_main',*flags]))
 # ref.func activates the scanner on ordinary supported SIMD.
 # llvm-mc enables the object features explicitly.
 s=root/f'wasm{count}.s';s.write_text('.functype run () -> (v128)\n.globl run\nrun:\n.functype run () -> (v128)\nf32.const 1.5\nf32x4.splat\n'+('f32.const 1.5\nf32x4.splat\ndrop\n'*count)+'end_function\n.functype getref () -> (funcref)\n.globl getref\ngetref:\n.functype getref () -> (funcref)\nref.func run\nend_function\n')
 wasm=s.with_suffix('.o');run(['llvm-mc','--triple=wasm32','-mattr=+simd128,+reference-types','-filetype=obj',s,'-o',wasm])
 controls.append((f'wasm-{count}-scanner','wasm-ld',[wasm,'--no-entry','--export=run','--export=getref']))
# Dynamic symbol spelling, canonical IFUNC, and TLS-map report controls.
lib=obj('dynlib','.text\n.globl foo\n.type foo,@function\nfoo: ret\n.data\n.globl dv\n.type dv,@object\n.size dv,4\ndv: .long 7\n')
version=root/'versions.map';version.write_text('VA { global: foo; dv; local: *; };')
shared=root/'libcontrol.so';run(['ld','-shared',lib,'--version-script='+str(version),'-o',shared])
user=obj('dynuse','.text\n.globl _start\n_start: call foo@PLT\nmov dv(%rip),%eax\nret\n')
controls.append(('elf-version-import-copy','bald',[user,shared]))
ifunc=obj('ifunc','.text\n.globl _start\n_start: lea ifn(%rip),%rax\nmovq ifn@GOTPCREL(%rip),%rax\nret\n.globl ifn\n.type ifn,@gnu_indirect_function\nifn: ret\n')
controls.append(('elf-canonical-ifunc','bald',[ifunc,shared,'-E']))
controls.append(('elf-ifunc-emit-relocs','bald',[ifunc,'--emit-relocs']))
controls.append(('elf-forced-root','bald',[lib,'-shared','-u','undx']))
c=root/'tls.c';c.write_text('_Thread_local int t1=5; _Thread_local int tz; int g=7; int _start(void){return t1+tz+g;}')
tls=root/'tls.o';run(['clang','--target=wasm32','-O2','-matomics','-mbulk-memory','-c',c,'-o',tls])
controls.append(('wasm-tls-map','wasm-ld',[tls,'--shared-memory','--max-memory=131072','-Map='+str(root/'tls.map')]))
dense=obj('dense-library','.text\n'+''.join(f'.globl f{i}\n.type f{i},@function\nf{i}: ret\n' for i in range(128)))
dense_versions=root/'dense.map';dense_versions.write_text(''.join(f'V{i} {{ global: f{i}; '+('local: *; ' if i==127 else '')+'};\n' for i in range(128)))
dense_shared=root/'libdense.so';run(['ld','-shared',dense,'--version-script='+str(dense_versions),'-o',dense_shared])
dense_user=obj('dense-user','.text\n.globl _start\n_start:\n'+''.join(f'call f{i}@PLT\n' for i in range(128))+'ret\n')
controls.append(('elf-dense-version-imports','bald',[dense_user,dense_shared]))
for arch in ['x86_64','arm64']:
 source='.text\n.globl _main\n_main: '+('callq _f0' if arch=='x86_64' else 'bl _f0')+'\nret\n.globl _pers\n_pers: ret\n'+''.join(f'_f{i}: .cfi_startproc\n.cfi_personality 155, _pers\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n' for i in range(512))+'.subsections_via_symbols\n'
 personality=obj('personalities-'+arch,source,arch+'-apple-macos13')
 controls.append(('macho-512-'+arch+'-personality-gc','ld64.lld',[personality,'-arch',arch,'-platform_version','macos','13.0','13.0','-static','-e','_main','-dead_strip']))
controls.sort(key=lambda row: 0 if '-personality-gc' in row[0] else 1)
for kind,binary in [('baseline',a.baseline),('candidate',a.candidate)]:
 d=root/kind;d.mkdir(exist_ok=True)
 for flavor in ['bald','ld.lld','ld64.lld','wasm-ld']:
  path=d/flavor
  if path.is_symlink():path.unlink()
  path.symlink_to(binary)
binary_infos={k:dict(path=str(v),sha256=hashlib.sha256(v.read_bytes()).hexdigest()) for k,v in [('baseline',a.baseline),('candidate',a.candidate)]}
rows=[]
for name,flavor,flags in controls:
 pairs=[]
 for kind in ['baseline','candidate']:
  cmd=[root/kind/flavor,*([] if flavor=='wasm-ld' else ['--no-fork']),'--threads=1',*flags,'-o',root/f'{name}-{kind}.out']
  run(['setarch','x86_64','-R',*cmd])
 for pair in range(3):
  counts={}
  for kind in (['baseline','candidate'] if pair%2==0 else ['candidate','baseline']):
   profile=root/f'{name}-{pair}-{kind}.cg'
   cmd=[root/kind/flavor,*([] if flavor=='wasm-ld' else ['--no-fork']),'--threads=1',*flags,'-o',root/f'{name}-{kind}.out']
   result=run(['setarch','x86_64','-R','/workspace/tooling/valgrind/usr/bin/valgrind','--tool=callgrind','--callgrind-out-file='+str(profile),*cmd])
   data=profile.read_bytes();counts[kind]=int(re.search(rb'^summary: (\d+)',data,re.M)[1]);assert counts[kind]>0
   with gzip.open(str(profile)+'.gz','wb') as stream:stream.write(data)
   profile.unlink()
  pairs.append(counts)
 ratio=statistics.median(p['candidate']/p['baseline'] for p in pairs)
 rows.append(dict(name=name,flavor=flavor,arguments=list(map(str,flags)),pairs=pairs,median_ratio=ratio))
 print(name,ratio,flush=True)
 (root/'performance.json').write_text(json.dumps(dict(protocol='ASLR disabled for both binaries; CLI threads=1 and RAYON_NUM_THREADS=1; existing output files; three alternating whole-process Ir pairs; strict median ratio <1.01',binaries=binary_infos,controls=rows),indent=2)+'\n')
assert all(row['median_ratio']<1.01 for row in rows)
