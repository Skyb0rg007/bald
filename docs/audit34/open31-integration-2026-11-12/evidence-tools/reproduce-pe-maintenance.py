#!/usr/bin/env python3
"""Independent LLD23 evidence for PE fixture/oracle maintenance; root runs this."""
import argparse, json, os, pathlib, struct, subprocess
p=argparse.ArgumentParser()
p.add_argument('--lld', required=True, help='Pinned rust-lld executable (LLD23)')
p.add_argument('--clang', required=True)
p.add_argument('--readobj', required=True)
p.add_argument('--directory', default='/tmp/open31-pe-fixture-repro')
a=p.parse_args(); d=pathlib.Path(a.directory); d.mkdir(parents=True,exist_ok=True)
def run(cmd):
 r=subprocess.run([str(x) for x in cmd],cwd=d,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 print(json.dumps({'command':[str(x) for x in cmd],'returncode':r.returncode,'stdout':r.stdout,'stderr':r.stderr}))
 r.check_returncode(); return r.stdout
for name in ['lld-link','ld.lld']:
 link=d/name
 if not link.exists(): link.symlink_to(pathlib.Path(a.lld).resolve())
version=run([d/'lld-link','--version']); assert 'LLD 23.' in version, version

def pe(path):
 b=path.read_bytes(); coff=struct.unpack_from('<I',b,60)[0]+4
 nsec=struct.unpack_from('<H',b,coff+2)[0]; opt=coff+20
 magic=struct.unpack_from('<H',b,opt)[0]; dd=opt+(112 if magic==0x20b else 96)
 er,esz=struct.unpack_from('<II',b,dd); sh=opt+struct.unpack_from('<H',b,coff+16)[0]
 def offset(r):
  for i in range(nsec):
   size,va,rawsize,raw=struct.unpack_from('<IIII',b,sh+40*i+8)
   if va<=r<va+max(size,rawsize): return raw+r-va
  raise AssertionError(hex(r))
 def u32(r): return struct.unpack_from('<I',b,offset(r))[0]
 def string(r):
  o=offset(r); return b[o:b.index(0,o)].decode()
 names=[string(u32(u32(er+32)+4*i)) for i in range(u32(er+24))]
 return {'export_rva':er,'dll_name_rva':u32(er+12),'dll_name_delta':u32(er+12)-er,'dll_name':string(u32(er+12)),'names':names,'directory_hex':b[offset(er):offset(er)+esz].hex()}
(d/'fx.s').write_text('.text\n.globl fx\nfx: ret\n')
run([a.clang,'--target=x86_64-pc-windows-msvc','-c','fx.s','-o','fx.obj'])
run([d/'lld-link','/dll','/noentry','/nodefaultlib','/export:fx','/export:forward=other.function_5,@2,NONAME','/out:audit.dll','fx.obj'])
layout=pe(d/'audit.dll'); print(json.dumps({'layout':layout})); assert layout['dll_name_delta']==40
(d/'weak.c').write_text('int impl(int x) { return x+3; }\nint alias_fn(int) __attribute__((weak,alias("impl")));\nint sval=4; extern int walias __attribute__((weak,alias("sval")));\n__attribute__((weak)) int hook(int x) { return x+1; }\n__attribute__((weak)) int g=7; int api(int x) { return hook(x)+g; }\n')
exports={}
for mode in ['native','lto']:
 flags=[] if mode=='native' else ['-flto']
 run([a.clang,'--target=x86_64-w64-windows-gnu','-O1',*flags,'-c','weak.c','-o',mode+'.obj'])
 run([d/'ld.lld','-m','i386pep','--shared','--export-all-symbols','--Xlink=/lldsavetemps','--Xlink=/noentry','-o',mode+'.dll',mode+'.obj'])
 exports[mode]=pe(d/(mode+'.dll'))['names']; print(json.dumps({'mode':mode,'exports':exports[mode]}))
assert exports['native']==['api','impl','sval'], exports
assert exports['lto']==['api','g','hook','impl','sval'], exports
for obj in sorted(d.glob('*.obj')):
 if obj.name not in ['fx.obj','lto.obj']:
  run([a.readobj,'--symbols',obj])
(d/'evidence.json').write_text(json.dumps({'version':version,'layout':layout,'exports':exports},indent=2)+'\n')
