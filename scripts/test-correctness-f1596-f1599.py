#!/usr/bin/env python3
"""Regression checks for correctness backlog F1596–F1599. Pass the bald binary."""
import pathlib, subprocess, sys, os, tempfile
from reference_lld import reference_lld
reference=pathlib.Path(reference_lld('ld.lld'))
os.environ['BALD_CACHE']='off'
b=str(pathlib.Path(sys.argv[1]).resolve())
work=tempfile.TemporaryDirectory(prefix='bald-f1596-')
d=pathlib.Path(work.name); os.chdir(d)
def run(*a):
 p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 assert p.returncode==0,(a,p.stderr.decode())
 return p.stdout.decode()
def write(n,s): pathlib.Path(n).write_text(s)
write('b.s','.globl _start\n.text\n_start: ret\n.data\n.long 5\n')
run('as','b.s','-o','b.o')
write('t.ld','SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .w ALIGN(0x1000) + (. & 0xfff) : { *(.none) } .x ALIGN(0x1000) + (. & 0xfff) : { *(.none) . = ALIGN(. != 0 ? 8 : 1); } . = ALIGN(8); e = .; }')
run(b,'-T','t.ld','b.o','-o','b')
assert '0000000000010008' in run('nm','b'),run('nm','b')
print('F1597 PASS')
write('p.s','.text\n.globl code\ncode: blr\n.section .opd,"aw"\n.quad code,0,0\n')
run('clang','--target=powerpc64-linux-gnu','-c','p.s','-o','p.o')
write('p.ld','SECTIONS { . = 0x10000000; .text : { *(.text) } .opd : { *(.opd) } }')
run(b,'-m','elf64ppc','-T','p.ld','p.o','-o','p')
h=run('readelf','-h','p'); sec=run('readelf','-SW','p')
entry=h.split('Entry point address:')[1].split()[0]
assert int(entry,16)==int(sec.split('.opd')[1].split()[1],16),(h,sec)
write('no-opd.ld','SECTIONS { . = 0x10000000; .text : { *(.text) } /DISCARD/ : { *(.opd) } }')
run(b,'-m','elf64ppc','-T','no-opd.ld','p.o','-o','p')
assert int(run('readelf','-h','p').split('Entry point address:')[1].split()[0],16)==0
print('F1596 PASS')
write('l.ver','V1 { global: s0; lib_get; };')
write('l.c','long s0=4000; long lib_get(void){return s0;}')
write('m.c','#include <stdio.h>\nlong s0=3000; extern long v; asm(".symver v,s0@V1"); long lib_get(void); int main(){printf("%ld %ld %ld\\n",s0,v,lib_get());}')
run('gcc','-fPIC','-shared','l.c','-Wl,--version-script=l.ver','-o','libl.so')
run('gcc','-fno-pic','-c','m.c','-o','m.o')
for mode,expected in [('ld','3000 3000 3000'),('ld.lld','3000 4000 3000')]:
 bindir=d/mode;bindir.mkdir(exist_ok=True)
 target=bindir/('ld.bfd' if mode=='ld' else mode);target.unlink(missing_ok=True);target.symlink_to(b)
 run('gcc','-B'+str(bindir)+'/', '-fuse-ld='+('bfd' if mode=='ld' else 'lld'), '-no-pie','m.o','-L.','-ll','-Wl,-rpath,.','-o','m')
 output=run('./m').strip()
 if mode=='ld.lld':
  refdir=d/'reference';refdir.mkdir(exist_ok=True)
  (refdir/'ld.lld').symlink_to(reference)
  run('gcc','-B'+str(refdir)+'/','-fuse-ld=lld','-no-pie','m.o','-L.','-ll','-Wl,-rpath,.','-o','ref')
  expected=run('./ref').strip()
  symbols=run('readelf','--dyn-syms','-W','m')
  assert symbols.index(' s0\n') < symbols.index(' s0@V1')
 assert output==expected,(mode,output,expected)
 print(mode,'version binding PASS')
# Verify both hash styles and both library/regular-object command-line orders.
for mode in ['ld', 'ld.lld']:
 for style in ['gnu','sysv']:
  for library_first in [False,True]:
   inputs=['-Wl,--no-as-needed','-L.','-ll','m.o'] if library_first else ['m.o','-L.','-ll']
   common=['-no-pie',*inputs,'-Wl,-rpath,.','-Wl,--hash-style='+style]
   run('gcc','-B'+str(d/mode)+'/','-fuse-ld='+('bfd' if mode=='ld' else 'lld'),*common,'-o','m')
   ref_flags=['-B'+str(d/'reference')+'/','-fuse-ld=lld'] if mode=='ld.lld' else []
   run('gcc',*ref_flags,*common,'-o','ref')
   assert run('./m')==run('./ref'),(mode,style,library_first,run('./m'),run('./ref'))
print('hash styles and library order PASS')
write('definition.c','long s0=3000;')
write('split.c',pathlib.Path('m.c').read_text().replace('long s0=3000;', 'extern long s0;'))
run('gcc','-fPIE','-c','split.c','-o','split.o')
run('gcc','-fPIE','-c','definition.c','-o','definition.o')
for mode in ['ld','ld.lld']:
 for objects in [['definition.o','split.o'],['split.o','definition.o']]:
  common=['-pie',*objects,'-L.','-ll','-Wl,-rpath,.']
  run('gcc','-B'+str(d/mode)+'/','-fuse-ld='+('bfd' if mode=='ld' else 'lld'),*common,'-o','m')
  ref_flags=['-B'+str(d/'reference')+'/','-fuse-ld=lld'] if mode=='ld.lld' else []
  run('gcc',*ref_flags,*common,'-o','ref')
  assert run('./m')==run('./ref'),(mode,objects,run('./m'),run('./ref'))
print('separate definitions and PIE PASS')
write('l.ver','V1 { }; V2 { global: s0; lib_get; } V1;')
write('l.c','long old=4000,new=5000; asm(".symver old,s0@V1"); asm(".symver new,s0@@V2"); long lib_get(void){return new;}')
run('gcc','-fPIC','-shared','l.c','-Wl,--version-script=l.ver','-o','libl.so')
for mode in ['ld','ld.lld']:
 run('gcc','-B'+str(d/mode)+'/', '-fuse-ld='+('bfd' if mode=='ld' else 'lld'), '-no-pie','m.o','-L.','-ll','-Wl,-rpath,.','-o','m')
 output=run('./m').strip()
 run('gcc',*(['-B'+str(d/'reference')+'/','-fuse-ld=lld'] if mode=='ld.lld' else []),'-no-pie','m.o','-L.','-ll','-Wl,-rpath,.','-o','ref')
 assert output==run('./ref').strip(),(mode,output,run('./ref'))
 assert output.startswith('3000 4000 ')
print('non-default versions PASS')
