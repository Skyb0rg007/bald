#!/usr/bin/env python3
"""Mach-O dead-declaration load policy: cached patch vs cold bald and LLD23."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

p=argparse.ArgumentParser();p.add_argument('bald',type=Path);p.add_argument('--expect-fixed',action='store_true');a=p.parse_args()
reference=Path('/workspace/bald/target/reference-lld/a4af03bf3aa012ec/ld64.lld')
def run(args,env=None):
 out=subprocess.run([str(x) for x in args],env={**os.environ,**(env or {})},text=True,capture_output=True)
 assert out.returncode==0,(args,out.stdout,out.stderr)
 return out

def loads(file):
 data=file.read_bytes();at=32;result=[]
 for _ in range(struct.unpack_from('<I',data,16)[0]):
  cmd,size=struct.unpack_from('<II',data,at)
  if cmd in [0xc,0x80000018]:
   off=struct.unpack_from('<I',data,at+8)[0];name=data[at+off:at+size].split(b'\0')[0].decode();result.append((cmd==0x80000018,name))
  at+=size
 return sorted(result)

print('candidate',a.bald);print('reference',run([reference,'--version']).stdout.strip())
root=Path(tempfile.mkdtemp(prefix='round17-macho-dead-',dir='/dev/shm'));sdk=root/'sdk'
lib=sdk/'usr/lib';lib.mkdir(parents=True)
framework=sdk/'System/Library/Frameworks/Foo.framework';framework.mkdir(parents=True)
for file,install,symbols in [(lib/'libSystem.tbd','/usr/lib/libSystem.B.dylib','_puts, dyld_stub_binder'),(lib/'libp.tbd','/usr/lib/libp.dylib','_p1, _p2'),(framework/'Foo.tbd','/System/Library/Frameworks/Foo.framework/Versions/A/Foo','_foo_f, _foo_d')]:
 file.write_text(f"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '{install}'\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ {symbols} ]\n...\n")
cases=[('new-dead-strong','extern int foo_d __attribute__((weak_import)); int main(void){return &foo_d?foo_d:0;}','int helper(void){return 1;}','extern int foo_f(void); int helper(void){return (int)(long)foo_f;}',['-framework','Foo'],True,False),('new-dead-weak','int main(void){return 0;}','int helper(void){return 1;}','extern int foo_f(void) __attribute__((weak_import)); int helper(void){return foo_f?foo_f():0;}',['-framework','Foo'],False,True),('flat-remove-last-dead-weak','int live0(void); int main(void){return live0();}','extern int p1(void) __attribute__((weak_import)); int live0(void){return 0;} int dead0(void){return (int)(long)p1;}','int live0(void){return 0;} int dead0(void){return 0;}',['-lp','-flat_namespace'],True,False)]
failures=0
for label,main,before,after,flags,oldweak,newweak in cases:
 for arch in ['x86_64','arm64']:
  sub=root/(label+'-'+arch);sub.mkdir();(sub/'main.c').write_text(main);(sub/'helper.c').write_text(before)
  def compile(name):run(['clang','-target',arch+'-apple-macos11','-O1','-c',sub/(name+'.c'),'-o',sub/(name+'.o')])
  compile('main');compile('helper')
  def link(linker,out,cache=False):
   args=[linker,'-arch',arch,'-platform_version','macos','11.0','11.0','-syslibroot',sdk,'-lSystem',*flags,'-dead_strip','-o',out,sub/'main.o',sub/'helper.o']
   env={'BALD_CACHE':str(sub/'cache') if cache else '0'}
   if cache:args[1:1]=['--incremental','--no-fork','--stats']
   return run(args,env).stderr
  cached=sub/'cached';link(a.bald,cached,True)
  install='/usr/lib/libp.dylib' if '-lp' in flags else '/System/Library/Frameworks/Foo.framework/Versions/A/Foo'
  assert (oldweak,install) in loads(cached),(label,arch,'before',loads(cached))
  time.sleep(1.1);(sub/'helper.c').write_text(after);compile('helper')
  stats=link(a.bald,cached,True);fresh=sub/'fresh';link(a.bald,fresh);ref=sub/'reference';link(reference,ref)
  assert loads(fresh)==loads(ref),(label,arch,loads(fresh),loads(ref))
  assert (newweak,install) in loads(fresh),(label,arch,loads(fresh))
  patch=any(line.startswith('bald: patch-link:') for line in stats.splitlines())
  mismatch=loads(cached)!=loads(fresh);failures+=mismatch
  print(label,arch,'patch-link=',patch,'cached weak=',(True,install) in loads(cached),'fresh/LLD weak=',newweak,'match=',not mismatch)
  print('\n'.join(x for x in stats.splitlines() if 'patch-link' in x or 'declined' in x))
  if a.expect_fixed:assert not mismatch and patch,(label,arch,stats,loads(cached),loads(fresh))
assert failures==0 if a.expect_fixed else failures>0
print('mismatching cached outputs',failures,'of6; artifacts',root)
