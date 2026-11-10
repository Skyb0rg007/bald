#!/usr/bin/env python3
"""GNU PROVIDE opening, archive demand, and INSERT DEFINED reference cases."""
import argparse, hashlib, os, subprocess, tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--bald',type=Path,required=True);p.add_argument('--reference',type=Path,default=Path('/usr/bin/ld'));p.add_argument('--allow-known-bugs',action='store_true');a=p.parse_args()
env=dict(os.environ,BALD_CACHE='0');fail=[]
def ok(args):
 r=subprocess.run([str(x) for x in args],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 assert r.returncode==0,(args,r.returncode,r.stdout,r.stderr)
 return r.stdout
with a.bald.open('rb') as f:print('Candidate:',a.bald.resolve(),'sha256='+hashlib.file_digest(f,'sha256').hexdigest())
print('Reference:',ok([a.reference,'--version']).splitlines()[0])
with tempfile.TemporaryDirectory(prefix='round17-script35-') as tmp:
 d=Path(tmp)
 for side,target in [('gnu',a.reference),('bald',a.bald)]:
  b=d/side;b.mkdir();(b/'ld').symlink_to(target.resolve())
 def gcc(side,args):return ok(['gcc','-B'+str(d/side)+'/',*args])
 def compare(label,args,want,stack=False):
  for side in ['gnu','bald']:
   out=d/(label+'-'+side);gcc(side,[*args,'-o',out]);got=ok([out])
   if stack:
    f=next(l.split() for l in ok(['readelf','-SW',out]).splitlines() if '.stack' in l.split());got+='stack-size='+f[f.index('.stack')+4]+'\n'
   print(label,side,repr(got),flush=True)
   if got!=want:
    assert side=='bald' and a.allow_known_bugs,(label,side,got,want)
    fail.append(label)
 (d/'main.c').write_text('#include <stdio.h>\nextern void handler(void);int main(void){puts("main");handler();return 0;}\n')
 for name in ['generic','fallback']:
  (d/(name+'.c')).write_text('#include <stdio.h>\n__attribute__((constructor)) static void ctor(void){puts("ctor '+name+'");}void '+name+'(void){puts("'+name+'");}\n')
 for name in ['main','generic','fallback']:ok(['gcc','-O1','-c',d/(name+'.c'),'-o',d/(name+'.o')])
 ok(['ar','rcs',d/'libsupport.a',d/'generic.o',d/'fallback.o'])
 for order,statements,want in [('forward','PROVIDE(handler = fallback); PROVIDE(fallback = generic);','ctor generic\nctor fallback\nmain\ngeneric\n'),('reverse','PROVIDE(fallback = generic); PROVIDE(handler = fallback);','ctor fallback\nmain\nfallback\n')]:
  for spelling in ['implicit','insert']:
   script=d/'chain.ld';script.write_text(statements if spelling=='implicit' else 'SECTIONS { .text.extra : { *(.text.extra) } '+statements+' } INSERT AFTER .text;')
   link=[str(script)] if spelling=='implicit' else ['-Wl,-T,'+str(script)]
   compare(order+'-'+spelling,[d/'main.o',*link,d/'libsupport.a'],want)
 verbose=ok([a.reference,'--verbose']).split('==================================================')[1]
 full='\n'.join(line for line in verbose.splitlines() if 'SEARCH_DIR' not in line)+'\n'
 assert '\nSECTIONS\n{\n' in full
 (d/'board.ld').write_text(full.replace('\nSECTIONS\n{\n','\n__stack_size = 0x4000;\nSECTIONS\n{\n',1))
 (d/'stack.ld').write_text('SECTIONS { PROVIDE(__stack_size = 0x800); .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; } } INSERT AFTER .bss;')
 (d/'size.c').write_text('#include <stdio.h>\nextern char __stack_size[];int main(void){printf("stack=%#lx\\n",(unsigned long)__stack_size);return 0;}\n')
 ok(['gcc','-O1','-c',d/'size.c','-o',d/'size.o'])
 for spelling,provide,inside in [('plain','PROVIDE',False),('hidden','PROVIDE_HIDDEN',False),('inside','PROVIDE',True)]:
  (d/'board.ld').write_text(full.replace('\nSECTIONS\n{\n','\nSECTIONS\n{\n __stack_size = 0x4000;\n' if inside else '\n__stack_size = 0x4000;\nSECTIONS\n{\n',1))
  (d/'stack.ld').write_text('SECTIONS { '+provide+'(__stack_size = 0x800); .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; } } INSERT AFTER .bss;')
  compare('opened-before-full-'+spelling,['-no-pie',d/'size.o','-Wl,-T,'+str(d/'stack.ld'),'-Wl,-T,'+str(d/'board.ld')],'stack=0x800\nstack-size=000800\n',True)
 (d/'board.ld').write_text(full.replace('\nSECTIONS\n{\n','\n__stack_size = 0x4000;\nSECTIONS\n{\n',1))
 (d/'prior.ld').write_text('PROVIDE(__stack_size = 0x800);')
 compare('implicit-before-full-without-coordinates',['-no-pie',d/'size.o',d/'prior.ld','-Wl,-T,'+str(d/'board.ld')],'stack=0x4000\n')
 (d/'native.c').write_text('char __stack_size[16];')
 ok(['gcc','-c',d/'native.c','-o',d/'native.o'])
 (d/'stack.ld').write_text('SECTIONS { PROVIDE(__stack_size = 0x800); } INSERT BEFORE .text;')
 (d/'later.ld').write_text('PROVIDE(__stack_size = 0x4e);')
 compare('opened-before-native-later-provide',['-no-pie',d/'size.o','-Wl,-T,'+str(d/'stack.ld'),d/'native.o',d/'later.ld'],'stack=0x800\n')
 compare('opened-before-native-later-provide-cli',['-no-pie',d/'size.o','-Wl,--defsym=unrelated=1','-Wl,-T,'+str(d/'stack.ld'),d/'native.o',d/'later.ld'],'stack=0x800\n')
 (d/'stack.ld').write_text('SECTIONS { __stack_size = 0x800; .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; } } INSERT AFTER .bss;')
 (d/'defaults.ld').write_text('__stack_reserve = DEFINED(__stack_size) ? __stack_size : 0x2000;')
 (d/'reserve.c').write_text('#include <stdio.h>\nextern char __stack_reserve[];int main(void){printf("reserve=%#lx\\n",(unsigned long)__stack_reserve);return 0;}\n')
 ok(['gcc','-O1','-c',d/'reserve.c','-o',d/'reserve.o'])
 for label,tail in [('implicit',[d/'defaults.ld']),('defsym',['-Wl,--defsym=__stack_reserve=DEFINED(__stack_size)?__stack_size:0x2000'])]:
  compare('defined-layout-'+label,['-no-pie',d/'reserve.o','-Wl,-T,'+str(d/'stack.ld'),*tail],'reserve=0x2000\n')
print('All GNU reference expectations passed; no skips. Candidate mismatches:',len(fail));assert not fail or a.allow_known_bugs
