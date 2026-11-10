from pathlib import Path
import subprocess,os,json,sys,hashlib
p=Path(sys.argv[2]);p.mkdir(exist_ok=False);env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');candidate=Path(sys.argv[1]).resolve();before=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(p/'ld').symlink_to(candidate);gnu='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/powerpc-linux-gnu-ld.bfd';loader='/workspace/tooling/round14-ppc32-runtime/usr/powerpc-linux-gnu/lib/ld.so.1';rows=[]
def run(cmd):
 cmd=list(cmd)
 if str(cmd[0])==str(p/'ld'):cmd=cmd[:1]+['--no-fork','--threads=1']+cmd[1:]
 q=subprocess.run(list(map(str,cmd)),cwd=p,env=env,capture_output=True);assert q.returncode==0,(cmd,q.stderr.decode());return q
sources={'dep':'int seed=7;int other(void){return seed;}','library':'extern int seed;extern int other(void);static int impl(void){return 7;}static void *res(void){return seed==7&&other()==7?(void*)impl:0;}__attribute__((visibility("protected")))int g(void)__attribute__((ifunc("res")));void*lib_word=(void*)g;void*lib_addr(void){void*x=(void*)g;__asm__volatile(""::"r"(x));return x;}','main':'extern int g(void);extern void*lib_word;extern void*lib_addr(void);int run(void){void *volatile x=(void*)g;return(x!=lib_word)|((x!=lib_addr())<<1)|((g()!=7)<<2)|((((int(*)(void))lib_word)()!=7)<<3);}'.replace('__asm__volatile','__asm__ volatile')}
sources['library']=sources['library'].replace('__asm__volatile','__asm__ volatile')
for name,source in sources.items():
 (p/(name+'.c')).write_text(source+'\n');run(['clang','--target=powerpc-linux-gnu','-O1',os.environ.get('PPC_PIC_MODEL','-fpic'),'-msecure-plt','-ffreestanding','-fno-asynchronous-unwind-tables','-c',name+'.c','-o',name+'.o'])
(p/'start.s').write_text('.text\n.globl _start\n_start:\n bl run\n li 0,1\n sc\n b .\n');run(['llvm-mc','-triple=powerpc-linux-gnu','-filetype=obj','start.s','-o','start.o']);run([gnu,'-shared','-soname','dep.so','dep.o','-o','dep.so']);(p/'list').write_text('{ lib_addr; };\n')
for policy,options in [('plain',[]),('full',['-Bsymbolic']),('functions',['-Bsymbolic-functions']),('list',['--dynamic-list=list'])]:
 for implementation,ld in [('GNU',gnu),('candidate',p/'ld')]:
  image=policy+implementation+'.so';run([ld,'-shared','-soname',image,'library.o','dep.so',*options,'-o',image]);exe=image+'.exe';run([gnu,'-pie','-dynamic-linker','/lib/ld.so.1','start.o','main.o',image,'dep.so','-rpath',str(p),'-o',exe]);q=subprocess.run(['qemu-ppc-static',loader,'--library-path',str(p),str(p/exe)],env=env,capture_output=True);rows.append(dict(policy=policy,implementation=implementation,exit=q.returncode,stderr=q.stderr.decode(),relocations=run(['llvm-readelf','-rW',image]).stdout.decode()));print(policy,implementation,q.returncode)
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==before
(p/'results.json').write_text(json.dumps({'candidate':str(candidate),'candidate_sha256':before,'rows':rows},indent=2)+'\n')

assert len(rows)==8 and all(r["exit"]==0 for r in rows),rows
