from pathlib import Path
import subprocess,os,json,sys,hashlib
p=Path(sys.argv[2]);p.mkdir(exist_ok=False);candidate=Path(sys.argv[1]).resolve();loader=Path(sys.argv[3]).resolve();before=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(p/'ld').symlink_to(candidate);env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');gnu='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/powerpc-linux-gnu-ld.bfd';rows=[]
def run(cmd):
 cmd=list(cmd)
 if str(cmd[0])==str(p/'ld'):cmd=cmd[:1]+['--no-fork','--threads=1']+cmd[1:]
 q=subprocess.run(list(map(str,cmd)),cwd=p,env=env,capture_output=True);assert q.returncode==0,(cmd,q.stderr.decode());return q
def cc(name,model):run(['clang','--target=powerpc-linux-gnu','-O1',model,'-msecure-plt','-ffreestanding','-fno-stack-protector','-fno-asynchronous-unwind-tables','-c',name+'.c','-o',name+'.o'])
(p/'start.s').write_text('.text\n.globl _start\n_start:\n bl run\n li 0,1\n sc\n b .\n');run(['llvm-mc','-triple=powerpc-linux-gnu','-filetype=obj','start.s','-o','start.o'])
(p/'main.c').write_text('extern int g(void);extern void*lib_word;extern void*lib_addr(void);int run(void){void*volatile x=(void*)g;return(x!=lib_word)|((x!=lib_addr())<<1)|((g()!=7)<<2)|((((int(*)(void))lib_word)()!=7)<<3)|((((int(*)(void))lib_addr())()!=7)<<4);}\n');cc('main','-fPIE')
(p/'preload.c').write_text('int g(void){return 99;}\n');cc('preload','-fPIC');run([gnu,'-shared','preload.o','-o','preload.so']);(p/'list').write_text('{ lib_addr; };\n')
source='static int impl(void){return 7;}static void*res(void){return(void*)impl;}VIS int g(void)__attribute__((ifunc("res")));void*lib_word=(void*)g;void*lib_addr(void){void*x=(void*)g;__asm__ volatile(""::"r"(x));return x;}\n'
for model in ['-fpic','-fPIC']:
 for visibility,attr in [('default',''),('protected','__attribute__((visibility("protected")))')]:
  name=model[1:]+'-'+visibility;(p/(name+'.c')).write_text(source.replace('VIS',attr));cc(name,model)
  for policy,args in [('plain',[]),('full',['-Bsymbolic']),('functions',['-Bsymbolic-functions']),('list',['--dynamic-list=list'])]:
   for implementation,ld in [('GNU',gnu),('candidate',p/'ld')]:
    image=name+'-'+policy+'-'+implementation+'.so';run([ld,'-shared','-soname',image,name+'.o',*args,'-o',image]);exe=image+'.exe';run([gnu,'-pie','-dynamic-linker','/lib/ld.so.1','start.o','main.o',image,'-rpath',str(p),'-o',exe]);cmd=['qemu-ppc-static',str(loader),'--library-path',str(p)];q=subprocess.run(cmd+[str(p/exe)],env=env,capture_output=True);pre=subprocess.run(cmd+['--preload',str(p/'preload.so'),str(p/exe)],env=env,capture_output=True);row=dict(model=model,visibility=visibility,policy=policy,implementation=implementation,exit=q.returncode,stderr=q.stderr.decode(),preload_exit=pre.returncode,preload_stderr=pre.stderr.decode());rows.append(row);print(model,visibility,policy,implementation,q.returncode,pre.returncode,flush=True)
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==before
(p/'results.json').write_text(json.dumps(dict(candidate=str(candidate),candidate_sha256=before,loader=str(loader),loader_sha256=hashlib.file_digest(loader.open('rb'),'sha256').hexdigest(),rows=rows),indent=2)+'\n')
for subject in [r for r in rows if r['implementation']=='candidate']:
 reference=next(r for r in rows if r['implementation']=='GNU' and all(r[k]==subject[k]for k in ['model','visibility','policy']))
 assert subject['exit']==reference['exit']==0,(subject,reference)
 assert subject['preload_exit']==reference['preload_exit'],(subject,reference)
print('PPC normal/preload reference matches',len(rows))
