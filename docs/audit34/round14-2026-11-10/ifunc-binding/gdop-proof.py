from pathlib import Path
import subprocess,os,json,sys,hashlib,shutil
p=Path(sys.argv[2]);p.mkdir(exist_ok=False);env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');candidate=Path(sys.argv[1]).resolve();before=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(p/'ld').symlink_to(candidate);gnu='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/sparc64-linux-gnu-ld.bfd';loader='/workspace/tooling/open53-dso-runtime/usr/sparc64-linux-gnu/lib64/ld-linux.so.2';rows=[]
def run(cmd):
 cmd=list(cmd)
 if str(cmd[0])==str(p/'ld'):cmd=cmd[:1]+['--no-fork','--threads=1']+cmd[1:]
 q=subprocess.run(list(map(str,cmd)),cwd=p,env=env,capture_output=True);assert q.returncode==0,(cmd,q.stderr.decode());return q
source=Path(__file__).with_name('protected-gdop.s');shutil.copy2(source,p/'library.s');run(['sparc64-linux-gnu-as','-64','-Av9','-K','PIC','library.s','-o','library.o'])
(p/'main.c').write_text('extern int g(void);extern void*lib_word;extern void*lib_addr(void);int run(void){void *volatile x=(void*)g;return(x!=lib_word)|((x!=lib_addr())<<1)|((g()!=7)<<2)|((((int(*)(void))lib_word)()!=7)<<3);}\n');run(['clang','--target=sparc64-linux-gnu','-O1','-fPIE','-ffreestanding','-fno-asynchronous-unwind-tables','-c','main.c','-o','main.o']);(p/'start.s').write_text('.text\n.globl _start\n_start:\n save %sp,-176,%sp\n call run\n nop\n mov %o0,%l0\n mov 1,%g1\n mov %l0,%o0\n ta 0x6d\n nop\n');run(['llvm-mc','-triple=sparcv9-linux-gnu','-filetype=obj','start.s','-o','start.o']);(p/'preload.c').write_text('int g(void){return99;}\n'.replace('return99','return 99'));run(['clang','--target=sparc64-linux-gnu','-O1','-fPIC','-ffreestanding','-c','preload.c','-o','preload.o']);run([gnu,'-shared','preload.o','-o','preload.so'])
for policy,args in [('plain',[]),('full',['-Bsymbolic']),('functions',['-Bsymbolic-functions'])]:
 for implementation,ld in [('GNU',gnu),('candidate',p/'ld')]:
  image=policy+implementation+'.so';run([ld,'-shared','-soname',image,'library.o',*args,'-o',image]);exe=image+'.exe';run([gnu,'-pie','-dynamic-linker','/lib64/ld-linux.so.2','start.o','main.o',image,'-rpath',str(p),'-o',exe]);row=dict(policy=policy,implementation=implementation,relocations=run(['llvm-readelf','-rW',image]).stdout.decode())
  for preload in [False,True]:
   cmd=['qemu-sparc64-static',loader,'--library-path',str(p)]+(['--preload',str(p/'preload.so')]if preload else[])+[str(p/exe)];q=subprocess.run(cmd,env=env,capture_output=True);row['preload_exit'if preload else'exit']=q.returncode;row['preload_stderr'if preload else'stderr']=q.stderr.decode()
  rows.append(row);print(policy,implementation,row['exit'],row['preload_exit'])
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==before
(p/'results.json').write_text(json.dumps({'candidate':str(candidate),'candidate_sha256':before,'rows':rows},indent=2)+'\n')
