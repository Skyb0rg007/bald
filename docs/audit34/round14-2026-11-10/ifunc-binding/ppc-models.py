from pathlib import Path
import subprocess,os,json,sys,hashlib
p=Path(sys.argv[2]);p.mkdir(exist_ok=False);candidate=Path(sys.argv[1]).resolve();before=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(p/'ld').symlink_to(candidate);env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');gnu='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/powerpc-linux-gnu-ld.bfd';rows=[]
def run(cmd):
 cmd=list(cmd)
 if str(cmd[0])==str(p/'ld'):cmd=cmd[:1]+['--no-fork','--threads=1']+cmd[1:]
 q=subprocess.run(list(map(str,cmd)),cwd=p,env=env,capture_output=True);assert q.returncode==0,(cmd,q.stderr.decode());return q
source='static int impl(void){return7;}static void*res(void){return(void*)impl;}VIS int g(void)__attribute__((ifunc("res")));void*lib_word=(void*)g;void*lib_addr(void){void*x=(void*)g;__asm__ volatile(""::"r"(x));return x;}\n'.replace('return7','return 7');(p/'list').write_text('{ lib_addr; };\n')
for model in ['-fpic','-fPIC']:
 for visibility,attr in [('default',''),('protected','__attribute__((visibility("protected")))'),('hidden','__attribute__((visibility("hidden")))')]:
  base=model[1:]+'-'+visibility;(p/(base+'.c')).write_text(source.replace('VIS',attr));run(['clang','--target=powerpc-linux-gnu','-O1',model,'-msecure-plt','-ffreestanding','-fno-asynchronous-unwind-tables','-c',base+'.c','-o',base+'.o'])
  for policy,args in [('plain',[]),('full',['-Bsymbolic']),('functions',['-Bsymbolic-functions']),('list',['--dynamic-list=list'])]:
   for implementation,ld in [('GNU',gnu),('candidate',p/'ld')]:
    image=base+policy+implementation+'.so';q=subprocess.run(list(map(str,[ld,*(['--no-fork','--threads=1']if implementation=='candidate'else[]),'-shared','-soname',image,base+'.o',*args,'-o',image])),cwd=p,env=env,capture_output=True);row=dict(model=model,visibility=visibility,policy=policy,implementation=implementation,link=q.returncode,stderr=q.stderr.decode())
    if q.returncode==0:row.update(relocations=run(['llvm-readelf','-rW',image]).stdout.decode(),dynsym=run(['llvm-readelf','--dyn-syms','-W',image]).stdout.decode())
    rows.append(row)
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==before
(p/'results.json').write_text(json.dumps({'candidate':str(candidate),'candidate_sha256':before,'rows':rows},indent=2)+'\n');print('rows',len(rows),'linkfails',[(r['model'],r['visibility'],r['policy'],r['implementation'],r['stderr'])for r in rows if r['link']])
