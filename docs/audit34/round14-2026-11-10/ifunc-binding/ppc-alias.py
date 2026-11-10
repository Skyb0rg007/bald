from pathlib import Path
import subprocess,os,json,sys,hashlib
p=Path(sys.argv[2]);p.mkdir(exist_ok=False);env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');candidate=Path(sys.argv[1]).resolve();candidate_start_sha=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(p/'ld').symlink_to(candidate);gnu='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/powerpc-linux-gnu-ld.bfd';loader='/workspace/tooling/round14-ppc32-runtime/usr/powerpc-linux-gnu/lib/ld.so.1';rows=[]
def run(cmd):
 cmd=list(cmd)
 if str(cmd[0])==str(p/'ld'):cmd=cmd[:1]+['--no-fork','--threads=1']+cmd[1:]
 q=subprocess.run(list(map(str,cmd)),cwd=p,env=env,capture_output=True);assert q.returncode==0,(cmd,q.stderr.decode());return q
source='static int impl(void){return 7;} static void *res(void){return (void*)impl;} __attribute__((visibility("protected"))) int g(void)__attribute__((ifunc("res"))); ALIAS void *lib_word=(void*)g;void *alias_word=(void*)alias;void *lib_addr(void){return(void*)g;}void *alias_addr(void){return(void*)alias;}\n'
for label,alias,args in [('native-default','extern int alias(void)__attribute__((alias("g")));',[]),('native-protected','extern int alias(void)__attribute__((alias("g"),visibility("protected")));',[]),('defsym','extern int alias(void);',['--defsym','alias=g']),('script','extern int alias(void);',['alias.ld']),('script-chain','extern int alias(void);',['chain.ld'])]:
 (p/(label+'.c')).write_text(source.replace('ALIAS',alias));run(['clang','--target=powerpc-linux-gnu','-O1',os.environ.get('PPC_PIC_MODEL','-fpic'),'-msecure-plt','-ffreestanding','-fno-asynchronous-unwind-tables','-c',label+'.c','-o',label+'.o'])
(p/'main.c').write_text('extern void*lib_word,*alias_word;extern void*lib_addr(void),*alias_addr(void);int run(void){return(lib_word!=alias_word)|((lib_addr()!=alias_addr())<<1)|((((int(*)(void))lib_word)()!=7)<<2)|((((int(*)(void))alias_word)()!=7)<<3);}\n');run(['clang','--target=powerpc-linux-gnu','-O1','-fPIE','-msecure-plt','-ffreestanding','-fno-asynchronous-unwind-tables','-c','main.c','-o','main.o']);(p/'start.s').write_text('.text\n.globl _start\n_start:\n bl run\n li 0,1\n sc\n b .\n');run(['llvm-mc','-triple=powerpc-linux-gnu','-filetype=obj','start.s','-o','start.o'])
for name in ['g','alias']:
 (p/('preload-'+name+'.c')).write_text('int '+name+'(void){return99;}\n'.replace('return99','return 99'))
 run(['clang','--target=powerpc-linux-gnu','-O1',os.environ.get('PPC_PIC_MODEL','-fpic'),'-msecure-plt','-ffreestanding','-fno-asynchronous-unwind-tables','-c','preload-'+name+'.c','-o','preload-'+name+'.o'])
 run([gnu,'-shared','preload-'+name+'.o','-o','preload-'+name+'.so'])
(p/'alias.ld').write_text('alias = g;\n');(p/'chain.ld').write_text('alias0 = g; alias = alias0; pad = 7;\n')
for label,args in [('native-default',[]),('native-protected',[]),('defsym',['--defsym','alias=g']),('script',['alias.ld']),('script-chain',['chain.ld'])]:
 for symbolic in [[],['-Bsymbolic'],['-Bsymbolic-functions']]:
  for implementation,ld in [('GNU',gnu),('candidate',p/'ld')]:
   image=label+'-'+str(len(symbolic))+'-'+('-Bsymbolic-functions'in symbolic and'fn'or'all')+'-'+implementation+'.so';run([ld,'-shared','-soname',image,label+'.o',*args,*symbolic,'-o',image]);exe=image+'.exe';run([gnu,'-pie','-dynamic-linker','/lib/ld.so.1','start.o','main.o',image,'-rpath',str(p),'-o',exe]);q=subprocess.run(['qemu-ppc-static',loader,'--library-path',str(p),str(p/exe)],env=env,capture_output=True);row=dict(alias=label,options=symbolic,implementation=implementation,exit=q.returncode,stderr=q.stderr.decode())
   for name in ['g','alias']:
    pre=subprocess.run(['qemu-ppc-static',loader,'--library-path',str(p),'--preload',str(p/('preload-'+name+'.so')),str(p/exe)],env=env,capture_output=True);row['preload_'+name+'_exit']=pre.returncode;row['preload_'+name+'_stderr']=pre.stderr.decode()
   rows.append(row);print(label,symbolic,implementation,q.returncode,row['preload_g_exit'],row['preload_alias_exit'])
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==candidate_start_sha
(p/'results.json').write_text(json.dumps({'candidate':str(candidate),'candidate_sha256':candidate_start_sha,'rows':rows},indent=2)+'\n')

for subject in [r for r in rows if r["implementation"]=="candidate"]:
 reference=next(r for r in rows if r["implementation"]=="GNU" and r["alias"]==subject["alias"] and r["options"]==subject["options"])
 assert subject["exit"]==reference["exit"]==0,(subject,reference)
 assert all(subject[k]==reference[k]for k in ["preload_g_exit","preload_alias_exit"]),(subject,reference)
