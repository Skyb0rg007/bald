from pathlib import Path
import subprocess,os,json,hashlib,shutil
p=Path('/tmp/r14-ifunc-final-preexisting-replay');p.mkdir(exist_ok=False);source=Path('/tmp/round14-qualified-debug/ifunc');env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');gnu=Path('/workspace/.bald-tools/cross-binutils-2.44/usr/bin/sparc64-linux-gnu-ld.bfd');loader='/workspace/tooling/open53-dso-runtime/usr/sparc64-linux-gnu/lib64/ld-linux.so.2';bins=[('GNU',gnu),('80b',Path('/tmp/round14-optimized-baseline-80b813-bald')),('d112',Path('/tmp/round14-optimized-baseline-d112bd8-bald')),('final',Path('/tmp/round14-final-debug-bald'))];rows=[]
sha=lambda x:hashlib.file_digest(x.open('rb'),'sha256').hexdigest()
for case,policy,input_dir,obj,args,preloads in [('default-functions','functions','reference','sparc64-default.o',['-Bsymbolic-functions'],['preload.so']),('default-list-excluded','list-excluded','reference','sparc64-default.o',['--dynamic-list=list'],['preload.so']),('native-default-functions','functions','alias','native-default.o',['-Bsymbolic-functions'],['preload-g.so','preload-alias.so'])]:
 for implementation,binary in bins:
  work=p/(case+'-'+implementation);work.mkdir();origin=source/input_dir;inputs={}
  for name in [obj,'main.o','start.o','list',*preloads]:
   if(origin/name).exists():shutil.copy2(origin/name,work/name);inputs[name]=sha(work/name)
  # Use exact same final object bytes, candidate soname, policy flags and main objects.
  image='sparc64-default-'+policy+'-candidate.so'if input_dir=='reference'else'native-default-1-fn-candidate.so';command=[str(binary),*(['--no-fork','--threads=1']if implementation!='GNU'else[]),'-shared','-soname',image,obj,*args,'-o',image];commands=[]
  def run(cmd):
   q=subprocess.run(cmd,cwd=work,env=env,capture_output=True);commands.append(dict(argv=cmd,exit=q.returncode,stderr=q.stderr.decode()));assert q.returncode==0,(cmd,q.stderr);return q
  before=sha(binary);run(command);exe=image+'.exe';run([str(gnu),'-pie','-dynamic-linker','/lib64/ld-linux.so.2','start.o','main.o',image,'-rpath',str(work),'-o',exe]);outcomes={}
  for preload in [None,*preloads]:
   cmd=['qemu-sparc64-static',loader,'--library-path',str(work)]+(['--preload',str(work/preload)]if preload else[])+[str(work/exe)];q=subprocess.run(cmd,cwd=work,env=env,capture_output=True);outcomes[preload or'normal']=dict(exit=q.returncode,stderr=q.stderr.decode(),argv=cmd)
  assert sha(binary)==before
  row=dict(case=case,implementation=implementation,binary=str(binary),binary_sha256=before,input_sha256=inputs,commands=commands,outcomes=outcomes);rows.append(row);print(case,implementation,{k:v['exit']for k,v in outcomes.items()},flush=True)
(p/'results.json').write_text(json.dumps(dict(exact_final_fixture_root=str(source),rows=rows),indent=2)+'\n')
for case in ['default-functions','default-list-excluded','native-default-functions']:
 rows_case=[r for r in rows if r['case']==case];a=next(r for r in rows_case if r['implementation']=='80b');b=next(r for r in rows_case if r['implementation']=='d112');c=next(r for r in rows_case if r['implementation']=='final');assert a['input_sha256']==b['input_sha256']==c['input_sha256'];assert{k:v['exit']for k,v in a['outcomes'].items()}=={k:v['exit']for k,v in b['outcomes'].items()}=={k:v['exit']for k,v in c['outcomes'].items()}
