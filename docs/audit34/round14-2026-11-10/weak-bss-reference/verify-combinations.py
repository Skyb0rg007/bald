from pathlib import Path
import hashlib,json,os,shutil,subprocess,sys
fixtures=Path(__file__).parent
binary=Path(sys.argv[1]).resolve();root=Path(sys.argv[2]).resolve();root.mkdir(exist_ok=False)
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1')
before=sha(binary);driver=root/'ld';driver.symlink_to(binary);rows=[]
for variant,source in [('combined',fixtures/'sbss-combination/all.s'),('no-bss',fixtures/'no-bss-reference/all.s')]:
 sourcepath=root/(variant+'.s');shutil.copy2(source,sourcepath);obj=root/(variant+'.o')
 subprocess.run(['llvm-mc','-filetype=obj','-triple','x86_64',str(sourcepath),'-o',str(obj)],check=True,env=env,timeout=60)
 for scripts in [[],['ro.ld'],['keep.ld'],['ro.ld','keep.ld'],['keep.ld','ro.ld'],['after.ld']]:
  for mode in [[],['-static'],['-static','-pie','--no-dynamic-linker']]:
   outputs={}
   for label,linker in [('GNU','/usr/bin/ld'),('candidate',str(driver))]:
    image=root/(str(len(rows))+'-'+label)
    command=[linker,*(['--no-fork','--threads=1']if label=='candidate'else[]),*mode,*[q for name in scripts for q in ['-T',str(fixtures/'sbss-combination'/name)]],str(obj),'-o',str(image)]
    p=subprocess.run(command,env=env,capture_output=True,text=True,timeout=60)
    entry={'command':command,'link_status':p.returncode,'stderr':p.stderr}
    if not p.returncode:entry.update(exit_status=subprocess.run([str(image)],capture_output=True,env=env,timeout=60).returncode,layout=subprocess.check_output(['readelf','-SW','-sW',str(image)],text=True,env=env,timeout=60))
    outputs[label]=entry
   same=outputs['GNU'].get('exit_status')==outputs['candidate'].get('exit_status') and outputs['GNU']['link_status']==outputs['candidate']['link_status']==0
   rows.append({'variant':variant,'scripts':scripts,'mode':mode,'pass':same,'outputs':outputs})
assert before==sha(binary)
report={'process_policy':'Bald --no-fork --threads=1; RAYON_NUM_THREADS=1; every subprocess timeout60s. Reference argv and functional assertions unchanged.','subprocess_timeout_seconds':60,'binary':str(binary),'binary_sha256':before,'cases':len(rows),'passed':sum(r['pass']for r in rows),'records':rows}
(root/'results.json').write_text(json.dumps(report,indent=2)+'\n')
print(report['passed'], '/',report['cases'])
