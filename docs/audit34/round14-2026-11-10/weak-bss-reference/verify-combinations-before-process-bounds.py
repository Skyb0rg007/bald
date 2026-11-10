from pathlib import Path
import hashlib,json,os,shutil,subprocess,sys
fixtures=Path(__file__).parent
binary=Path(sys.argv[1]).resolve();root=Path(sys.argv[2]).resolve();root.mkdir(exist_ok=False)
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
before=sha(binary);driver=root/'ld';driver.symlink_to(binary);rows=[]
for variant,source in [('combined',fixtures/'sbss-combination/all.s'),('no-bss',fixtures/'no-bss-reference/all.s')]:
 sourcepath=root/(variant+'.s');shutil.copy2(source,sourcepath);obj=root/(variant+'.o')
 subprocess.run(['llvm-mc','-filetype=obj','-triple','x86_64',str(sourcepath),'-o',str(obj)],check=True)
 for scripts in [[],['ro.ld'],['keep.ld'],['ro.ld','keep.ld'],['keep.ld','ro.ld'],['after.ld']]:
  for mode in [[],['-static'],['-static','-pie','--no-dynamic-linker']]:
   outputs={}
   for label,linker in [('GNU','/usr/bin/ld'),('candidate',str(driver))]:
    image=root/(str(len(rows))+'-'+label)
    command=[linker,*mode,*[q for name in scripts for q in ['-T',str(fixtures/'sbss-combination'/name)]],str(obj),'-o',str(image)]
    p=subprocess.run(command,env=dict(os.environ,BALD_CACHE='0'),capture_output=True,text=True)
    entry={'command':command,'link_status':p.returncode,'stderr':p.stderr}
    if not p.returncode:entry.update(exit_status=subprocess.run([str(image)],capture_output=True).returncode,layout=subprocess.check_output(['readelf','-SW','-sW',str(image)],text=True))
    outputs[label]=entry
   same=outputs['GNU'].get('exit_status')==outputs['candidate'].get('exit_status') and outputs['GNU']['link_status']==outputs['candidate']['link_status']==0
   rows.append({'variant':variant,'scripts':scripts,'mode':mode,'pass':same,'outputs':outputs})
assert before==sha(binary)
report={'binary':str(binary),'binary_sha256':before,'cases':len(rows),'passed':sum(r['pass']for r in rows),'records':rows}
(root/'results.json').write_text(json.dumps(report,indent=2)+'\n')
print(report['passed'], '/',report['cases'])
