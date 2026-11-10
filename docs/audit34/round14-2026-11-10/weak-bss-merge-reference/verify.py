from pathlib import Path
import hashlib,json,os,re,shutil,subprocess,sys
fixtures=Path(__file__).parent
reference_only=sys.argv[1]=='--reference-only'
binary=None if reference_only else Path(sys.argv[1]).resolve()
root=Path(sys.argv[2]).resolve();root.mkdir(exist_ok=False)
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1')
reference=Path('/usr/bin/ld');before=sha(binary)if binary else None
reference_version=subprocess.check_output([str(reference),'--version'],text=True).splitlines()[0]
rows=[];inputs={}
if binary:(root/'ld').symlink_to(binary)
for data1 in [False,True]:
 for sdata in [False,True]:
  name=f'd{int(data1)}s{int(sdata)}';source=root/(name+'.s');shutil.copy2(fixtures/source.name,source);obj=root/(name+'.o')
  command=['llvm-mc','-triple','x86_64','-filetype=obj',str(source),'-o',str(obj)]
  subprocess.run(command,check=True);inputs[source.name]=sha(source);inputs[obj.name]=sha(obj)
  for anchor in ['.data','.data1','.rodata']:
   for side in ['BEFORE','AFTER']:
    index=len(rows);script=root/f'case-{index}.ld';script.write_text(f'SECTIONS {{ .ins : {{ *(.tag) }} }} INSERT {side} {anchor};')
    outputs={}
    for label,linker in [('GNU',reference)]+([]if reference_only else [('candidate',root/'ld')]):
     image=root/f'case-{index}-{label}'
     cmd=[str(linker),*(['--no-fork','--threads=1'] if label=='candidate' else []),'-T',str(script),str(obj),'-o',str(image)]
     p=subprocess.run(cmd,capture_output=True,text=True,env=env)
     out={'command':cmd,'link_status':p.returncode,'stderr':p.stderr}
     if not p.returncode:
      table=subprocess.check_output(['readelf','-SW','-sW',str(image)],text=True)
      symbols={l.split()[-1]:int(l.split()[1],16)for l in table.splitlines()if len(l.split())>=8 and l.split()[-1]in ['dv','sd','_edata','__bss_start','_end']}
      out.update(image_sha256=sha(image),layout=table,symbols=symbols,relative_to_dv={n:v-symbols['dv']for n,v in symbols.items()})
     outputs[label]=out
    match=True if reference_only else outputs['GNU'].get('relative_to_dv')==outputs['candidate'].get('relative_to_dv')
    rows.append({'data1':data1,'sdata':sdata,'anchor':anchor,'side':side,'script':script.read_text(),'pass':match and all(o['link_status']==0 for o in outputs.values()),'outputs':outputs})
assert binary is None or before==sha(binary)
report={'mode':'reference-only'if reference_only else'candidate-reference-comparison','cases':len(rows),'passed':sum(r['pass']for r in rows),'binary':str(binary)if binary else None,'binary_sha256':before,'GNU':{'path':str(reference),'version':reference_version,'sha256':sha(reference)},'input_sha256':inputs,'records':rows}
(root/'results.json').write_text(json.dumps(report,indent=2)+'\n');print(report['passed'],'/',report['cases'])
