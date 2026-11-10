from pathlib import Path
import json,sys
evidence=Path(__file__).with_name('preexisting-final-fixture-replay')/'results.json'
import hashlib
assert hashlib.file_digest(evidence.open('rb'),'sha256').hexdigest()=='eb018f3f4918eee0961479183cbaf6dd476ec40b69e37491389ad6ca886a145d'
p=Path(sys.argv[1]);load=lambda name:json.loads((p/name/'results.json').read_text())['rows']
rows=load('reference');assert len(rows)==90;known=[]
for subject in [r for r in rows if r['implementation']=='candidate']:
 if subject['visibility']=='protected':
  assert subject['kind']=='IFUNC',subject
  pieces=subject['word_reloc'].split();wire=int(pieces[1],16);ppc=subject['machine']=='ppc32';shift=8 if ppc else 32;kind=wire&((1<<shift)-1);symbol=wire>>shift
  if kind==(248 if ppc else 249):assert symbol==0 and int(pieces[-1],16)==int(subject['g_value'],16),subject
  else:assert kind==(1 if ppc else 32) and symbol and pieces[-3:]==['g','+','0'],subject
 if 'exit'in subject:
  reference=next(r for r in rows if r['implementation']=='GNU' and all(r[k]==subject[k]for k in ['machine','visibility','policy']))
  assert subject['exit']==reference['exit']==0,(subject,reference)
  if subject['preload_exit']!=reference['preload_exit']:
   assert subject['machine']=='sparc64' and subject['visibility']=='default' and subject['policy']in ['functions','list-excluded'] and(subject['preload_exit'],reference['preload_exit'])==(7,14),(subject,reference)
   pieces=subject['word_reloc'].split();assert subject['kind']=='FUNC' and int(pieces[1],16)==22 and int(pieces[-1],16)==int(subject['g_value'],16),subject
   known.append(dict(machine='sparc64',visibility='default',policy=subject['policy'],check='preload_exit',subject=7,GNU=14,baseline80b=7,baselined112=7))
assert len(known)==2,known
rows=load('alias');assert len(rows)==30
for s in [r for r in rows if r['implementation']=='candidate']:
 r=next(r for r in rows if r['implementation']=='GNU' and r['alias']==s['alias'] and r['options']==s['options']);assert s['exit']==r['exit']==0
 for key in ['preload_g_exit','preload_alias_exit']:
  if s[key]!=r[key]:
   assert s['alias']=='native-default' and s['options']==['-Bsymbolic-functions'] and key=='preload_alias_exit' and(s[key],r[key])==(0,9),(s,r,key)
   known.append(dict(alias=s['alias'],options=s['options'],check=key,subject=s[key],GNU=r[key],baseline=0))
assert len(known)==3,known
rows=load('dependency');assert len(rows)==8 and all(r['exit']==0 for r in rows)
rows=load('gdop');assert len(rows)==6 and all(r['exit']==0 and r['preload_exit']==7 for r in rows)
for name in ['ppc-alias-small','ppc-alias-large']:
 rows=load(name);assert len(rows)==30
 for s in [r for r in rows if r['implementation']=='candidate']:
  r=next(r for r in rows if r['implementation']=='GNU' and r['alias']==s['alias'] and r['options']==s['options']);assert s['exit']==r['exit']==0
  assert all(s[k]==r[k]for k in ['preload_g_exit','preload_alias_exit']),(name,s,r)
for name in ['ppc-dependency-small','ppc-dependency-large']:
 rows=load(name);assert len(rows)==8 and all(r['exit']==0 for r in rows)
rows=load('ppc-runtime');assert len(rows)==32
for s in [r for r in rows if r['implementation']=='candidate']:
 r=next(r for r in rows if r['implementation']=='GNU' and all(r[k]==s[k]for k in ['model','visibility','policy']));assert s['exit']==r['exit']==0 and s['preload_exit']==r['preload_exit'],(s,r)
rows=load('ppc-models');assert len(rows)==48 and all(r['link']==0 for r in rows)
wire=json.loads((p/'ppc-models'/'wire-results.json').read_text())['rows'];assert len(wire)==16 and all(r['wire_checks_passed']for r in wire)
rows=load('ppc-packed');assert len(rows)==8 and all(r['facts']['wire_checks_passed'] and 'pack-relative-relocs ignored'in r['link_stderr']for r in rows)
summary=dict(all_checks_passed=True,baseline_replay_evidence='preexisting-final-fixture-replay/results.json',baseline_replay_sha256='eb018f3f4918eee0961479183cbaf6dd476ec40b69e37491389ad6ca886a145d',known_preexisting_GNU_divergences=known,metadata_control_rows=90,SPARC=dict(normal=64,preload=86),PPC=dict(model_rows=48,protected_wire_rows=16,packed_option_ignored_rows=8,normal=108,preload=152))
(p/'checked-summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary))
