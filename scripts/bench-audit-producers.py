#!/usr/bin/env python3
"""Compare producer-append instructions: BASELINE_BENCH CANDIDATE_BENCH OUTPUT_DIRECTORY."""
import os,sys,pathlib,subprocess,re,json,statistics,hashlib,shutil
root=pathlib.Path(sys.argv[3]).resolve();root.mkdir(parents=True,exist_ok=True)
bins={k:pathlib.Path(v).resolve() for k,v in zip(['baseline','candidate'],sys.argv[1:3])}
env=os.environ.copy()
valgrind=shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
if pathlib.Path('/workspace/tooling/valgrind/usr/libexec/valgrind').is_dir():
 env['VALGRIND_LIB']='/workspace/tooling/valgrind/usr/libexec/valgrind'
report={'profile':'ci-test, default features; append function only','pairs':3,'binaries':{k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in bins.items()},'cases':{}}
for shape,count in [('empty',4096),('shared',4096),('unique',1024),('conflict',4096),('partial',4096),('strip',4096)]:
 counts={k:[] for k in bins};hashes={k:[] for k in bins}
 for pair in range(3):
  for arm in (['baseline','candidate'] if pair%2==0 else ['candidate','baseline']):
   cg=root/f'{shape}-{pair}-{arm}.cg';out=root/f'{shape}-{arm}.wasm'
   args=[valgrind,'--tool=callgrind','--collect-atstart=no','--toggle-collect=*metadata*append*',f'--callgrind-out-file={cg}',str(bins[arm]),str(count),'3',shape,'10',str(out)]
   p=subprocess.run(args,env=env,capture_output=True,text=True)
   if p.returncode: raise RuntimeError(p.stderr)
   n=int(re.search(r'^summary: (\d+)',cg.read_text(),re.M)[1]);assert n>0,(shape,arm,n)
   counts[arm].append(n);hashes[arm].append(hashlib.sha256(out.read_bytes()).hexdigest())
 delta=statistics.median([b/a-1 for a,b in zip(counts['baseline'],counts['candidate'])])*100
 same=len(set(hashes['baseline']+hashes['candidate']))==1
 report['cases'][shape]={'instructions':counts,'paired_median_percent':delta,'output_sha256':hashes,'outputs_equal':same,'pass':delta<1 and (same or shape=='unique')}
 print(shape,delta,flush=True)
(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
assert all(c['pass'] for c in report['cases'].values()), [k for k,v in report['cases'].items() if not v['pass']]
