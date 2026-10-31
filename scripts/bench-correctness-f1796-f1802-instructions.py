#!/usr/bin/env python3
"""Count linker instructions using fixtures from the paired benchmark: FIXTURES OUTPUT."""
import hashlib, json, os, sys
from pathlib import Path
import subprocess as sp
root=Path(sys.argv[1]).resolve(); dest=Path(sys.argv[2]).resolve();dest.mkdir(parents=True, exist_ok=True)
env=dict(os.environ,BALD_CACHE='off')
rows={}
for mode in ['ld','ld.lld']:
 for workload in ['ordinary','wrapped_archive']:
  counts={}
  for version in ['baseline','candidate']:
   inputs=[root/'main.o']
   if workload=='ordinary':inputs.extend(root/f'{i}.o' for i in range(64))
   else:inputs.extend([root/'wrappers.o',root/'libdefs.a',*[f'--wrap=f0_{j}' for j in range(128)]])
   out=dest/f'{mode}-{workload}-{version}.out'
   args=[os.environ.get('VALGRIND', 'valgrind'),'--tool=callgrind','--cache-sim=no','--branch-sim=no','--quiet',f'--callgrind-out-file={out}',root/version/mode,'--no-fork','--threads=1','--section-start=.data=0x800000','-e','_start',*inputs,'-o',dest/'linked']
   (dest/'linked').unlink(missing_ok=True)
   result=sp.run(list(map(str,args)),env=env,stdout=sp.PIPE,stderr=sp.PIPE)
   (dest/f'{out.stem}.log').write_bytes(result.stderr)
   if result.returncode:raise RuntimeError(result.stderr.decode())
   counts[version]=int(next(line.split(':')[1] for line in out.read_text().splitlines() if line.startswith('summary:')))
  rows[mode+'/'+workload]={'instructions':counts,'candidate_over_baseline':counts['candidate']/counts['baseline']}
  print(mode,workload,rows[mode+'/'+workload],flush=True)
rows['provenance'] = {'valgrind': sp.check_output([os.environ.get('VALGRIND','valgrind'), '--version'],env=env,text=True).strip(), 'binaries': {name:hashlib.sha256((root/name/'ld').resolve().read_bytes()).hexdigest() for name in ['baseline','candidate']}}
(dest/'results.json').write_text(json.dumps(rows,indent=2)+'\n')
