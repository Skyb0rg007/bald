#!/usr/bin/env python3
"""Paired single-thread performance controls for F1824–F1830."""
import argparse
import hashlib
import shutil
import json
import os
from pathlib import Path
import statistics
import subprocess
import time
p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path);p.add_argument('--output',type=Path,required=True);p.add_argument('--samples',type=int,default=31);a=p.parse_args()
root=a.output.resolve();root.mkdir(parents=True,exist_ok=True)
bins={k:str(v.resolve()) for k,v in [('baseline',a.baseline),('candidate',a.candidate)]}
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
env=dict(os.environ,BALD_CACHE='0')
def run(args):
 subprocess.run(args,cwd=root,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
source='.text\n.globl _start\n_start: call f0\nret\n'
source+=''.join(f'.section .text.f{i},"ax",@progbits\nf{i}:\n.cfi_startproc\nmov ${i%17},%eax\nret\n.cfi_endproc\n' for i in range(3000))
(root/'code.s').write_text(source);run(['as','code.s','-o','code.o'])
(root/'provider.s').write_text('.text\n'+''.join(f'.globl p{i}\np{i}: ret\n' for i in range(128)))
(root/'dynamic.s').write_text('.text\n.globl _start\n_start:\n'+''.join(f'call p{i}@PLT\n' for i in range(128))+'ret\n')
for name in ['provider','dynamic']:run(['as',name+'.s','-o',name+'.o'])
run(['ld','-shared','-soname','libprovider.so','provider.o','-o','libprovider.so'])
rows=[]
cases=[('plain',[],['code.o']),('gc',['--gc-sections'],['code.o']),('icf',['-flavor','gnu','--icf=all'],['code.o']),('partial',['-r','-e','_start'],['code.o']),('dynamic',[],['dynamic.o','libprovider.so'])]
for name,flags,inputs in cases:
 values={k:[] for k in bins}
 for k,b in bins.items():run([b,*flags,'--no-fork','--threads=1',*inputs,'-o',k+'.out'])
 for i in range(a.samples):
  for k in (list(bins) if i%2==0 else list(reversed(bins))):
   begin=time.perf_counter_ns();run([bins[k],*flags,'--no-fork','--threads=1',*inputs,'-o',k+'.out']);values[k].append(time.perf_counter_ns()-begin)
 profiler=os.environ.get('BALD_VALGRIND') or shutil.which('valgrind')
 instructions={k:[] for k in bins} if profiler else {}
 if profiler:
  for i in range(3):
   for k in (list(bins) if i%2==0 else list(reversed(bins))):
    log=root/(name+'-'+k+'-'+str(i)+'.callgrind')
    subprocess.run([str(profiler),'--tool=callgrind','--callgrind-out-file='+str(log),bins[k],*flags,'--no-fork','--threads=1',*inputs,'-o',k+'.out'],cwd=root,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    count=int(next(x.split(':')[1] for x in log.read_text().splitlines() if x.startswith('summary:')))
    assert count > 0
    instructions[k].append(count)
 row={'instructions':instructions,'case':name,'samples_ns':values,'median_change_percent':100*(statistics.median(values['candidate'])/statistics.median(values['baseline'])-1)};
 if instructions: row['instruction_change_percent']=100*(statistics.median(instructions['candidate'])/statistics.median(instructions['baseline'])-1)
 rows.append(row);print(name,row['median_change_percent'],row.get('instruction_change_percent'),flush=True)
report={'binaries':{k:{'path':v,'sha256':hashlib.sha256(Path(v).read_bytes()).hexdigest()} for k,v in bins.items()},'samples':a.samples,'instruction_samples':3,'cpu':min(os.sched_getaffinity(0)),'rows':rows}
(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
