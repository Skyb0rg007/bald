#!/usr/bin/env python3
import argparse, subprocess, os, time, statistics, json, tempfile
from pathlib import Path
parser = argparse.ArgumentParser(description='Compare relocation throughput using matching compiler profiles.')
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('--cpu', type=int)
args = parser.parse_args()
workspace = tempfile.TemporaryDirectory(prefix='bald-f1782-perf-')
root = Path(workspace.name)
for key in ['baseline', 'candidate']:
    (root / key).mkdir()
    (root / key / 'bald').symlink_to(getattr(args, key).resolve())
fixtures={
 'x86-live':('.text\n.globl _start\n_start: ret\n.data\n.rept 500000\n.quad _start\n.endr\n','x86_64-linux-gnu',[]),
 'x86-discarded-pc':('.section .text.live,"ax"\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ndead: ret\n.section .debug_info,"",@progbits\n.rept 500000\n.long dead-.\n.quad dead-.\n.endr\n','x86_64-linux-gnu',['--gc-sections']),
 'riscv-live':('.text\n.globl _start\n_start: ret\n.data\n.rept 500000\n.quad _start\n.endr\n','riscv64-linux-gnu',['-m','elf64lriscv']),
}
if args.cpu is not None: os.sched_setaffinity(0, {args.cpu})
results={}
for name,(asm,target,flags) in fixtures.items():
 src=root/(name+'.s');src.write_text(asm);obj=src.with_suffix('.o')
 subprocess.run(['clang','--target='+target,'-c',str(src),'-o',str(obj)],check=True)
 samples={key:[] for key in ['baseline','candidate']}
 for repeat in range(24):
  for key in (['baseline','candidate'] if repeat%2==0 else ['candidate','baseline']):
   cmd=[str(root/key/'bald'),'--no-fork','--threads=1','-e','_start',*flags,str(obj),'-o',str(root/'out')]
   at=time.perf_counter();subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,env=dict(os.environ,BALD_CACHE='off'));elapsed=time.perf_counter()-at
   if repeat>=4:samples[key].append(elapsed)
 med={key:statistics.median(val) for key,val in samples.items()}
 results[name]={'median_seconds':med,'candidate_over_baseline':med['candidate']/med['baseline'], 'samples_seconds':samples}
print(json.dumps(results,indent=2))
