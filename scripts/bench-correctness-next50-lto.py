#!/usr/bin/env python3
"""Balanced full/ThinLTO instruction controls retaining every paired perf log."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from bench_env import controlled_environment

p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path);p.add_argument('--output',type=Path,required=True);p.add_argument('--samples',type=int,default=7);a=p.parse_args()
a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=True)
cpu=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpu})
env=controlled_environment();env['BALD_CACHE']='off'
binaries={'baseline':a.baseline.resolve(),'candidate':a.candidate.resolve()}
def run(args):
 r=subprocess.run(list(map(str,args)),cwd=a.output,env=env,capture_output=True,text=True,timeout=90)
 if r.returncode:raise RuntimeError(str(args)+'\n'+r.stderr)
 return r
for arm,binary in binaries.items():
 folder=a.output/arm;folder.mkdir(exist_ok=True);driver=folder/'ld.lld'
 if driver.is_symlink():driver.unlink()
 driver.symlink_to(binary)
(a.output/'start.s').write_text('.globl _start\n_start: call main\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
run(['llvm-mc','-triple=x86_64','-filetype=obj','start.s','-o','start.o'])
(a.output/'main.c').write_text('int f(int);int main(void){return f(41);}\n')
(a.output/'f.c').write_text('int f(int x){return x+1;}\n')
report={'cpu':cpu,'counter':'instructions:u','samples':a.samples,'artifacts':{arm:{'path':str(binary),'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()} for arm,binary in binaries.items()},'rows':[]}
for mode in ['full','thin']:
 for name in ['main','f']:run(['clang','-O2','-flto'+('=thin' if mode=='thin' else ''),'-c',name+'.c','-o',name+'.o'])
 values={arm:[] for arm in binaries}
 for i in range(a.samples):
  for arm in (['baseline','candidate'] if i%2==0 else ['candidate','baseline']):
   log=a.output/(arm+mode+'-'+str(i)+'.perf');out=a.output/(arm+mode)
   run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',log,'--',a.output/arm/'ld.lld','--no-fork','--threads=1','start.o','main.o','f.o','-o',out])
   values[arm].append(int(re.search(r'^(\d+);[^\n]*instructions:u',log.read_text(),re.M)[1]))
   result=subprocess.run([str(out)],capture_output=True,timeout=10);assert result.returncode==42
 row={'mode':mode,'samples':values,'percent_change':(statistics.median(values['candidate'])/statistics.median(values['baseline'])-1)*100,'facts':{'exit_status':42}}
 report['rows'].append(row);print(mode,row['percent_change'],flush=True)
(a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n')
