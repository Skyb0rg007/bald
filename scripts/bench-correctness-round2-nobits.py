#!/usr/bin/env python3
"""Ordinary ELF dynamic-link controls for the cold NOLOAD output-stream fix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from bench_env import controlled_environment
from reference_lld import reference_lld

p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path);p.add_argument('--output',type=Path,required=True);p.add_argument('--samples',type=int,default=7);a=p.parse_args()
root=a.output.resolve();root.mkdir(parents=True,exist_ok=True)
cpu=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{cpu})
env=controlled_environment();env['BALD_CACHE']='off'
binaries={'baseline':a.baseline.resolve(),'candidate':a.candidate.resolve()}
def run(command):
 result=subprocess.run(list(map(str,command)),cwd=root,env=env,capture_output=True,text=True,timeout=30)
 if result.returncode:raise RuntimeError(str(command)+'\n'+result.stderr)
 return result
for arm,binary in binaries.items():
 folder=root/arm;folder.mkdir(exist_ok=True);driver=folder/'ld.lld'
 if driver.is_symlink():driver.unlink()
 driver.symlink_to(binary)
report={'cpu':cpu,'counter':'instructions:u','samples':a.samples,'artifacts':{arm:{'path':str(binary),'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()} for arm,binary in binaries.items()},'rows':[]}
for count in [32,256]:
 (root/'provider.s').write_text('.text\n'+''.join(f'.globl f{i}\n.type f{i},@function\nf{i}: mov ${i},%eax\nret\n' for i in range(count)))
 (root/'main.s').write_text('.text\n.globl _start\n_start:\n'+''.join(f'call f{i}@PLT\n' for i in range(count))+'mov $42,%edi\nmov $60,%eax\nsyscall\n')
 for name in ['main','provider']:run(['llvm-mc','-triple=x86_64','-filetype=obj',name+'.s','-o',name+'.o'])
 run([reference_lld('ld.lld'),'-shared','-soname','libprovider.so','provider.o','-o','libprovider.so'])
 values={arm:[] for arm in binaries}
 for pair in range(a.samples):
  for arm in (['baseline','candidate'] if pair%2==0 else ['candidate','baseline']):
   output=root/(arm+'.image');log=root/(arm+'.perf')
   run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',log,'--',root/arm/'ld.lld','--no-fork','--threads=1','main.o','libprovider.so','-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',root,'-o',output])
   values[arm].append(int(re.search(r'^(\d+);[^\n]*instructions:u',log.read_text(),re.M)[1]))
   result=subprocess.run([str(output)],env=env,capture_output=True,timeout=10);assert result.returncode==42
   dump=run(['llvm-readelf','-r',output]).stdout;assert dump.count('R_X86_64_JUMP_SLOT')==count
 row={'imports':count,'samples':values,'percent_change':(statistics.median(values['candidate'])/statistics.median(values['baseline'])-1)*100,'facts':{'exit_status':42,'jump_slots':count}}
 report['rows'].append(row);print(count,row['percent_change'],flush=True)
(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
