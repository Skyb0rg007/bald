#!/usr/bin/env python3
"""Matched release instruction controls: baseline candidate; requires Callgrind."""
import os,sys,subprocess,tempfile,pathlib,json,statistics
base,candidate=sys.argv[1:]
env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1')
vg=os.environ.get('VALGRIND', 'valgrind')
def run(args):return subprocess.run(args,env=env,check=True,capture_output=True)
report={}
with tempfile.TemporaryDirectory() as td:
 os.chdir(td)
 pathlib.Path('a.s').write_text('.globl _start\n_start: ret\n.data\n.quad 1\n')
 run(['as','a.s','-o','a.o'])
 pathlib.Path('lib.c').write_text('\n'.join(f'int g{i}={i};' for i in range(2048)))
 run(['gcc','-fPIC','-shared','lib.c','-o','libg.so'])
 pathlib.Path('many.s').write_text('.globl _start\n_start: ret\n'+''.join(f'.long g{i} - .\n' for i in range(2048)))
 run(['as','many.s','-o','many.o'])
 for case,args in {'ordinary':['a.o'],'copies2048':['many.o','libg.so']}.items():
  counts=[]; images=[]
  for binary in [base,candidate]:
   samples=[]
   for _ in range(3):
    run([vg,'--tool=callgrind','--callgrind-out-file=cg',binary,'--no-fork',*args,'-o','out'])
    samples.append(int(next(l.split()[1] for l in pathlib.Path('cg').read_text().splitlines() if l.startswith('summary:'))))
   counts.append(statistics.median(samples))
   images.append(pathlib.Path("out").read_bytes())
   if case == "copies2048":
    assert run(["readelf", "-rW", "out"]).stdout.count(b"R_X86_64_COPY") == 2048
  assert images[0] == images[1], case
  report[case]={'baseline_instructions':counts[0],'candidate_instructions':counts[1],'percent':100*(counts[1]/counts[0]-1)}
print(json.dumps(report,indent=2))
