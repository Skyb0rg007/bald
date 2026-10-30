#!/usr/bin/env python3
"""Matched release instruction controls; arguments: baseline candidate. Requires Callgrind."""
import pathlib,subprocess,os,tempfile,json,sys,statistics
base,candidate=sys.argv[1:]
env=dict(os.environ,BALD_CACHE="0",RAYON_NUM_THREADS="1")
vg=os.environ.get("VALGRIND", "valgrind")
def run(cmd): return subprocess.run(cmd,env=env,check=True,capture_output=True)
report={}
with tempfile.TemporaryDirectory() as d:
 os.chdir(d)
 pathlib.Path("x.s").write_text(".globl _start\n_start: ret\n.data\n.quad 1\n")
 run(["as","x.s","-o","x.o"])
 pathlib.Path("r.s").write_text(".text\n.globl _start\n_start:\n"+ "beq a0,a1,local\n"*4096+"local: ret\n")
 run(["clang","-target","riscv64-linux-gnu","-c","r.s","-o","r.o"])
 for name,args in {"ordinary":["x.o"],"unique":["x.o","--unique=.data"],"riscv-branches":["r.o"]}.items():
  counts=[]; images=[]
  for binary in [base,candidate]:
   samples=[]
   for _ in range(3):
    run([vg,"--tool=callgrind","--callgrind-out-file=cg",binary,*args,"-o","out"])
    samples.append(int(next(x.split()[1] for x in pathlib.Path("cg").read_text().splitlines() if x.startswith("summary:"))))
   counts.append(statistics.median(samples))
   images.append(pathlib.Path("out").read_bytes())
  assert images[0]==images[1],name
  report[name]={"baseline":counts[0],"candidate":counts[1],"percent":100*(counts[1]/counts[0]-1)}
print(json.dumps(report,indent=2))
