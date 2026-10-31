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
 pathlib.Path("init.s").write_text(".globl _start\n_start: ret\n"+ "".join(f'.section .init_array.{(i*7919)%65000},"aw",@init_array\n.quad _start\n' for i in range(4096)))
 run(["as","init.s","-o","init.o"])
 pathlib.Path("tls.s").write_text('.globl _start\n_start: movl v@gotntpoff(%ebx),%eax\nret\n.section .tdata,"awT",@progbits\nv: .long 1\n')
 run(["as","--32","tls.s","-o","tls.o"])
 for name,args in {"ordinary":["x.o"],"init-priorities":["init.o"],"i386-tls":["-m","elf_i386","tls.o"]}.items():
  counts=[]; images=[]
  for index,binary in enumerate([base,candidate]):
   directory=pathlib.Path(str(index)); directory.mkdir(exist_ok=True)
   launcher=directory / ("ld.lld" if name == "init-priorities" else "ld")
   if not launcher.exists(): launcher.symlink_to(binary)
   binary=str(launcher.absolute())
   samples=[]
   for _ in range(3):
    run([vg,"--tool=callgrind","--callgrind-out-file=cg",binary,*args,"-o","out"])
    samples.append(int(next(x.split()[1] for x in pathlib.Path("cg").read_text().splitlines() if x.startswith("summary:"))))
   counts.append(statistics.median(samples))
   images.append(pathlib.Path("out").read_bytes())
  assert images[0]==images[1],name
  report[name]={"baseline":counts[0],"candidate":counts[1],"percent":100*(counts[1]/counts[0]-1)}
print(json.dumps(report,indent=2))
