#!/usr/bin/env python3
"""F640 integration: a noncanonical PPC32 import still calls through the PLT."""
import argparse
import json
import os
from pathlib import Path
import subprocess

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--bald',type=Path,required=True)
p.add_argument('--out',type=Path,required=True)
a=p.parse_args();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)

def run(args,expected=0):
    p=subprocess.run(list(map(str,args)),capture_output=True,env={**os.environ,'BALD_CACHE':'0'},timeout=120)
    assert p.returncode==expected,(args,p.returncode,p.stderr.decode(errors='replace'))
    return p

(a.out/'library.c').write_text('int imported(void){return 42;}\n')
(a.out/'main.c').write_text('extern int imported(void); void _start(void){ int result=imported(); register int r0 asm("r0")=1; register int r3 asm("r3")=result; asm volatile("sc"::"r"(r0),"r"(r3):"memory"); __builtin_unreachable(); }\n')
run(['powerpc-linux-gnu-gcc-13','-O2','-fPIC','-shared',a.out/'library.c','-o',a.out/'libcall.so'])
run(['powerpc-linux-gnu-gcc-13','-O2','-fno-pic','-fno-pie','-c',a.out/'main.c','-o',a.out/'main.o'])
base=a.out/'aliases';base.mkdir(exist_ok=True)
alias=base/'ld';alias.unlink(missing_ok=True);alias.symlink_to(a.bald.resolve())
outputs=[]
for name,linker in [('candidate',alias),('reference',Path('/usr/bin/powerpc-linux-gnu-ld'))]:
    image=a.out/name
    run([linker,'-e','_start','-dynamic-linker','/lib/ld.so.1','-z','now',a.out/'main.o',a.out/'libcall.so','-o',image])
    run(['qemu-ppc-static','-L','/usr/powerpc-linux-gnu',image],42)
    outputs.append(name)
(a.out/'report.json').write_text(json.dumps({'passed':outputs,'expected_exit':42},indent=2)+'\n')
print(json.dumps({'passed':outputs}))
