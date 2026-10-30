#!/usr/bin/env python3
"""Three matched first-replacement instruction controls with identical outputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('baseline',type=Path)
p.add_argument('candidate',type=Path)
p.add_argument('--output',type=Path,required=True)
a=p.parse_args()
binaries=[a.baseline.resolve(),a.candidate.resolve()]
counts=[[],[]]
with tempfile.TemporaryDirectory(prefix='bald-replace-perf-') as directory:
    root=Path(directory)
    env=dict(os.environ,RAYON_NUM_THREADS='1')
    def run(args,cache='off'):
        result=subprocess.run(list(map(str,args)),cwd=root,env=dict(env,BALD_CACHE=cache),capture_output=True,timeout=120)
        assert result.returncode==0,(args,result.stderr.decode())
        return result
    (root/'main.s').write_text('.text\n.globl _start\n_start: .cfi_startproc\ncall f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.cfi_endproc\n.section .note.GNU-stack,"",@progbits\n')
    run(['as','main.s','-o','main.o'])
    for sample in range(3):
        (root/'edit.s').write_text('.text\n.globl f\n.type f,@function\nf: .cfi_startproc\nmov $7,%eax\n'+ 'nop\n'*16 +'ret\n.cfi_endproc\n.size f,.-f\n.section .note.GNU-stack,"",@progbits\n')
        run(['as','edit.s','-o','edit.o'])
        for i,binary in enumerate(binaries):
            run(['valgrind','--tool=callgrind','--callgrind-out-file='+str(root/'initialize-counter'),binary,'--no-fork','--threads=1','--incremental','--stats','--eh-frame-hdr','main.o','edit.o','-o',f'out-{sample}-{i}'],str(root/f'cache-{sample}-{i}'))
        (root/'edit.s').write_text('.text\n.globl f\n.type f,@function\nf: .cfi_startproc\nmov $9,%eax\n'+ 'nop\n'*128 +'ret\n.cfi_endproc\n.size f,.-f\n.section .note.GNU-stack,"",@progbits\n')
        run(['as','edit.s','-o','edit.o'])
        images=[]
        for i in ([0,1] if sample%2==0 else [1,0]):
            counter=root/'counter'
            result=run(['valgrind','--tool=callgrind','--collect-jumps=no','--callgrind-out-file='+str(counter),binaries[i],'--no-fork','--threads=1','--incremental','--stats','--eh-frame-hdr','main.o','edit.o','-o',f'out-{sample}-{i}'],str(root/f'cache-{sample}-{i}'))
            assert b'replace-link:' in result.stderr,result.stderr.decode()
            counts[i].append(int(re.search(r'^summary: (\d+)',counter.read_text(),re.M)[1]))
            images.append((root/f'out-{sample}-{i}').read_bytes())
            execution=subprocess.run([str(root/f'out-{sample}-{i}')],capture_output=True)
            assert execution.returncode==9,execution
        assert images[0]==images[1]
before,after=map(statistics.median,counts)
report={'counter':'Callgrind Ir','samples':counts,'median_change_percent':100*(after/before-1),'passed':after<=before*1.01,'identical_outputs':True,'runtime_exit':9,'binaries':[hashlib.sha256(b.read_bytes()).hexdigest() for b in binaries]}
a.output.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
raise SystemExit(0 if report['passed'] else 1)
