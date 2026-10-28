#!/usr/bin/env python3
"""Pinned paired ELF instruction controls; every image runs natively or in QEMU."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
import time
from bench_env import controlled_environment


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--samples',type=int,default=11)
    p.add_argument('--cpu',type=int,default=min(os.sched_getaffinity(0)))
    p.add_argument('--lld',action='store_true')
    p.add_argument('--fresh',action='store_true',help='unlink each image before linking')
    p.add_argument('--no-fork',action='store_true')
    p.add_argument('--latency',action='store_true',help='also collect user cycles, task time, and direct process elapsed time')
    a=p.parse_args();os.sched_setaffinity(0,{a.cpu});root=a.out.resolve();root.mkdir(parents=True,exist_ok=True)
    env=controlled_environment();env['BALD_CACHE']='off'
    binaries={k:v.resolve() for k,v in [('baseline',a.baseline),('candidate',a.candidate)]}
    if a.lld:
        for label,binary in list(binaries.items()):
            link=root/label/'ld.lld';link.parent.mkdir(exist_ok=True);link.unlink(missing_ok=True);link.symlink_to(binary)
            binaries[label]=link
    report={'cpu':a.cpu,'counter':'instructions:u','lld':a.lld,'output_mode':'fresh' if a.fresh else 'reused','flags':['--threads=1','-static','--image-base=0x10000'],
        'artifacts':{k:{'path':str(v),'sha256':hashlib.sha256(v.read_bytes()).hexdigest()} for k,v in binaries.items()},'rows':[]}
    if a.no_fork:report['flags'].insert(0,'--no-fork')
    if a.latency:
        report['latency_counters']=['cycles:u','task-clock']
        report['elapsed_scope']='direct subprocess.run with controlled environment; excludes unlink and output execution'
    rng=random.Random(848914)
    def run(command):
        result=subprocess.run(list(map(str,command)),env=env,capture_output=True,timeout=60)
        assert result.returncode==0,(command,result.returncode,result.stderr.decode(errors='replace'))
        return result.stdout
    forms=[('x86_64',None,'call f{n}\n','leaq data(%rip),%rax\nmovl (%rax),%eax\nret\n','xorl %edi,%edi\nmovl $60,%eax\nsyscall\n'),
        ('riscv64','qemu-riscv64-static','call f{n}\n','.L{n}: auipc a0,%pcrel_hi(data)\nld a0,%pcrel_lo(.L{n})(a0)\nret\n','li a0,0\nli a7,93\necall\n'),
        ('loongarch64','qemu-loongarch64-static','bl f{n}\n','pcalau12i $a0,%pc_hi20(data)\nld.d $a0,$a0,%pc_lo12(data)\njr $ra\n','li.w $a0,0\nli.w $a7,93\nsyscall 0\n'),
        ('powerpc64le','qemu-ppc64le-static','bl f{n}\nnop\n','li 3,1\nblr\n','li 3,0\nli 0,1\nsc\n'),
        ('s390x','qemu-s390x-static','brasl %r14,f{n}\n','larl %r2,data\nlg %r2,0(%r2)\nbr %r14\n','lghi %r2,0\nlghi %r1,1\nsvc 0\n')]
    for target,emulator,call,body,exit_code in forms:
        for count in ([256,2048] if target=='x86_64' else [256]):
            prefix=('.option norelax\n' if target=='riscv64' else '.abiversion 2\n' if target=='powerpc64le' else '')
            source=prefix+'.text\n.globl _start\n_start:\n'+''.join(call.format(n=i) for i in range(count))+exit_code
            source+=''.join(f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}:\n'+body.format(n=i) for i in range(count))
            source+='.data\n.p2align 3\ndata: .quad 1\n'
            stem=f'{target}-{count}';asm=root/(stem+'.s');asm.write_text(source);obj=asm.with_suffix('.o')
            run(['llvm-mc','-triple='+target,'-filetype=obj',asm,'-o',obj])
            row={'target':target,'functions':count,'samples':{k:[] for k in binaries}}
            if a.latency:
                row['cycles_samples']={k:[] for k in binaries}
                row['elapsed_ns_samples']={k:[] for k in binaries}
                row['task_ns_samples']={k:[] for k in binaries}
            for pair in range(a.samples):
                order=list(binaries);rng.shuffle(order)
                for label in order:
                    output=root/(stem+'.image');log=root/f'{stem}-{pair}-{label}.perf'
                    if a.fresh:output.unlink(missing_ok=True)
                    run(['perf','stat','-x;','-e','instructions:u,cycles:u,task-clock' if a.latency else 'instructions:u','-o',log,'--',binaries[label],*report['flags'],obj,'-o',output])
                    match=re.search(r'^(\d+);[^\n]*instructions:u',log.read_text(),re.M);assert match,log.read_text()
                    row['samples'][label].append(int(match[1]))
                    if a.latency:
                        for event,key in [('cycles:u','cycles_samples'),('task-clock','task_ns_samples')]:
                            counter=re.search(r'^([\d.]+);[^;]*;'+event+r';',log.read_text(),re.M);assert counter,log.read_text()
                            row[key][label].append(round(float(counter[1])*1_000_000) if event=='task-clock' else int(counter[1]))
                        if a.fresh:output.unlink(missing_ok=True)
                        started=time.perf_counter_ns()
                        run([binaries[label],*report['flags'],obj,'-o',output])
                        row['elapsed_ns_samples'][label].append(time.perf_counter_ns()-started)
                    run(([emulator] if emulator else [])+[output])
            row['percent_change']=(statistics.median(row['samples']['candidate'])/statistics.median(row['samples']['baseline'])-1)*100
            if a.latency:
                for key in ['cycles','elapsed_ns','task_ns']:
                    row[key+'_percent_change']=(statistics.median(row[key+'_samples']['candidate'])/statistics.median(row[key+'_samples']['baseline'])-1)*100
            report['rows'].append(row);(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
            print(stem,row['percent_change'],{key:row[key+'_percent_change'] for key in ['cycles','elapsed_ns']} if a.latency else '',flush=True)


if __name__=='__main__':main()
