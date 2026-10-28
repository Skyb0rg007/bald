#!/usr/bin/env python3
"""Matched ELF controls for archive load-order and metadata fixes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile


def run(command,root,env):
    result=subprocess.run(list(map(str,command)),cwd=root,env=env,capture_output=True,timeout=120)
    assert result.returncode==0,(command,result.stderr.decode(errors='replace'))
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline',type=Path,required=True)
    parser.add_argument('--candidate',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--runs',type=int,default=15)
    parser.add_argument('--cpu',type=int,default=29)
    args=parser.parse_args();args.out=args.out.resolve();os.sched_setaffinity(0,{args.cpu})
    arms={'baseline':args.baseline.resolve(),'candidate':args.candidate.resolve()}
    env=dict(os.environ,BALD_CACHE='off',DEBUGINFOD_URLS='')
    rng=random.Random(11421179);rows=[];summary={}
    args.out.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='bald-next50-archive-',dir='/dev/shm') as directory:
        root=Path(directory)
        for kind,count in [('plain',256),('chain',256),('fanout',512)]:
            objects=[]
            for i in range(count):
                code=f'.text\n.globl f{i}\n.type f{i},@function\nf{i}: '
                code+=(f'call f{i+1}; ' if kind=='chain' and i+1<count else '')+'ret\n'
                src=root/f'f{i}.s';src.write_text(code)
                obj=root/f'f{i}.o';run(['clang','-c',src,'-o',obj],root,env);objects.append(obj)
            start=root/'start.s';start.write_text('.globl _start\n_start: '+(''.join(f'call f{i}; ' for i in range(count)) if kind=='fanout' else 'call f0; ')+'mov $60,%eax; mov $42,%edi; syscall\n')
            run(['clang','-c',start,'-o','start.o'],root,env)
            if kind=='plain':inputs=[root/'start.o',*objects]
            else:
                archive=root/'lib.a';archive.unlink(missing_ok=True)
                run(['ar','rcs',archive,*objects],root,env);inputs=[root/'start.o',archive]
            for flavor in ['ld','ld.lld']:
                name=f'{flavor}-{kind}-{count}'
                counts={arm:[] for arm in arms}
                for pair in range(args.runs):
                    order=list(arms);rng.shuffle(order)
                    for arm in order:
                        alias=root/flavor;alias.unlink(missing_ok=True);alias.symlink_to(arms[arm])
                        output=root/'image';log=args.out/f'{name}-{pair}-{arm}.perf'
                        run(['perf','stat','-x,','-e','instructions:u','-o',log,'--',alias,'--no-fork','--threads=1',*inputs,'-o',output],root,env)
                        child=subprocess.run([str(output)],env=env,capture_output=True,timeout=20)
                        assert child.returncode==42,(name,arm,child.returncode)
                        instructions=sum(int(line.split(',')[0]) for line in log.read_text().splitlines() if ',instructions:u,' in line)
                        assert instructions>0
                        counts[arm].append(instructions);rows.append({'case':name,'pair':pair,'arm':arm,'instructions':instructions})
                b,c=(statistics.median(counts[arm]) for arm in ['baseline','candidate'])
                change=(c/b-1)*100
                summary[name]={'baseline_median':b,'candidate_median':c,'change_percent':change,'pass':change<1}
                print(name,summary[name],flush=True)
    report={'cpu':args.cpu,'counter':'instructions:u','pairs':args.runs,'gate_percent':1,'sha256':{arm:hashlib.sha256(path.read_bytes()).hexdigest() for arm,path in arms.items()},'summary':summary,'rows':rows}
    (args.out/'report.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
