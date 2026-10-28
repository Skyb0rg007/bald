#!/usr/bin/env python3
"""Matched hardware instruction controls for the second-fifty script repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                            capture_output=True, timeout=90)
    assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--runs', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=29)
    args = parser.parse_args()
    arms = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
    os.sched_setaffinity(0, {args.cpu})
    randomizer = random.Random(1075)
    rows, checks, summary = [], {}, {}
    report = {'cpu': args.cpu, 'counter':'instructions:u', 'pairs':args.runs,
              'binary_sha256':{arm:digest(binary) for arm,binary in arms.items()},
              'cases':checks, 'rows':rows, 'summary':summary, 'gate_percent':1.0,
              'measurement_environment':{k:v for k,v in env.items() if k.startswith(('BALD_','MIMALLOC_','DEBUGINFOD_'))}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='bald-second50-script-perf-', dir='/dev/shm') as directory:
        root = Path(directory)
        for flavor in ['ld','ld.lld']:
            for kind,count in [('plain',8), ('assignments',128), ('assignments',1024), ('orphans',128), ('orphans',1024)]:
                label = f'{flavor}-{kind}-{count}'
                source = '.globl _start\n.text\n_start: mov $60,%eax; mov $42,%edi; syscall\n.data\n.quad 1\n'
                if kind == 'orphans':
                    source += ''.join(f'.section .text.orphan{i:04},"ax"\n.byte {i%256}\n' for i in range(count))
                script = 'ENTRY(_start) SECTIONS { .text 0x10000 : { *(.text) } .data 0x400000 : { *(.data) } }\n'
                if kind == 'assignments':
                    script += ''.join(f'a{i} = _start + {i}; b{i} = a{i} + 16;\n' for i in range(count))
                (root/'input.s').write_text(source)
                (root/'layout.ld').write_text(script)
                run(['clang','-c',root/'input.s','-o',root/'input.o'],root,env)
                expected={}
                for arm,binary in arms.items():
                    alias = root/flavor
                    alias.unlink(missing_ok=True); alias.symlink_to(binary)
                    run([alias,'--no-fork','--threads=1','input.o','-T','layout.ld','-o',arm],root,env)
                    expected[arm]=(root/arm).read_bytes()
                    assert subprocess.run([root/arm],env=env,timeout=10).returncode == 42
                assert expected['baseline']==expected['candidate'],label
                checks[label]={'input_sha256':digest(root/'input.o'), 'script':script,
                               'output_sha256':digest(root/'baseline'), 'bytes_equal':True, 'runtime_exit':42}
                for pair in range(args.runs):
                    order=list(arms);randomizer.shuffle(order)
                    for arm in order:
                        alias=root/flavor
                        alias.unlink(missing_ok=True);alias.symlink_to(arms[arm])
                        run(['perf','stat','-x,','-e','instructions:u','-o','counters','--',alias,
                             '--no-fork','--threads=1','input.o','-T','layout.ld','-o','out'],root,env)
                        assert (root/'out').read_bytes()==expected[arm]
                        count_value=sum(int(line.split(',')[0]) for line in (root/'counters').read_text().splitlines() if ',instructions:u,' in line)
                        assert count_value>0
                        rows.append({'case':label,'pair':pair,'arm':arm,'instructions':count_value})
                medians={arm:statistics.median(row['instructions'] for row in rows if row['case']==label and row['arm']==arm) for arm in arms}
                change=(medians['candidate']/medians['baseline']-1)*100
                summary[label]={**medians,'change_percent':change,'gate_pass':change<=1.0}
                args.out.write_text(json.dumps(report,indent=2)+'\n')
                print(label, f'{change:+.4f}%',flush=True)
    assert all(case['gate_pass'] for case in summary.values()),summary


if __name__=='__main__':
    main()
