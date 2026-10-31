#!/usr/bin/env python3
"""Paired optimized-link qualification: BASELINE CANDIDATE OUTPUT_DIRECTORY."""
import hashlib
import json
import os
import resource
from pathlib import Path
import statistics
import subprocess as sp
import sys
import time

root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
binaries = dict(zip(['baseline', 'candidate'], map(lambda p: Path(p).resolve(), sys.argv[1:3])))
env = dict(os.environ, BALD_CACHE='off')
if hasattr(os, 'sched_getaffinity'):
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
def run(args):
    sp.run(list(map(str, args)), cwd=root, env=env, check=True, capture_output=True)
def assemble(name, source):
    (root/(name+'.s')).write_text(source)
    obj = root/(name+'.o')
    run(['as', root/(name+'.s'), '-o', obj])
    return obj

functions = int(os.environ.get('BALD_QUALIFY_FUNCS', '256'))
pairs = int(os.environ.get('BALD_QUALIFY_PAIRS', '21'))
(root/'parameters.json').write_text(json.dumps({'objects':64, 'functions_per_object':functions, 'pairs':pairs, 'warmup_pairs':4, 'cpu_affinity':sorted(os.sched_getaffinity(0))}, indent=2)+'\n')
objects = []
references = []
for i in range(64):
    names = [f'f{i}_{j}' for j in range(functions)]
    objects.append(assemble(str(i), ''.join(f'.section .text.{n},"ax"\n.globl {n}\n{n}: ret\n' for n in names)))
    references.extend(names)
main = assemble('main', '.text\n.globl _start\n_start: ret\n.data\n'+''.join(f'.quad {n}\n' for n in references))
wrapped = references[:128]
wrappers = assemble('wrappers', '.text\n'+''.join(f'.globl __wrap_{n}\n__wrap_{n}: ret\n' for n in wrapped))
archive = root/'libdefs.a'
run(['ar', 'rcs', archive, *objects])
workloads = {
    'ordinary': [main, *objects],
    'wrapped_archive': [main, wrappers, archive, *['--wrap='+name for name in wrapped]],
}
results = {}
for mode in ['ld', 'ld.lld']:
    if os.environ.get('BALD_QUALIFY_MODE', mode) != mode:
        continue
    for workload, inputs in workloads.items():
        if os.environ.get('BALD_QUALIFY_WORKLOAD', workload) != workload:
            continue
        commands = {}
        for name, binary in binaries.items():
            directory = root/name
            directory.mkdir(exist_ok=True)
            tool = directory/mode
            tool.unlink(missing_ok=True)
            tool.symlink_to(binary)
            commands[name] = [tool, '--no-fork', '--threads=1', '--section-start=.data=0x800000', '-e', '_start', *inputs, '-o', root/'out']
        times = {name: [] for name in commands}
        digests = {}
        cpu_times = {name: [] for name in commands}
        for round_index in range(pairs+4):
            order = ['baseline', 'candidate']
            if round_index % 2:
                order.reverse()
            for name in order:
                before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
                start = time.perf_counter()
                run(commands[name])
                elapsed = (time.perf_counter()-start)*1000
                after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
                cpu_elapsed = 1000*(after_cpu.ru_utime+after_cpu.ru_stime-before_cpu.ru_utime-before_cpu.ru_stime)
                if round_index >= 4:
                    times[name].append(elapsed)
                    cpu_times[name].append(cpu_elapsed)
                if round_index == pairs+3:
                    digests[name] = hashlib.sha256((root/'out').read_bytes()).hexdigest()
        assert digests['baseline'] == digests['candidate'], digests
        medians = {name: statistics.median(samples) for name, samples in times.items()}
        results[mode+'/'+workload] = {'median_ms': medians, 'candidate_over_baseline': medians['candidate']/medians['baseline'], 'samples_ms': times, 'cpu_samples_ms': cpu_times, 'cpu_median_ms': {name:statistics.median(values) for name,values in cpu_times.items()}, 'output_sha256': digests['baseline']}
results['provenance'] = {name: {'path':str(binary), 'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()} for name,binary in binaries.items()}
(root/'results.json').write_text(json.dumps(results, indent=2)+'\n')
print(json.dumps({key:{k:v for k,v in value.items() if k not in ['samples_ms','cpu_samples_ms']} for key,value in results.items() if key!='provenance'}, indent=2))
