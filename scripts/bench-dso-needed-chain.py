#!/usr/bin/env python3
"""Linux x86-64 control for explicitly named DSOs with a DT_NEEDED chain."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time
from bench_env import controlled_environment

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--baseline', type=Path, required=True)
parser.add_argument('--candidate', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--libraries', type=int, default=128)
parser.add_argument('--pairs', type=int, default=31)
parser.add_argument('--cpu', type=int, default=min(os.sched_getaffinity(0)))
args = parser.parse_args()
binaries = {arm: getattr(args, arm).resolve() for arm in ['baseline', 'candidate']}
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=False)
env = controlled_environment()
env['BALD_CACHE'] = 'off'
os.sched_setaffinity(0, {args.cpu})

def run(command):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                            capture_output=True, timeout=180)
    assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
    return result

for i in reversed(range(args.libraries)):
    source = root / f'n{i}.c'
    source.write_text(f'int f{i}(void){{return 42;}}' if i == args.libraries - 1 else
                      f'int f{i+1}(void); int f{i}(void){{return f{i+1}();}}')
    run(['cc', '-shared', '-nostdlib', '-fPIC', source, '-o', f'libn{i}.so',
         f'-Wl,-soname,libn{i}.so',
         *([f'./libn{i+1}.so'] if i < args.libraries - 1 else [])])
(root / 'start.s').write_text('.globl _start\n_start: call f0@PLT\nmov %eax,%edi\n'
                             'mov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
(root / 'unused.s').write_text('.globl unused\nunused: ret\n'
                              '.section .note.GNU-stack,"",@progbits\n')
for name in ['start', 'unused']:
    run(['cc', '-c', name + '.s', '-o', name + '.o'])
run(['ar', 'rcs', 'unused.a', 'unused.o'])
inputs = ['--no-fork', '--threads=1', '-e', '_start',
          '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', 'start.o', 'unused.a',
          *[f'libn{i}.so' for i in range(args.libraries)], '-rpath-link', root]
commands = {arm: [binary, *inputs, '-o', 'out-' + arm] for arm, binary in binaries.items()}
counts, wall, needed = {}, {}, {}
for arm, command in commands.items():
    run(command)
    image = root / ('out-' + arm)
    assert subprocess.run([image], env=dict(env, LD_LIBRARY_PATH=str(root))).returncode == 42
    needed[arm] = re.findall(rb'\(NEEDED\).*\[(.*?)\]', run(['readelf', '-d', image]).stdout)
    run(['valgrind', '--tool=callgrind', '--callgrind-out-file=' + arm + '.cg', *command])
    counts[arm] = int(re.search(r'^summary: (\d+)', (root / (arm + '.cg')).read_text(), re.M)[1])
    wall[arm] = []
assert needed['baseline'] == needed['candidate'] and len(needed['candidate']) == args.libraries
for pair in range(args.pairs):
    for arm in (['baseline', 'candidate'] if pair % 2 else ['candidate', 'baseline']):
        start = time.perf_counter_ns()
        run(commands[arm])
        wall[arm].append(time.perf_counter_ns() - start)
ratio = counts['candidate'] / counts['baseline']
report = {'libraries': args.libraries, 'cpu': args.cpu, 'instructions': counts,
          'instruction_ratio': ratio, 'wall_ns': wall,
          'wall_ratio': statistics.median(wall['candidate']) / statistics.median(wall['baseline']),
          'equal_needed_and_runtime': True, 'pass': ratio < 1.01,
          'binaries': {arm: hashlib.sha256(binary.read_bytes()).hexdigest()
                       for arm, binary in binaries.items()}}
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print({key: value for key, value in report.items() if key not in ['wall_ns', 'binaries']})
raise SystemExit(0 if report['pass'] else 1)
