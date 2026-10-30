#!/usr/bin/env python3
"""Three paired instruction-count controls for the F1546--F1552 changes."""
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

base, candidate, dest = map(lambda x: Path(x).resolve(), sys.argv[1:])
dest.mkdir(parents=True, exist_ok=False)
env = {**os.environ, 'BALD_CACHE': '0'}
def run(argv):
    p = subprocess.run(list(map(str, argv)), cwd=dest, capture_output=True, env=env)
    assert p.returncode == 0, (argv, p.stderr)

source = '.text\n.globl _start\n_start: ret\n' + ''.join(f'.quad f{i}\n' for i in range(1000))
source += ''.join(f'.section .text.f{i},"ax"\n.globl f{i}\nf{i}: ret\n' for i in range(1000))
source += '.section .comment,"MS",@progbits,1\n.asciz "benchmark"\n'
(dest / 'dense.s').write_text(source)
run(['as', 'dense.s', '-o', 'dense.o'])
for arm, binary in [('base', base), ('candidate', candidate)]:
    (dest / arm).mkdir()
    (dest / arm / 'ld').symlink_to(binary)
result = {'source_baseline': '8d9820a47e', 'binaries': {a: hashlib.sha256(p.read_bytes()).hexdigest() for a,p in [('base',base),('candidate',candidate)]}, 'cases': []}
for name, flags in [('elf-dense', []), ('gnu-gc-live', ['--gc-sections'])]:
    counts = {'base': [], 'candidate': []}
    hashes = set()
    for pair in range(3):
        for arm in (['base', 'candidate'] if pair % 2 == 0 else ['candidate', 'base']):
            profile = dest / f'{name}-{pair}-{arm}.callgrind'
            run(['valgrind', '--tool=callgrind', '--callgrind-out-file=' + str(profile), dest / arm / 'ld', '--no-fork', '--threads=1', 'dense.o', *flags, '-o', 'out'])
            counts[arm].append(int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]))
            hashes.add(hashlib.sha256((dest / 'out').read_bytes()).hexdigest())
    assert len(hashes) == 1
    ratio = statistics.median(counts['candidate']) / statistics.median(counts['base'])
    result['cases'].append({'name': name, 'Ir': counts, 'median_ratio': ratio, 'output_sha256': hashes.pop()})
    print(name, ratio, flush=True)
    (dest / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
assert all(c['median_ratio'] < 1.01 for c in result['cases']), result
