#!/usr/bin/env python3
"""Three alternating Callgrind pairs on partial and final symbol paths."""
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

base, candidate, dest = map(Path, sys.argv[1:])
dest.mkdir(parents=True, exist_ok=False)
env = dict(os.environ, BALD_CACHE='0')

def run(argv):
    p = subprocess.run(list(map(str, argv)), cwd=dest, env=env, capture_output=True)
    assert p.returncode == 0, (argv, p.stderr)
    return p

source = dest / 'dense.s'
source.write_text('.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.section .text.f{i},"ax"\n.globl f{i}\nf{i}: ret\n' for i in range(1000)) +
    '.data\n.globl table\ntable:\n' + ''.join(f'.quad f{i}\n' for i in range(1000)) +
    '.section .debug_info,""\n' + ''.join(f'.quad f{i}\n' for i in range(1000)))
obj = dest / 'dense.o'
run(['as', source, '-o', obj])
for arm, binary in [('base', base), ('candidate', candidate)]:
    (dest / arm).mkdir()
    for flavor in ('bald', 'ld.lld'):
        (dest / arm / flavor).symlink_to(binary.resolve())
result = {'binaries': {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in [('base', base), ('candidate', candidate)]}, 'cases': []}
for name, flavor, flags in [('lld-symbols', 'ld.lld', []), ('gnu-partial-live', 'bald', ['-r', '--gc-sections', '-e', '_start', '-u', 'table']), ('gnu-partial-dead', 'bald', ['-r', '--gc-sections', '-e', '_start', '-u', 'f0'])]:
    values = {'base': [], 'candidate': []}
    hashes = {}
    for pair in range(3):
        for arm in (['base', 'candidate'] if pair % 2 == 0 else ['candidate', 'base']):
            profile = dest / f'{name}-{pair}-{arm}.callgrind'
            run(['valgrind', '--tool=callgrind', '--callgrind-out-file=' + str(profile), dest / arm / flavor, '--no-fork', '--threads=1', *flags, obj, '-o', 'out'])
            values[arm].append(int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]))
            hashes[arm] = hashlib.sha256((dest / 'out').read_bytes()).hexdigest()
    # Partial GC intentionally removes dead symbols; the final-link guard is byte-identical.
    if name != 'gnu-partial-dead':
        assert hashes['base'] == hashes['candidate']
    ratio = statistics.median(values['candidate']) / statistics.median(values['base'])
    result['cases'].append(dict(name=name, Ir=values, median_ratio=ratio, output_sha256=hashes))
    print(name, ratio, flush=True)
    (dest / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
assert all(case['median_ratio'] < 1.01 for case in result['cases']), result
