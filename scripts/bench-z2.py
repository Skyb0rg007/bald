#!/usr/bin/env python3
"""Matched production link controls for Z2; no compilation runs during measurement.

Usage: bench-z2.py BEFORE AFTER OUTPUT.json [PAIRS=150]
Retains sources and objects beside OUTPUT.json for instruction profiling.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
import time

before, after, result = map(lambda p: Path(p).resolve(), sys.argv[1:4])
pairs = int(sys.argv[4]) if len(sys.argv) > 4 else 150
root = result.with_suffix('.corpus')
root.mkdir(parents=True, exist_ok=True)
tools = Path(os.environ.get('RELOC_GRID_BINUTILS', '/tmp/reloc-grid/binutils-2.44'))
env = dict(os.environ, BALD_CACHE='0', LD_LIBRARY_PATH=str(tools / 'usr/lib/x86_64-linux-gnu'))
cpu = min(os.sched_getaffinity(0))
os.sched_setaffinity(0, {cpu})
control = root / 'baseline-copy'
shutil.copyfile(before, control)
control.chmod(0o755)
arms = {}
for name, binary in [('before', before), ('after', after), ('control', control)]:
    directory = root / name
    directory.mkdir(exist_ok=True)
    for mode in ['ld', 'ld.lld']:
        path = directory / mode
        if path.is_symlink():
            path.unlink()
        path.symlink_to(binary)
    arms[name] = directory


def run(args):
    return subprocess.run(list(map(str, args)), cwd=root, env=env,
                          capture_output=True, check=True)


cases = []
for arch, triple, emulation, word in [
        ('x86_64', 'x86_64', 'elf_x86_64', 8), ('s390x', 's390x', 'elf64_s390', 8),
        ('sparc64', 'sparc64', 'elf64_sparc', 8), ('ppc32', 'powerpc', 'elf32ppclinux', 4),
        ('m68k', 'm68k', 'm68kelf', 4), ('sh4', 'sh4', 'shlelf_linux', 4)]:
    assembler = 'as' if arch == 'x86_64' else tools / f'usr/bin/{triple}-linux-gnu-as'
    for kind in ['relative', 'exports', 'narrow'] if arch != 'sh4' else ['relative', 'exports']:
        source = root / f'{arch}-{kind}.s'
        field = '.quad' if word == 8 else '.long'
        if arch == 'sparc64':
            field = '.xword'
        lines = ['.data', '.balign 8']
        for index in range(12000):
            if kind == 'exports':
                lines += [f'.globl symbol{index}', f'symbol{index}: {field} .Ltarget']
            elif kind == 'relative':
                lines += [f'{field} .Ltarget']
            else:
                directive = '.half' if arch == 'sparc64' else '.short'
                lines += [f'{directive} fixed']
        lines += ['.Ltarget: .long 7', '.section .note.GNU-stack,"",@progbits']
        source.write_text('\n'.join(lines) + '\n')
        obj = source.with_suffix('.o')
        run([assembler, source, '-o', obj])
        args = ['--no-fork', '--threads=1', '-m', emulation,
                '-static' if kind == 'narrow' else '-shared', obj]
        if kind == 'narrow':
            definition = root / f'{arch}-fixed.s'
            definition.write_text('.globl fixed\nfixed=7\n.section .note.GNU-stack,"",@progbits\n')
            run([assembler, definition, '-o', definition.with_suffix('.o')])
            args += [definition.with_suffix('.o')]
        for mode in ['ld', 'ld.lld']:
            cases.append((f'{arch}-{kind}-{mode}', mode, args))

out = root / 'out'
data = {'cpu': cpu, 'pairs': pairs, 'seed': 922, 'binaries': {}, 'cases': {}}
for name, binary in [('before', before), ('after', after), ('control', control)]:
    data['binaries'][name] = {'path': str(binary), 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
rng = random.Random(922)
for name, mode, args in cases:
    commands = {arm: [str(path / mode), *map(str, args), '-o', str(out)] for arm, path in arms.items()}
    images = []
    for arm in arms:
        run(commands[arm])
        images.append(hashlib.sha256(out.read_bytes()).hexdigest())
    if len(set(images)) != 1:
        raise RuntimeError(f'{name}: baseline/candidate outputs differ: {images}')
    samples = []
    for _ in range(5):
        for command in commands.values():
            run(command)
    for _ in range(pairs):
        order = list(arms)
        rng.shuffle(order)
        times = {}
        for arm in order:
            start = time.perf_counter_ns()
            run(commands[arm])
            times[arm] = time.perf_counter_ns() - start
        samples.append(times)
    ratios = [row['after'] / row['before'] for row in samples]
    controls = [row['control'] / row['before'] for row in samples]
    bootstrap = sorted(statistics.median(rng.choices(ratios, k=pairs)) for _ in range(2000))
    entry = {'commands': commands, 'output_sha256': images[0], 'samples_ns': samples,
             'after_over_before': statistics.median(ratios),
             'control_over_before': statistics.median(controls),
             'bootstrap_95': [bootstrap[50], bootstrap[1949]]}
    data['cases'][name] = entry
    result.write_text(json.dumps(data, indent=2) + '\n')
    print(name, round(entry['after_over_before'], 4), entry['bootstrap_95'], flush=True)
