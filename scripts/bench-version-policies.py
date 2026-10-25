#!/usr/bin/env python3
"""Bounded full-link ASCII auxiliary-policy guard for F287's byte reader."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def checked(command, env=None):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=180, env=env)
    assert result.returncode == 0, (command, result.stderr)
    return result


def instruction_count(path):
    events = counts = None
    for line in path.read_text().splitlines():
        if line.startswith('events:'):
            events = line.split()[1:]
        elif line.startswith('summary:'):
            counts = [int(n) for n in line.split()[1:]]
    assert events and counts and len(events) == len(counts), path
    result = dict(zip(events, counts))['Ir']
    assert result > 0
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--functions', type=int, default=10000)
    parser.add_argument('--callgrind', action='store_true')
    parser.add_argument('--valgrind', default=os.environ.get('VALGRIND', 'valgrind'))
    args = parser.parse_args()
    root = args.work_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binaries = {arm: getattr(args, arm).resolve() for arm in ['control', 'candidate']}
    hashes = {arm: hashlib.file_digest(path.open('rb'), 'sha256').hexdigest() for arm, path in binaries.items()}
    names = [f'function_{i}' for i in range(args.functions)]
    (root / 'input.s').write_text(''.join(f'.section .text.f{i},"ax"\n.globl {name}\n.type {name},@function\n{name}: xor %eax,%eax; ret\n' for i, name in enumerate(names)) + '.section .note.GNU-stack,"",@progbits\n')
    checked(['clang', '-c', root / 'input.s', '-o', root / 'input.o'])
    listing = ''.join(name + ';\n' for name in names)
    (root / 'version.map').write_text('VER { global:\n' + listing + 'local: *; };\n')
    (root / 'dynamic.list').write_text('{\n' + listing + '};\n')
    cases = [('ordinary', []), ('version', ['--version-script=' + str(root / 'version.map')]),
             ('dynamic', ['-Bsymbolic', '--dynamic-list=' + str(root / 'dynamic.list')])]
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')
    rows = []
    for case, flags in cases:
        image = root / (case + '.so')
        def command(arm):
            return [str(binaries[arm]), '-flavor', 'ld.lld', '--no-fork', '--threads=1', '-shared', *flags, str(root / 'input.o'), '-o', str(image)]
        expected = {}
        for arm in binaries:
            image.unlink(missing_ok=True)
            checked(command(arm), env)
            checked([sys.executable, '-c', 'import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).function_0() == 0', image])
            expected[arm] = image.read_bytes()
        assert expected['control'] == expected['candidate'], case
        wall = []
        for pair in range(3):
            timing = dict(pair=pair)
            for arm in (['control', 'candidate'] if pair % 2 == 0 else ['candidate', 'control']):
                image.unlink(missing_ok=True)
                start = time.perf_counter_ns()
                checked(command(arm), env)
                timing[arm + '_ns'] = time.perf_counter_ns() - start
                assert image.read_bytes() == expected[arm], (case, arm)
            wall.append(timing)
        row = dict(case=case, wall=wall)
        if args.callgrind:
            counts = {}
            for arm in binaries:
                image.unlink(missing_ok=True)
                profile = root / f'{case}-{arm}.callgrind'
                profile.unlink(missing_ok=True)
                invocation = [args.valgrind, '--tool=callgrind', '--fair-sched=yes', '--cache-sim=no', '--branch-sim=no', '--callgrind-out-file=' + str(profile), '--log-file=' + str(root / f'{case}-{arm}.log'), *command(arm)]
                checked(invocation, env)
                assert image.read_bytes() == expected[arm], (case, arm)
                checked([sys.executable, '-c', 'import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).function_0() == 0', image])
                counts[arm] = dict(instructions=instruction_count(profile), command=invocation)
            counts['candidate_over_control'] = counts['candidate']['instructions'] / counts['control']['instructions']
            row['callgrind'] = counts
        rows.append(row)
    result = dict(functions=args.functions, executables={arm: dict(path=str(path), sha256=hashes[arm]) for arm, path in binaries.items()}, cases=rows)
    (root / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
