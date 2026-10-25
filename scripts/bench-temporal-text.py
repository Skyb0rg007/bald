#!/usr/bin/env python3
"""Three paired whole-link guards for temporal text parsing changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def checked(command, env=None):
    result = subprocess.run(list(map(str, command)), capture_output=True, env=env, timeout=180)
    assert result.returncode == 0, (command, result.stderr)
    return result


def executable(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1 << 20), b''):
            digest.update(block)
    return dict(path=str(path), sha256=digest.hexdigest(), size=path.stat().st_size)


def instructions(profile):
    events = counts = None
    with profile.open() as source:
        for line in source:
            if line.startswith('events:'):
                events = line.split()[1:]
            elif line.startswith('summary:'):
                counts = [int(n) for n in line.split()[1:]]
    assert events and counts and len(events) == len(counts), profile
    result = dict(zip(events, counts))
    assert result.get('Ir', 0) > 0, (profile, result)
    return result['Ir']


def link_command(binary, root, profile, image):
    # Keep instruction counting in one process, with the same argv in wall-time
    # and Callgrind modes. This input has no LTO helper subprocesses.
    command = [binary, '-flavor', 'ld.lld', '--no-fork', '--threads=1', root / 'input.o', '-o', image]
    if profile:
        command.extend(['--irpgo-profile=' + str(profile), '--bp-startup-sort=function'])
    return list(map(str, command))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--functions', type=int, default=10000)
    parser.add_argument('--callgrind', action='store_true',
                        help='also count instructions once per arm for each of the three workloads')
    parser.add_argument('--valgrind', default=os.environ.get('VALGRIND', 'valgrind'),
                        help='Valgrind launcher; inherited VALGRIND_LIB is preserved')
    args = parser.parse_args()
    args.control = args.control.resolve()
    args.candidate = args.candidate.resolve()
    assert args.functions >= 2, '--functions must be at least two'
    provenance = {arm: executable(getattr(args, arm)) for arm in ['control', 'candidate']}
    root = args.work_dir
    root.mkdir(parents=True, exist_ok=True)
    names = [f'function_{i}' for i in range(args.functions)]
    source = ''.join(f'.section .text.f{i},"ax"\n.globl {name}\n{name}: ret\n' for i, name in enumerate(names))
    source += '.section .text.entry,"ax"\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n'
    (root / 'input.s').write_text(source)
    checked(['clang', '-c', root / 'input.s', '-o', root / 'input.o'])
    cases = [('ordinary', None)]
    for label, selected in [('early', names[:2]), ('late', [names[-1], names[0]])]:
        profile = root / (label + '.txt')
        profile.write_text(':ir\n:temporal_prof_traces\n1\n1\n1\n' + ','.join(selected) + '\n' + ''.join('\n' + name + '\n0\n1\n1\n' for name in names))
        cases.append((label, profile))
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')
    rows = []
    counted = []
    valgrind = checked([args.valgrind, '--version']).stdout.decode().strip() if args.callgrind else None
    for label, profile in cases:
        images = {}
        for arm in ['control', 'candidate']:
            image = root / (label + '.elf')
            command = link_command(getattr(args, arm), root, profile, image)
            checked(command, env)
            checked([image])
            images[arm] = image.read_bytes()
        assert images['control'] == images['candidate'], label
        for pair in range(3):
            row = dict(case=label, pair=pair)
            for arm in (['control', 'candidate'] if pair % 2 == 0 else ['candidate', 'control']):
                image = root / (label + '.elf')
                image.unlink(missing_ok=True)
                command = link_command(getattr(args, arm), root, profile, image)
                start = time.perf_counter_ns()
                checked(command, env)
                row[arm + '_ns'] = time.perf_counter_ns() - start
                assert image.read_bytes() == images[arm], (label, arm)
            rows.append(row)
        if args.callgrind:
            row = dict(case=label)
            for arm in ['control', 'candidate']:
                image = root / (label + '.elf')
                image.unlink(missing_ok=True)
                profile_out = root / (label + '-' + arm + '.callgrind')
                profile_out.unlink(missing_ok=True)
                log = root / (label + '-' + arm + '.valgrind.log')
                command = link_command(getattr(args, arm), root, profile, image)
                measured = [args.valgrind, '--tool=callgrind', '--fair-sched=yes',
                            '--cache-sim=no', '--branch-sim=no',
                            '--callgrind-out-file=' + str(profile_out),
                            '--log-file=' + str(log), *command]
                checked(measured, env)
                assert image.read_bytes() == images[arm], (label, arm, 'callgrind output')
                checked([image])
                row[arm] = dict(instructions=instructions(profile_out), command=command,
                                measurement_command=measured,
                                profile=str(profile_out), log=str(log),
                                output_sha256=hashlib.sha256(images[arm]).hexdigest())
            row['candidate_over_control'] = row['candidate']['instructions'] / row['control']['instructions']
            counted.append(row)
    result = dict(functions=args.functions, control=str(args.control), candidate=str(args.candidate),
                  executables=provenance, rounds=rows,
                  callgrind=counted, valgrind_version=valgrind,
                  environment=dict(BALD_CACHE='0', RAYON_NUM_THREADS='1'))
    (root / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
