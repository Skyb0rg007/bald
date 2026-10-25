#!/usr/bin/env python3
"""Three paired whole-link guards for temporal text parsing changes."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time


def checked(command, env=None):
    result = subprocess.run(list(map(str, command)), capture_output=True, env=env, timeout=180)
    assert result.returncode == 0, (command, result.stderr)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--functions', type=int, default=10000)
    args = parser.parse_args()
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
    for label, profile in cases:
        images = {}
        for arm in ['control', 'candidate']:
            image = root / (label + '.elf')
            command = [getattr(args, arm), '-flavor', 'ld.lld', root / 'input.o', '-o', image]
            if profile:
                command.extend(['--irpgo-profile=' + str(profile), '--bp-startup-sort=function'])
            checked(command, env)
            checked([image])
            images[arm] = image.read_bytes()
        assert images['control'] == images['candidate'], label
        for pair in range(3):
            row = dict(case=label, pair=pair)
            for arm in (['control', 'candidate'] if pair % 2 == 0 else ['candidate', 'control']):
                image = root / (label + '.elf')
                image.unlink(missing_ok=True)
                command = [getattr(args, arm), '-flavor', 'ld.lld', root / 'input.o', '-o', image]
                if profile:
                    command.extend(['--irpgo-profile=' + str(profile), '--bp-startup-sort=function'])
                start = time.perf_counter_ns()
                checked(command, env)
                row[arm + '_ns'] = time.perf_counter_ns() - start
                assert image.read_bytes() == images[arm], (label, arm)
            rows.append(row)
    result = dict(functions=args.functions, control=str(args.control), candidate=str(args.candidate), rounds=rows)
    (root / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
