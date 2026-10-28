#!/usr/bin/env python3
"""Matched instructions for F651's ordinary and execute-only segment paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import struct
import subprocess
import tempfile

from correctness_completion_support import elf


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                            capture_output=True, timeout=120)
    assert result.returncode == 0, (command, result.stderr)
    return result


def purecode(path):
    image = elf(path)
    data = bytearray(image['data'])
    wide, order = image['bits'] == 64, image['endian']
    offset = struct.unpack_from(order + ('Q' if wide else 'I'), data, 40 if wide else 32)[0]
    width, count = struct.unpack_from(order + 'HH', data, 58 if wide else 46)
    for index in range(count):
        at = offset + index * width
        flags = struct.unpack_from(order + ('Q' if wide else 'I'), data, at + 8)[0]
        if flags & 4:
            struct.pack_into(order + ('Q' if wide else 'I'), data, at + 8, flags | 0x20000000)
    path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--runs', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=30)
    args = parser.parse_args()
    arms = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
    os.sched_setaffinity(0, {args.cpu})
    rows, checks = [], {}
    rng = random.Random(651851)
    with tempfile.TemporaryDirectory(prefix='bald-outside-arch-perf-', dir='/dev/shm') as directory:
        root = Path(directory)
        cases = []
        for target, code in [('aarch64-linux-gnu', 'ret'), ('thumbv7m-none-eabi', 'bx lr')]:
            for pure in [False, True]:
                label = target.split('-')[0] + ('-pure-script' if pure else '-ordinary-script')
                source, obj, script = (root / (label + suffix) for suffix in ['.s', '.o', '.ld'])
                source.write_text('.globl _start\n' + ''.join(
                    f'.section .code{i},"ax"\n' + ('_start:\n' if i == 0 else '')
                    + code + '\n' for i in range(128)))
                run(['clang', '--target=' + target, '-c', source, '-o', obj], root, env)
                if pure:
                    purecode(obj)
                script.write_text('SECTIONS { . = 0x10000;\n' + ''.join(
                    f'.code{i} : {{ *(.code{i}) }}\n' for i in range(128)) + '}\n')
                cases.append((label, obj, ['-T', script], pure))
        for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
            label = target.split('-')[0] + '-weak-branches'
            source, obj = root / (label + '.s'), root / (label + '.o')
            source.write_text('.option norelax\n.weak weak\n.globl _start\n_start:\n'
                              + 'jal weak\nbeq a0,a1,weak\n' * 1024)
            run(['clang', '--target=' + target, '-c', source, '-o', obj], root, env)
            cases.append((label, obj, ['-static', '-Ttext=0x400000'], False))
        for label, obj, flags, pure in cases:
            outputs = {}
            for arm, binary in arms.items():
                image = root / arm
                # The driver is selected by argv[0], independent of binary name.
                invocation = root / 'ld.lld'
                invocation.unlink(missing_ok=True)
                invocation.symlink_to(binary)
                run([invocation, '--no-fork', '--threads=1', obj, *flags, '-o', image], root, env)
                outputs[arm] = image.read_bytes()
            old, new = (elf(root / arm) for arm in arms)
            assert {n: b for n, (_, b) in old['sections'].items()} == {
                n: b for n, (_, b) in new['sections'].items()}
            if not pure:
                assert outputs['baseline'] == outputs['candidate']
            else:
                load = lambda image: [row[1] for row in image['programs'] if row[0] == 1]
                assert load(old) == [5], load(old)
                assert load(new) == [1], load(new)
            checks[label] = {'bytes_equal': outputs['baseline'] == outputs['candidate'],
                             'section_contents_equal': True,
                             'sha256': {a: hashlib.sha256(b).hexdigest() for a, b in outputs.items()}}
            for pair in range(args.runs):
                order = list(arms)
                rng.shuffle(order)
                for arm in order:
                    invocation = root / 'ld.lld'
                    invocation.unlink(missing_ok=True)
                    invocation.symlink_to(arms[arm])
                    counters = root / 'counters'
                    output = root / 'image'
                    run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counters,
                         '--', invocation, '--no-fork', '--threads=1', obj, *flags,
                         '-o', output], root, env)
                    assert output.read_bytes() == outputs[arm]
                    count = sum(int(line.split(',')[0]) for line in counters.read_text().splitlines()
                                if ',instructions:u,' in line)
                    assert count > 0
                    rows.append({'case': label, 'pair': pair, 'arm': arm, 'instructions': count})
        summary = {}
        for label, *_ in cases:
            medians = {arm: statistics.median(row['instructions'] for row in rows
                       if row['case'] == label and row['arm'] == arm) for arm in arms}
            summary[label] = {**medians, 'change_percent':
                              (medians['candidate'] / medians['baseline'] - 1) * 100}
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps({'cpu': args.cpu, 'counter': 'instructions:u',
            'binary_sha256': {a: hashlib.sha256(p.read_bytes()).hexdigest() for a, p in arms.items()},
            'checks': checks, 'rows': rows, 'summary': summary}, indent=2) + '\n')
        print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
