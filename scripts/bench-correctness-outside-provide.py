#!/usr/bin/env python3
"""F683 ordinary, unused-PROVIDE and active-chain matched instruction controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile

from correctness_completion_support import elf


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                            capture_output=True, timeout=120)
    assert result.returncode == 0, (command, result.stderr)
    return result


def symbols(image):
    result = subprocess.run(['nm', '-P', image], capture_output=True, check=True, text=True)
    return sorted(result.stdout.splitlines())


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
    rng = random.Random(683)
    with tempfile.TemporaryDirectory(prefix='bald-provide-perf-', dir='/dev/shm') as directory:
        root = Path(directory)
        cases = [('ld.lld', kind, count) for kind, count in [
            ('ordinary', 0), ('unused', 1), ('unused', 128), ('unused', 1024),
            ('active', 1), ('active', 128), ('chain', 128), ('chain', 1024)]]
        cases += [('ld', kind, count) for kind, count in [
            ('ordinary', 0), ('unused', 128), ('active', 128), ('chain', 128)]]
        for flavor, kind, count in cases:
            label = f'{flavor}-{kind}-{count}'
            declarations = ''.join(f'PROVIDE(p{i} = ' +
                                   (f'p{i + 1}' if kind == 'chain' and i + 1 < count else 'handler')
                                   + ');\n' for i in (reversed(range(count)) if kind == 'chain' else range(count)))
            pointers = ''.join(f'.quad p{i}\n' for i in range(count)) if kind == 'active' else (
                '.quad p0\n' if kind == 'chain' else '')
            source, obj, script = (root / (label + suffix) for suffix in ['.s', '.o', '.ld'])
            source.write_text('.section .text.start,"ax"\n.globl _start\n_start:\n'
                              'mov $60,%eax\nmov $42,%edi\nsyscall\n'
                              '.section .text.handler,"ax"\n.globl handler\nhandler:ret\n'
                              '.data\n' + pointers)
            script.write_text('ENTRY(_start)\n' + declarations +
                              'SECTIONS { . = 0x10000; .text : { *(.text*) } '
                              '.data : { KEEP(*(.data*)) } }\n')
            run(['clang', '-c', source, '-o', obj], root, env)
            flags = ['--gc-sections', '-T', script]
            outputs, observations = {}, {}
            for arm, binary in arms.items():
                alias = root / flavor
                alias.unlink(missing_ok=True)
                alias.symlink_to(binary)
                output = root / arm
                run([alias, '--no-fork', '--threads=1', obj, *flags, '-o', output], root, env)
                outputs[arm] = output.read_bytes()
                parsed = elf(output)
                observations[arm] = {'symbols': symbols(output),
                    'sections': {name: (header[1], header[2], header[3], header[5], data.hex())
                                 for name, (header, data) in parsed['sections'].items()
                                 if header[2] & 2}}
                assert subprocess.run([output], env=env, timeout=10).returncode == 42
            assert observations['baseline'] == observations['candidate'], label
            checks[label] = {'runtime_exit': 42, 'loaded_sections_and_symbols_equal': True,
                             'bytes_equal': outputs['baseline'] == outputs['candidate']}
            for pair in range(args.runs):
                order = list(arms)
                rng.shuffle(order)
                for arm in order:
                    alias = root / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(arms[arm])
                    counters, output = root / 'counters', root / 'image'
                    run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counters, '--',
                         alias, '--no-fork', '--threads=1', obj, *flags, '-o', output], root, env)
                    assert output.read_bytes() == outputs[arm]
                    count_value = sum(int(line.split(',')[0]) for line in counters.read_text().splitlines()
                                      if ',instructions:u,' in line)
                    assert count_value > 0
                    rows.append({'case': label, 'pair': pair, 'arm': arm, 'instructions': count_value})
        summary = {}
        for label in checks:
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
