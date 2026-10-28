#!/usr/bin/env python3
"""Matched null-link and retained full-link instruction controls, with actual route checks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from bench_env import controlled_environment
from correctness_completion_support import macho, elf


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=90)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--format', choices=['elf', 'macho'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=min(os.sched_getaffinity(0)))
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = controlled_environment()
    env['ZERO_AR_DATE'] = '1'
    env.pop('BALD_CACHE', None)
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        folder = root / ('base' if arm == 'baseline' else 'cand')
        folder.mkdir(exist_ok=True)
        driver = folder / ('ld' if args.format == 'elf' else 'ld64.lld')
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        drivers[arm] = driver
    objects = []
    for index in range(32):
        source = root / f'input{index}.s'
        prefix = '' if args.format == 'elf' else '_'
        body = f'.globl {prefix}f{index}\n{prefix}f{index}:mov $7,%eax\nret\n'
        if index == 0:
            body += '.globl _start\n_start:mov $60,%eax\nmov $7,%edi\nsyscall\n' if args.format == 'elf' else '.globl _main\n_main:call _f0\nret\n'
        source.write_text(body)
        obj = source.with_suffix('.o')
        run(['clang', '--target=' + ('x86_64-linux-gnu' if args.format == 'elf' else 'x86_64-apple-macos13'), '-c', source, '-o', obj], root, env)
        objects.append(obj)
    old = objects[1].read_bytes()
    src = root / 'changed.s'
    src.write_text(f'.globl {prefix}f1\n{prefix}f1:mov $8,%eax\nret\n')
    changed = root / 'changed.o'
    run(['clang', '--target=' + ('x86_64-linux-gnu' if args.format == 'elf' else 'x86_64-apple-macos13'), '-c', src, '-o', changed], root, env)
    new = changed.read_bytes()
    flags = ['--no-fork', '--threads=1', '--stats']
    if args.format == 'macho':
        flags += ['-arch', 'x86_64', '-platform_version', 'macos', '13', '13', '-static', '-e', '_main', '-no_uuid']
    output = root / 'program'
    report = {'counter': 'instructions:u', 'matched_pairs': args.samples, 'seed_uses_same_perf_environment': True, 'cpu': args.cpu, 'format': args.format,
              'harness_sha256': digest(Path(__file__)), 'artifacts': {arm: {'path': str(binary), 'sha256': digest(binary)} for arm, binary in binaries.items()},
              'inputs': {str(obj): digest(obj) for obj in objects}, 'rows': []}
    for case in ['null-default', 'null-explicit', 'retained-explicit']:
        row = {'case': case, 'samples': {'baseline': [], 'candidate': []}, 'routes': {}, 'commands': {}, 'output_sha256': {}}
        for pair in range(args.samples):
            for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                objects[1].write_bytes(old)
                for path in root.glob('record*'):
                    if path.is_file() or path.is_symlink():
                        path.unlink()
                for path in root.glob('program.bald-cache*'):
                    if path.is_file() or path.is_symlink():
                        path.unlink()
                arm_env = dict(env)
                if case != 'null-default':
                    arm_env['BALD_CACHE'] = str(root / 'record')
                command = [drivers[arm], *flags, *objects, '-o', output]
                seed_log = root / f'{case}-{pair}-{arm}.seed.perf'
                seed = run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u', '-o', seed_log, '--', *command], root, arm_env)
                if case == 'retained-explicit':
                    objects[1].write_bytes(new)
                log = root / f'{case}-{pair}-{arm}.perf'
                result = run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u', '-o', log, '--', *command], root, arm_env)
                stderr = result.stderr.decode(errors='replace')
                if case.startswith('null'):
                    assert 'null-link' in stderr, case + '/' + arm + '\n' + stderr
                else:
                    assert 'null-link' not in stderr, stderr
                (root / f'{case}-{pair}-{arm}.stderr').write_text(stderr)
                (root / f'{case}-{pair}-{arm}.seed.stderr').write_bytes(seed.stderr)
                match = re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)
                assert match, log.read_text()
                row['samples'][arm].append(int(match[1]))
                row['commands'][arm] = list(map(str, command))
                row['routes'][arm] = 'null-link' if 'null-link' in stderr else 'retained full-link'
                row['output_sha256'][arm] = digest(output)
                if args.format == 'elf':
                    assert elf(output)['bits'] == 64
                    runtime = subprocess.run([str(output)], cwd=root, env=env)
                    assert runtime.returncode == 7, runtime.returncode
                else:
                    assert '_f31' in macho(output)['symbols']
        assert row['output_sha256']['baseline'] == row['output_sha256']['candidate']
        row['percent_change'] = (statistics.median(row['samples']['candidate']) / statistics.median(row['samples']['baseline']) - 1) * 100
        row['pass'] = row['percent_change'] < 1
        report['rows'].append(row)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, f'{row["percent_change"]:+.5f}%', flush=True)


if __name__ == '__main__':
    main()
