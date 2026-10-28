#!/usr/bin/env python3
"""Matched partial Mach-O common-symbol controls for F1233."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from bench_env import controlled_environment
from correctness_completion_support import macho


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=90)
    assert result.returncode == 0, result.stderr.decode(errors='replace')
    return result


def facts(path, count, case, candidate):
    raw = path.read_bytes()
    assert struct_u32(raw, 12) == 1
    parsed = macho(path)
    symbols = [parsed['symbols'][f'_common{index}'] for index in range(count)]
    if case == 'allocate-natural':
        assert all(kind & 0xe == 0xe for kind, _, _, _ in symbols)
        values = sorted(value for _, _, _, value in symbols)
        assert all(b - a == 16 for a, b in zip(values, values[1:]))
        if candidate:
            assert all(value % 16 == 0 for value in values)
        return {'symbols': count, 'allocated_bytes': parsed['sections'][('__DATA', '__common')][1],
                'first_address': values[0], 'natural_alignment_correct': all(value % 16 == 0 for value in values)}
    assert all(kind & 0xe == 0 and value == 16 for kind, _, _, value in symbols)
    alignments = sorted(set(desc >> 8 & 15 for _, _, desc, _ in symbols))
    assert alignments == ([4] if candidate or case == 'explicit' else [1])
    return {'symbols': count, 'common_size': 16, 'alignment_powers': alignments}


def struct_u32(raw, offset):
    return int.from_bytes(raw[offset:offset + 4], 'little')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=30)
    parser.add_argument('--symbols', type=int, default=4096)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = controlled_environment()
    env.update(BALD_CACHE='off', ZERO_AR_DATE='1')
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        folder = root / ('base' if arm == 'baseline' else 'cand')
        folder.mkdir(exist_ok=True)
        driver = folder / 'ld64.lld'
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        drivers[arm] = driver
    report = {'counter': 'instructions:u', 'pairs': args.samples, 'cpu': args.cpu, 'symbols_per_case': args.symbols,
              'harness_sha256': digest(Path(__file__)), 'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'note': 'Natural-alignment baseline metadata is the known F1233 defect. Candidate correctness is asserted; both arms parse/merge/write the same commons and allocation sizes. Explicit-alignment outputs must be byte-identical.', 'rows': []}
    for arch in ['arm64', 'x86_64']:
        for case in ['explicit', 'natural', 'allocate-natural']:
            source = root / f'{arch}-{case}.s'
            source.write_text('.text\n.globl _function\n_function:ret\n' + ''.join(f'.comm _common{index},16' + (',4' if case == 'explicit' else '') + '\n' for index in range(args.symbols)))
            obj = source.with_suffix('.o')
            run(['clang', '--target=' + arch + '-apple-macos11', '-c', source, '-o', obj], root, env)
            second = root / f'{arch}-{case}-second.s'
            second.write_text(''.join(f'.comm _common{index},8,1\n' for index in range(args.symbols)))
            second_obj = second.with_suffix('.o')
            run(['clang', '--target=' + arch + '-apple-macos11', '-c', second, '-o', second_obj], root, env)
            flags = ['--no-fork', '--threads=1', '-arch', arch, '-platform_version', 'macos', '11', '11', '-r', '-no_uuid']
            if case == 'allocate-natural':
                flags.append('-d')
            row = {'arch': arch, 'case': case, 'inputs': {str(obj): digest(obj), str(second_obj): digest(second_obj)}, 'samples': {'baseline': [], 'candidate': []}, 'commands': {}, 'facts': {}, 'output_sha256': {}}
            for pair in range(args.samples):
                for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                    output = root / 'partial.o'
                    command = [drivers[arm], *flags, obj, second_obj, '-o', output]
                    log = root / f'{arch}-{case}-{pair}-{arm}.perf'
                    result = run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u', '-o', log, '--', *command], root, env)
                    (root / f'{arch}-{case}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                    match = re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)
                    assert match, log.read_text()
                    row['samples'][arm].append(int(match[1]))
                    row['commands'][arm] = list(map(str, command))
                    row['facts'][arm] = facts(output, args.symbols, case, arm == 'candidate')
                    row['output_sha256'][arm] = digest(output)
            if case == 'explicit':
                assert row['output_sha256']['baseline'] == row['output_sha256']['candidate']
            row['percent_change'] = (statistics.median(row['samples']['candidate']) / statistics.median(row['samples']['baseline']) - 1) * 100
            row['pass'] = row['percent_change'] < 1
            report['rows'].append(row)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(arch, case, f'{row["percent_change"]:+.5f}%', flush=True)


if __name__ == '__main__':
    main()
