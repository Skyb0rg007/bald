#!/usr/bin/env python3
"""Matched shipping Mach-O controls with 10,000 ordinary relocation records."""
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=min(os.sched_getaffinity(0)))
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.sched_setaffinity(0, {args.cpu})
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        folder = root / ('base' if arm == 'baseline' else 'cand')
        folder.mkdir(exist_ok=True)
        driver = folder / 'ld64.lld'
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        drivers[arm] = driver
    report = {'counter': 'instructions:u', 'samples': args.samples, 'cpu': args.cpu,
              'harness_sha256': digest(Path(__file__)),
              'environment': {key: env.get(key) for key in ['BALD_CACHE', 'LD_PRELOAD', 'MALLOC_CONF', 'LANG', 'LC_ALL', 'TZ']},
              'artifacts': {arm: {'path': str(binary), 'sha256': digest(binary)} for arm, binary in binaries.items()}, 'rows': []}
    for arch in ['arm64', 'x86_64']:
        for case in ['absolute', 'pcrel', 'subtractor']:
            src = root / (arch + '-' + case + '.s')
            obj = src.with_suffix('.o')
            if case == 'absolute':
                text = '.globl _f\n_f:ret\n.data\n' + '.quad _f\n' * 10000
            elif case == 'subtractor':
                text = '.globl _f\n_f:ret\n.data\n.globl _g\n_g:.quad 1\n' + '.quad _g-_f\n' * 5000
            else:
                instruction = 'adrp x0,_g@PAGE\nadd x0,x0,_g@PAGEOFF\n' if arch == 'arm64' else 'leaq _g(%rip),%rax\n'
                text = '.globl _f\n_f:\n' + instruction * (5000 if arch == 'arm64' else 10000) + 'ret\n.data\n.globl _g\n_g:.quad 1\n'
            src.write_text(text)
            subprocess.run(['clang', '--target=' + arch + '-apple-macos13', '-c', src, '-o', obj], check=True)
            row = {'arch': arch, 'case': case, 'relocations': 10000, 'input_sha256': digest(obj),
                   'samples': {'baseline': [], 'candidate': []}, 'commands': {}, 'output_sha256': {}}
            for sample in range(args.samples):
                for arm in (['baseline', 'candidate'] if sample % 2 == 0 else ['candidate', 'baseline']):
                    log = root / (arch + '-' + case + '-' + arm + '-' + str(sample) + '.perf')
                    output = root / 'out'
                    command = [drivers[arm], '--no-fork', '--threads=1', '-arch', arch,
                               '-platform_version', 'macos', '13', '13', '-static', '-e', '_f', '-no_uuid', obj, '-o', output]
                    measured = ['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u', '-o', log, '--', *command]
                    result = subprocess.run(list(map(str, measured)), cwd=root, env=env, capture_output=True)
                    if result.returncode:
                        raise RuntimeError(result.stderr.decode(errors='replace'))
                    row['commands'][arm] = list(map(str, command))
                    row['samples'][arm].append(int(re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)[1]))
                    image = macho(output)
                    data = image['sections'][('__DATA', '__data')][3]
                    if case == 'absolute':
                        assert data == image['symbols']['_f'][3].to_bytes(8, 'little') * 10000
                    elif case == 'subtractor':
                        difference = image['symbols']['_g'][3] - image['symbols']['_f'][3]
                        assert data == (1).to_bytes(8, 'little') + difference.to_bytes(8, 'little') * 5000
                    else:
                        assert data == (1).to_bytes(8, 'little')
                    row['output_sha256'][arm] = digest(output)
            assert row['output_sha256']['baseline'] == row['output_sha256']['candidate']
            row['percent_change'] = (statistics.median(row['samples']['candidate']) / statistics.median(row['samples']['baseline']) - 1) * 100
            report['rows'].append(row)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(arch, case, f'{row["percent_change"]:+.4f}%', flush=True)


if __name__ == '__main__':
    main()
