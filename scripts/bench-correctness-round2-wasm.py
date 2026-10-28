#!/usr/bin/env python3
"""Pinned paired Wasm instruction controls, with every output executed in Node."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess

from bench_env import controlled_environment


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline', type=Path)
    p.add_argument('candidate', type=Path)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--samples', type=int, default=11)
    p.add_argument('--balanced', action='store_true',
                   help='alternate baseline/candidate order in successive matched pairs')
    p.add_argument('--cpu', type=int, default=min(os.sched_getaffinity(0)))
    a = p.parse_args()
    os.sched_setaffinity(0, {a.cpu})
    root = a.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    binaries = {'baseline': a.baseline.resolve(), 'candidate': a.candidate.resolve()}
    report = {'cpu': a.cpu, 'counter': 'instructions:u', 'flags': ['--wasm', '--threads=1'],
              'pair_order': 'alternating' if a.balanced else 'seeded-random',
              'artifacts': {k: {'path': str(v), 'sha256': hashlib.sha256(v.read_bytes()).hexdigest()}
                            for k, v in binaries.items()}, 'rows': []}
    rng = random.Random(741835)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=90)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result.stdout

    for case, n, flags in [('ordinary', 256, []), ('archives', 256, []),
                           ('shared-memory', 256, ['--shared-memory']), ('large', 2048, [])]:
        source = root / (case + '.c')
        source.write_text('volatile int input=1;\n' + ''.join(
            f'__attribute__((noinline)) int f{i}(int x){{return x+{i};}}\n' for i in range(n)) +
            'int (*volatile pointer)(int)=f0;\nint run(void){int x=input;return pointer(x)+' +
            '+'.join(f'f{i}(x)' for i in range(n)) + ';}\n')
        obj = source.with_suffix('.o')
        run(['clang', '--target=wasm32', '-O1', '-ffunction-sections', '-fdata-sections',
             '-matomics', '-mbulk-memory', '-c', source, '-o', obj])
        input_path = obj
        if case == 'archives':
            input_path = source.with_suffix('.a')
            run(['llvm-ar', 'rcs', input_path, obj])
        expected = n * (n + 1) // 2 + 1
        row = {'case': case, 'functions': n, 'expected': expected, 'samples': {k: [] for k in binaries}}
        for pair in range(a.samples):
            order = list(binaries)
            if a.balanced:
                if pair % 2:
                    order.reverse()
            else:
                rng.shuffle(order)
            for label in order:
                output = root / 'image.wasm'
                log = root / f'{case}-{pair}-{label}.perf'
                command = [binaries[label], '--wasm', '--threads=1', '--no-entry', '--export=run',
                           *flags, input_path, '-o', output]
                run(['perf', 'stat', '-x;', '-e', 'instructions:u', '-o', log, '--', *command])
                count = re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)
                assert count, log.read_text()
                row['samples'][label].append(int(count[1]))
                actual = run(['node', '-e', 'const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));console.log(new WebAssembly.Instance(m,{}).exports.run());', output])
                assert int(actual) == expected, (case, label, actual, expected)
        row['percent_change'] = (statistics.median(row['samples']['candidate']) /
                                 statistics.median(row['samples']['baseline']) - 1) * 100
        report['rows'].append(row)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, row['percent_change'], flush=True)


if __name__ == '__main__':
    main()
