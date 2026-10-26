#!/usr/bin/env python3
"""Three paired release whole-link controls for script scalar consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--valgrind', type=Path, default=Path('/workspace/tooling/valgrind/usr/bin/valgrind'))
    args = parser.parse_args()
    work = args.report.parent / 'fixtures'
    work.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, 'BALD_CACHE': 'off'}
    if 'VALGRIND_LIB' not in env and str(args.valgrind).startswith('/workspace/tooling/valgrind/'):
        env['VALGRIND_LIB'] = '/workspace/tooling/valgrind/usr/libexec/valgrind'

    def run(argv):
        result = subprocess.run(list(map(str, argv)), env=env, capture_output=True, timeout=180)
        assert result.returncode == 0, (argv, result.stderr.decode())
        return result

    (work / 'entry.s').write_text(
        '.text\n.globl _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n'
        + ''.join(f'.globl f{i}\nf{i}:ret\n' for i in range(1000)))
    run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
    (work / 'layout.ld').write_text(
        'SECTIONS { .text 0x400000 : { start = .; BYTE(0x90); '
        + ''.join(f'a{i} = . ? 11 : 22; b{i} = ALIGN(16); ' for i in range(200))
        + ' *(.text) } }')
    binaries = {'base': args.baseline, 'candidate': args.candidate}
    report = {'binaries': {arm: {'path': str(path.resolve()),
                                'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                           for arm, path in binaries.items()}, 'cases': []}
    for name, flags in [('ordinary', []), ('script-expressions', ['-T', work / 'layout.ld'])]:
        row = {'name': name, 'ns': {arm: [] for arm in binaries},
               'instructions': {}, 'digests': {}}

        def command(arm):
            alias = work / 'ld.lld'
            alias.unlink(missing_ok=True)
            alias.symlink_to(binaries[arm].resolve())
            return [alias, '--no-fork', '--threads=1', work / 'entry.o', *flags, '-o', work / 'out']

        for arm in binaries:
            argv = command(arm)
            run(argv)
            row['digests'][arm] = hashlib.sha256((work / 'out').read_bytes()).hexdigest()
            assert subprocess.run([work / 'out'], capture_output=True, timeout=5).returncode == 23
            profile = work / 'callgrind.out'
            run([args.valgrind, '--tool=callgrind', '--callgrind-out-file=' + str(profile), *argv])
            row['instructions'][arm] = int(next(line.split()[1] for line in
                                                  profile.read_text().splitlines()
                                                  if line.startswith('summary:')))
        for order in [('base', 'candidate'), ('candidate', 'base'), ('base', 'candidate')]:
            for arm in order:
                argv = command(arm)
                start = time.perf_counter_ns()
                run(argv)
                row['ns'][arm].append(time.perf_counter_ns() - start)
        assert len(set(row['digests'].values())) == 1, row
        report['cases'].append(row)
        args.report.write_text(json.dumps(report, indent=2) + '\n')
        print(name, row['instructions'], flush=True)


if __name__ == '__main__':
    main()
