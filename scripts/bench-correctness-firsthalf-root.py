#!/usr/bin/env python3
"""Callgrind work and paired wall-time controls for the first-half section repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time
from bench_env import controlled_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--binary', choices=['bald', 'bald-elf'])
    parser.add_argument('--flavor', choices=['ld', 'ld.lld'])
    parser.add_argument('--cases')
    parser.add_argument('--cpu', type=int, default=27)
    parser.add_argument('--pairs', type=int, default=15)
    parser.add_argument('--instruction-pairs', type=int, default=3)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(exist_ok=False, parents=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=180)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result

    def obj(name, text):
        source = root / (name + '.s')
        source.write_text(text + '\n.section .note.GNU-stack,"",@progbits\n')
        output = source.with_suffix('.o')
        run(['clang', '-c', source, '-o', output])
        return output

    entry = '.text\n.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n'
    cases = []
    lld_live = {}
    # Ordinary classification must retain its fast path despite changed NOTE masks.
    ordinary = obj('ordinary', entry + ''.join(
        f'.section .text.f{i},"ax"\nf{i}:ret\n' for i in range(2048)))
    cases.append(('ordinary-function-sections-2048', [ordinary], ['--gc-sections']))
    for flag in ['', 'a', 'o', 'ao']:
        source = entry
        for i in range(128):
            order = f',.text.g{i}' if 'o' in flag else ''
            source += (f'.section .text.f{i},"ax"\nf{i}:ret\n'
                       f'.section .text.g{i},"ax"\ng{i}:ret\n'
                       f'.section .note.x{i},"{flag}",@note{order}\n'
                       f'.long 4,8,1\n.ascii "abc\\0"\n.quad f{i}\n')
        cases.append(('notes-' + (flag or 'nonalloc') + '-128', [obj('notes-' + (flag or 'nonalloc'), source)], ['--gc-sections']))
    # The old LLD path drops live nonalloc-note targets. Explicit roots give
    # both arms the same live functions; unforced liveness has its own regression.
    for flag in ['o', 'ao']:
        source = entry + ''.join(
            f'.section .text.live{i},"ax"\nlive{i}:ret\n'
            f'.section .note.live{i},"{flag}",@note,.text\n'
            f'.long 4,8,1\n.ascii "abc\\0"\n.quad live{i}\n' for i in range(128))
        name = 'live-notes-' + flag + '-128'
        cases.append((name, [obj('live-notes-' + flag, source)], ['--gc-sections']))
        forced = source + ''.join(f'\n.globl live{i}\n' for i in range(128))
        lld_live[name] = ([obj('live-notes-' + flag + '-lld', forced)],
                          ['--gc-sections', *[part for i in range(128) for part in ['-u', 'live' + str(i)]]])
    for excluded in [False, True]:
        source = entry
        for i in range(128):
            source += (f'.section .omit{i},"a' + ('e' if excluded else '')
                       + f'",@progbits\n.globl hidden{i}\nhidden{i}:.quad 17\n')
        cases.append(('unused-excluded-128' if excluded else 'ordinary-data-128',
                      [obj('excluded-' + str(excluded), source)], []))
    report = {'counter': 'Callgrind Ir (instrumented guest instructions)',
              'hardware_counter_unavailable': 'perf_event_paranoid=4; no CAP_PERFMON',
              'cpu': args.cpu, 'wall_pairs': args.pairs, 'instruction_pairs': args.instruction_pairs,
              'gate': 'candidate median Ir < baseline median Ir * 1.01', 'rows': [],
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'fixtures': {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                           for path in sorted(root.iterdir()) if path.is_file()}}
    report['binaries'] = {arm: {name: hashlib.sha256((getattr(args, arm) / name).read_bytes()).hexdigest()
                               for name in ([args.binary] if args.binary else ['bald', 'bald-elf'])} for arm in ['baseline', 'candidate']}
    for binary in ([args.binary] if args.binary else ['bald', 'bald-elf']):
        for flavor in ([args.flavor] if args.flavor else ['ld', 'ld.lld']):
            drivers = {}
            for arm in ['baseline', 'candidate']:
                directory = root / (arm + '-' + binary)
                directory.mkdir(exist_ok=True)
                driver = directory / flavor
                if not driver.exists():
                    driver.symlink_to(getattr(args, arm).resolve() / binary)
                drivers[arm] = driver
            for name, inputs, flags in cases:
                if args.cases and name not in args.cases.split(','):
                    continue
                if flavor == 'ld.lld' and name in lld_live:
                    inputs, flags = lld_live[name]
                counts = {arm: [] for arm in drivers}
                wall = {arm: [] for arm in drivers}
                commands = {arm: [driver, '--no-fork', '--threads=1', *flags, *inputs,
                                  '-o', root / (arm + '-out')] for arm, driver in drivers.items()}
                for arm in drivers:
                    run(commands[arm])
                    if name.startswith('live-notes-'):
                        symbols = run(['nm', root / (arm + '-out')]).stdout.splitlines()
                        assert sum(bool(re.search(rb' [tT] live[0-9]+$', row)) for row in symbols) == 128
                for pair in range(args.instruction_pairs):
                    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                        raw = root / f'{binary}-{flavor}-{name}-{pair}-{arm}.callgrind'
                        result = run(['valgrind', '--tool=callgrind', '--callgrind-out-file=' + str(raw),
                                      *commands[arm]])
                        (raw.with_suffix('.stderr')).write_bytes(result.stderr)
                        counts[arm].append(int(re.search(r'^summary: (\d+)', raw.read_text(), re.M)[1]))
                for pair in range(args.pairs):
                    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                        start = time.perf_counter_ns()
                        run(commands[arm])
                        wall[arm].append(time.perf_counter_ns() - start)
                ratio = statistics.median(counts['candidate']) / statistics.median(counts['baseline'])
                row = {'case': name, 'binary': binary, 'flavor': flavor, 'instructions': counts,
                       'wall_ns': wall, 'instruction_ratio': ratio, 'pass': ratio < 1.01,
                       'wall_ratio': statistics.median(wall['candidate']) / statistics.median(wall['baseline']),
                       'commands': {arm: list(map(str, command)) for arm, command in commands.items()}}
                report['rows'].append(row)
                report['pass'] = all(row['pass'] for row in report['rows'])
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(binary, flavor, name, ratio, row['pass'], flush=True)
    return 0 if report['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
