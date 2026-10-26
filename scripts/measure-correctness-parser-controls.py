#!/usr/bin/env python3
"""Matched shipping instruction controls for ordinary, MEMORY and PHDR ELF links.

Run after builds finish. Process timings are diagnostic; instruction counts,
exact output hashes and native execution are the repeatable bounded controls.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--baseline-source', required=True)
    parser.add_argument('--candidate-source', required=True)
    parser.add_argument('--rng-seed', required=True, help='Benchmark-only fixed hexadecimal getrandom seed')
    parser.add_argument('--probe', action='store_true', help='Only ordinary fresh stability controls')
    parser.add_argument('--symbols', default='1,10000', help='Comma-separated object symbol counts')
    parser.add_argument('--fresh-only', action='store_true')
    parser.add_argument('--controls', default='ordinary,gnu-memory,lld-memory,gnu-phdr,lld-phdr')
    parser.add_argument('--comparison-scope', default='Integrated comparison includes concurrent upstream changes; gains are not attributed solely to parser fixes.')
    parser.add_argument('--valgrind', type=Path, default=Path('/workspace/tooling/valgrind/usr/bin/valgrind'))
    parser.add_argument('--pairs', type=int, default=2)
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=False)
    fixture = Path(__file__).resolve().parent / 'fixtures' / 'measurement-getrandom.c'
    library = root / 'measurement-getrandom.so'
    compile_command = ['cc', '-shared', '-fPIC', '-O2', str(fixture), '-o', str(library)]
    compiled = subprocess.run(compile_command, capture_output=True, timeout=60)
    assert compiled.returncode == 0, compiled.stderr
    inherited_preload = os.environ.get('LD_PRELOAD', '')
    preload = str(library) + (':' + inherited_preload if inherited_preload else '')
    environment = {**os.environ, 'VALGRIND_LIB': '/workspace/tooling/valgrind/usr/libexec/valgrind',
                   'LD_PRELOAD': preload, 'BALD_BENCH_RNG_SEED': args.rng_seed}
    report = {'binary_sha256': {}, 'cases': [], 'notes': __doc__,
              'production_source': {'baseline': args.baseline_source, 'candidate': args.candidate_source},
              'scope': args.comparison_scope,
              'instruction_increase_budget_percent': 0.1, 'pairs': args.pairs,
              'selection': {'symbols': args.symbols, 'controls': args.controls,
                            'fresh_only': args.fresh_only, 'probe': args.probe},
              'within_arm_range_definition': '100 * (max - min) / median instructions',
              'rng_fixture': {'seed': args.rng_seed, 'source_sha256': digest(fixture),
                              'library_sha256': digest(library), 'compile_command': compile_command,
                              'scope': 'Benchmark-only getrandom preload, identical in both arms; no production setting.'}}
    binaries = {}
    tags = {'baseline': 'base', 'candidate': 'cand'}
    for arm, source in [('baseline', args.baseline), ('candidate', args.candidate)]:
        directory = root / tags[arm]
        directory.mkdir()
        binary = directory / 'ld.lld'
        shutil.copy2(source, binary)
        binary.with_name('ld').symlink_to(binary)
        binaries[arm] = binary
        report['binary_sha256'][arm] = digest(binary)

    def run(command, environment):
        start = time.perf_counter_ns()
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                                capture_output=True, timeout=120)
        assert result.returncode == 0, (command, result.stderr)
        return (time.perf_counter_ns() - start) / 1e6, result.stderr.decode(errors='replace')

    memory = root / 'memory.ld'
    memory.write_text('MEMORY { rom (rx) : ORIGIN = 0x400000, LENGTH = 0x100000 }\n'
                      'SECTIONS { .text : { *(.text) } >rom }\n')
    phdr = root / 'phdr.ld'
    phdr.write_text('PHDRS { text PT_LOAD FLAGS(5); }\n'
                    'SECTIONS { .text 0x400000 : { *(.text) } :text }\n')
    controls = [('ordinary', 'lld', []), ('gnu-memory', 'gnu', ['-T', memory]),
                ('lld-memory', 'lld', ['-T', memory]), ('gnu-phdr', 'gnu', ['-T', phdr]),
                ('lld-phdr', 'lld', ['-T', phdr])]
    for count in [int(value) for value in args.symbols.split(',')]:
        assert count > 0
        source, obj = root / 'input.s', root / 'input.o'
        source.write_text('.text\n.globl _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n' +
                          ''.join(f'.globl f{i}\nf{i}: ret\n' for i in range(count)))
        run(['as', source, '-o', obj], environment)
        for name, mode, flags in controls:
            if name not in args.controls.split(',') or (args.probe and name != 'ordinary'):
                continue
            for retained in ([False] if args.probe or args.fresh_only else [False, True]):
                cell = root / f'{count}-{name}-{int(retained)}'
                cell.mkdir()
                commands, environments, hashes = {}, {}, {}
                times, instructions, nulls = {}, {}, {}
                for arm, binary in binaries.items():
                    output = cell / tags[arm]
                    commands[arm] = [binary.with_name('ld') if mode == 'gnu' else binary,
                                     '--no-fork', '--threads=1', *(['--incremental'] if retained else []),
                                     *flags, obj, '-o', output]
                    environments[arm] = {**environment, 'BALD_CACHE': str(cell / (tags[arm] + '.cache')) if retained else 'off'}
                    for _ in range(3):
                        run(commands[arm], environments[arm])
                    hashes[arm] = digest(output)
                    times[arm], instructions[arm], nulls[arm] = [], [], 0
                assert len(set(hashes.values())) == 1, hashes
                for pair in range(5):
                    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                        elapsed, _ = run(commands[arm], environments[arm])
                        times[arm].append(elapsed)
                for arm in binaries:
                    if retained:
                        for _ in range(3):
                            _, stderr = run([*commands[arm], '--stats'], environments[arm])
                            nulls[arm] += 'null-link:' in stderr
                        assert nulls[arm] == 3, (name, arm, nulls)
                    instrument = [args.valgrind, '--tool=callgrind', '--quiet']
                    if retained:
                        run([*instrument, '--callgrind-out-file=' + str(cell / (arm + '-warm.callgrind')),
                             *commands[arm]], environments[arm])
                for pair in range(args.pairs):
                    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                        profile = cell / f'{arm}-{pair}.callgrind'
                        run([*instrument, '--callgrind-out-file=' + str(profile), *commands[arm]], environments[arm])
                        instructions[arm].append(int(next(line.split()[1] for line in profile.read_text().splitlines()
                                                           if line.startswith('summary:'))))
                        assert digest(Path(commands[arm][-1])) == hashes[arm]
                        assert subprocess.run([Path(commands[arm][-1])], capture_output=True, timeout=5).returncode == 23
                medians = {arm: statistics.median(values) for arm, values in instructions.items()}
                row = {'symbols': count, 'control': name, 'retained': retained,
                       'commands': {arm: list(map(str, cmd)) for arm, cmd in commands.items()},
                       'instructions': instructions, 'instruction_change_percent': 100 * (medians['candidate'] / medians['baseline'] - 1),
                       'diagnostic_milliseconds': times, 'null_links': nulls,
                       'output_sha256': hashes, 'native_exit': 23}
                row['instruction_within_arm_range_percent'] = {
                    arm: 100 * (max(values) - min(values)) / statistics.median(values)
                    for arm, values in instructions.items()}
                row['passes_instruction_budget'] = row['instruction_change_percent'] <= report['instruction_increase_budget_percent']
                row['passes_stability_budget'] = all(value <= 0.1 for value in row['instruction_within_arm_range_percent'].values())
                report['cases'].append(row)
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(count, name, retained, row['instruction_change_percent'], flush=True)

    failures = [row for row in report['cases'] if not row['passes_instruction_budget'] or not row['passes_stability_budget']]
    assert not failures, [(row['symbols'], row['control'], row['retained'], row['instruction_change_percent'], row['instruction_within_arm_range_percent'])
                          for row in failures]


if __name__ == '__main__':
    main()
