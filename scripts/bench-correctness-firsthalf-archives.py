#!/usr/bin/env python3
"""Callgrind work and paired wall-time controls for the first-half archive repairs."""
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
from correctness_elf_support import Elf


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=27)
    parser.add_argument('--pairs', type=int, default=15)
    parser.add_argument('--instruction-pairs', type=int, default=3)
    parser.add_argument('--native-only', action='store_true')
    parser.add_argument('--case', help='run only one named control for a preserved preflight')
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

    def cc(name, text):
        source = root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        run(['gcc', '-O1', '-fPIC', '-fcommon', '-fno-asynchronous-unwind-tables',
             '-fno-stack-protector', '-c', source, '-o', output])
        return output

    def archive(name, members):
        path = root / (name + '.a')
        run(['ar', 'rcs', path, *members])
        return path

    def definitions(n, weak=False):
        return ''.join(('__attribute__((weak)) ' if weak else '') + f'int v{i}={i+3};' for i in range(n))

    def references(n, weak=False):
        return ''.join(f'extern int v{i}' + (' __attribute__((weak))' if weak else '') + ';' for i in range(n))

    def commons(n):
        return ''.join(f'int v{i};' for i in range(n))

    def probe(name, n, weak=False, extra=''):
        return cc(name, references(n, weak) + extra + 'long read_sum(void){return ' +
                  '+'.join(f'(&v{i}?v{i}:0)' if weak else f'v{i}' for i in range(n)) + ';}')

    entry = obj('start', '.text\n.globl _start\n_start:call read_sum;mov %eax,%edi;mov $60,%eax;syscall\n')
    cases = []
    ordinary = cc('ordinary', definitions(256))
    cases.append(('ordinary-archive-256', [entry, probe('ordinary-probe', 256), archive('ordinary', [ordinary])], []))
    tentative = cc('tentative', commons(256))
    cases.append(('direct-common-upgrade-256', [entry, probe('direct-probe', 256), tentative,
                  archive('direct', [ordinary])], []))
    # All archive members below are retained in both versions. This preserves
    # equal work while exercising the newly collected COMMON/weak history.
    for mode in ['direct', 'member', 'known-weak', 'known-strong']:
        n = 128
        strong = cc(mode + '-strong', definitions(n) + 'int archive_marker=1;')
        common = cc(mode + '-common', commons(n) + 'int s0=5;')
        m3 = cc(mode + '-m3', 'int s6; extern int s0; void *r=&s0;')
        extra = 'extern int s6; ' if mode != 'direct' else 'extern int s0; '
        if mode in ['known-weak', 'known-strong']:
            extra += 'extern int s0' + (' __attribute__((weak))' if mode == 'known-weak' else '') + ';void *keep=&s0;'
        main = probe(mode + '-probe', n, True, extra)
        # Keep the extraction chain observable without libc.
        demand = cc(mode + '-demand', 'extern int ' + ('s0' if mode == 'direct' else 's6') +
                    '; void *demand=&' + ('s0' if mode == 'direct' else 's6') + ';')
        lib = archive(mode, [m3, strong, common] if mode != 'direct' else [strong, common])
        cases.append(('weak-common-' + mode + '-128', [entry, main, demand, lib], ['-u', 'archive_marker']))
    # F532's ordinary-object boundary remains unforced, with equal live sets.
    strong = cc('f532-strong', definitions(128))
    common = cc('f532-common', commons(128) + 'int s1=7;')
    demand = cc('f532-demand', 'extern int s1; void *demand=&s1;')
    cases.append(('f532-no-rescan-128', [entry, probe('f532-probe', 128, True), demand,
                  archive('f532', [strong, common])], []))
    # One weak/common history among many ordinary COMMON names must retain
    # a small skip table rather than reserving for the whole COMMON set.
    sparse = cc('sparse-commons', commons(512))
    sparse_weak = cc('sparse-weak', '__attribute__((weak)) int v0=17;')
    sparse_main = cc('sparse-probe', 'extern int v0 __attribute__((weak));' +
                     ''.join(f'extern int v{i};' for i in range(1, 512)) +
                     'long read_sum(void){return (&v0?v0:0)+' +
                     '+'.join(f'v{i}' for i in range(1, 512)) + ';}')
    sparse_member = cc('sparse-member', definitions(512) + 'int archive_marker=1;')
    cases.append(('sparse-weak-common-1-of-512', [entry, sparse_main, sparse_weak, sparse,
                  archive('sparse', [sparse_member])], []))
    shared_obj = cc('dso', definitions(128))
    shared = root / 'libprovider.so'
    run(['ld', '-shared', shared_obj, '-o', shared])
    weak = cc('dso-weak', definitions(128, True))
    common = cc('dso-common', commons(128))
    strong = cc('dso-member', definitions(128) + 'int archive_marker=1;')
    lib = archive('dso', [strong])
    for mode in ['--as-needed', '--no-as-needed']:
        cases.append(('dso-weak-common-' + mode[2:] + '-128',
                      [entry, probe(mode[2:] + '-probe', 128, True), shared, weak, common, lib],
                      [mode, '-u', 'archive_marker']))
    # A libc-sized unrelated DSO must not force a full export scan for the
    # two names whose archive visit can grow its undefined list.
    large_obj = cc('large-unrelated-dso', ''.join(f'int noise{i}={i};' for i in range(4096)) + 'int anchor=1;')
    large_dso = root / 'liblarge.so'
    run(['ld', '-shared', large_obj, '-o', large_dso])
    large_strong = cc('large-strong', definitions(128) + 'int archive_marker=1;')
    large_common = cc('large-common', commons(128) + 'int s0=5;')
    large_chain = cc('large-chain', 'int s6; extern int s0; void *r=&s0;')
    large_main = probe('large-probe', 128, True, 'extern int anchor,s6; void *need[]={&anchor,&s6};')
    cases.append(('weak-common-unrelated-dso-4096', [entry, large_main, '--as-needed', large_dso,
                  archive('large-chain', [large_chain, large_strong, large_common])], ['-u', 'archive_marker']))
    report = {'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'counter': 'Callgrind Ir (instrumented guest instructions)',
              'hardware_counter_unavailable': 'perf_event_paranoid=4; no CAP_PERFMON',
              'cpu': args.cpu, 'wall_pairs': args.pairs, 'instruction_pairs': args.instruction_pairs,
              'gate': 'candidate median Ir < baseline median Ir * 1.01', 'rows': []}
    report['binaries'] = {arm: {name: hashlib.sha256((getattr(args, arm) / name).read_bytes()).hexdigest()
                               for name in (['bald-elf'] if args.native_only else ['bald', 'bald-elf'])} for arm in ['baseline', 'candidate']}
    for binary in (['bald-elf'] if args.native_only else ['bald', 'bald-elf']):
        for flavor in ['ld', 'ld.lld']:
            drivers = {}
            for arm in ['baseline', 'candidate']:
                directory = root / (arm + '-' + binary)
                directory.mkdir(exist_ok=True)
                driver = directory / flavor
                if not driver.exists():
                    driver.symlink_to(getattr(args, arm).resolve() / binary)
                drivers[arm] = driver
            for name, inputs, flags in cases:
                if args.case and args.case != name:
                    continue
                counts = {arm: [] for arm in drivers}
                wall = {arm: [] for arm in drivers}
                commands = {arm: [driver, '--no-fork', '--threads=1', *flags, *inputs,
                                  '-o', root / (arm + '-out')] for arm, driver in drivers.items()}
                facts = {}
                for arm in drivers:
                    run(commands[arm])
                    facts[arm] = {name: (symbol[2], symbol[3], symbol[4] != 0)
                                  for name, symbol in Elf(root / (arm + '-out')).symbols().items()}
                assert facts['baseline'] == facts['candidate'], (name, 'unequal symbol work')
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
                       'equal_symbol_work': True,
                       'commands': {arm: list(map(str, command)) for arm, command in commands.items()}}
                report['rows'].append(row)
                report['pass'] = all(row['pass'] for row in report['rows'])
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(binary, flavor, name, ratio, row['pass'], flush=True)
    return 0 if report['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
