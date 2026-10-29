#!/usr/bin/env python3
"""Matched archive, symbol, DSO and positional extraction controls."""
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
from correctness_elf_support import Elf
from correctness_remaining41_resolve_support import versioned_symbols
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=29)
    parser.add_argument('--oracle-only', action='store_true')
    parser.add_argument('--cases')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'report.json').exists(), 'preserve previous qualification'
    environment = controlled_environment()
    environment['BALD_CACHE'] = 'off'
    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment, capture_output=True, timeout=120)
        assert result.returncode == 0, (list(map(str, command)), result.stderr.decode(errors='replace'))
        return result
    def obj(name, source):
        path = root / (name + '.s')
        path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
        output = path.with_suffix('.o')
        run(['clang', '-c', path, '-o', output])
        return output
    def archive(name, objects):
        path = root / (name + '.a')
        run(['ar', 'rcs', path, *objects])
        return path
    def script(name, source):
        path = root / (name + '.ld')
        path.write_text(source + '\n')
        return path
    entry = '.text\n.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'
    simple = obj('simple', entry)
    demand = obj('demand', entry + '.data\n.quad xa\n')
    weak = obj('weak', entry + '.weak xa\n.data\n.quad xa\n')
    strong = obj('strong', '.data\n.globl xa\n.type xa,@object\n.size xa,8\nxa: .quad 7\n')
    provider = archive('provider', [strong])
    common = obj('common', entry + '.comm xa,8,8\n')
    function = obj('function', '.text\n.globl xa\n.type xa,@function\nxa:ret\n')
    functions = archive('functions', [function])
    wrapper = archive('wrapper', [obj('wrapper', '.data\n.globl __wrap_xa\n__wrap_xa: .quad 3\n')])
    shared = root / 'libprovider.so'
    run(['/usr/bin/ld', '-shared', '-soname', shared.name, strong, '-o', shared])
    typed = root / 'libtyped.so'
    run(['/usr/bin/ld', '-shared', '-soname', typed.name, function, '-o', typed])
    provide = script('provide', 'SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } PROVIDE(xa = 0x1234); }')
    implicit = script('implicit', 'xa = 0x1234;')
    extern = script('extern', 'EXTERN(xa)')
    chain = []
    for index in range(64):
        chain.append(obj('chain' + str(index), f'.text\n.globl f{index}\nf{index}: ' + (f'call f{index+1}; ' if index < 63 else '') + 'ret\n' + ('.data\n.quad xa\n' if index == 63 else '')))
    chain_archive = archive('chain', chain)
    chain_main = obj('chain-main', entry + '.data\n.quad f0\n')
    versions = script('versions', 'V1 { global: xa*; }; V2 { global: xa*; } V1;')
    version_strong = obj('version-strong', '.data\n.globl xa_1\nxa_1: .quad 1\n.symver xa_1, xa@@V1\n')
    version_weak = obj('version-weak', '.data\n.weak xa_2\nxa_2: .quad 2\n.symver xa_2, xa@@V2\n')
    dynamic_list = script('dynamic-list', '{ xa; };')
    many_common = obj('many-common', entry + ''.join(f'.comm c{i},8,8\n' for i in range(256)))
    many_shared_obj = obj('many-shared', '.data\n' + ''.join(f'.globl c{i}\n.type c{i},@object\n.size c{i},16\nc{i}: .quad {i},0\n' for i in range(256)))
    many_shared = root / 'libcommons.so'
    run(['/usr/bin/ld', '-shared', '-soname', many_shared.name, many_shared_obj, '-o', many_shared])
    dynamic = ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-rpath', root, '--no-as-needed']
    cases = [
        ('ordinary', [simple], [], ['ld', 'ld.lld']),
        ('demand-chain', [chain_main, chain_archive, provider], [], ['ld', 'ld.lld']),
        ('dso-compatible', [demand, shared], dynamic, ['ld', 'ld.lld']),
        ('dso-late-type', [simple, strong, typed], dynamic, ['ld', 'ld.lld']),
        ('common-dso', [many_common, many_shared], dynamic, ['ld', 'ld.lld']),
        ('wrap-strong', [demand, wrapper, provider], ['--wrap=xa'], ['ld', 'ld.lld']),
        ('wrap-weak', [weak, wrapper, provider], ['--wrap=xa'], ['ld', 'ld.lld']),
        ('real-root', [simple, wrapper, provider], ['--wrap=xa', '-u', '__real_xa'], ['ld.lld']),
        ('provide-after-main', [demand, '-T', provide, provider], [], ['ld', 'ld.lld']),
        ('provide-after-archive', [chain_main, chain_archive, '-T', provide, provider], [], ['ld', 'ld.lld']),
        ('implicit-assignment', [demand, implicit, provider], [], ['ld', 'ld.lld']),
        ('implicit-extern-weak', [weak, extern, provider], [], ['ld', 'ld.lld']),
        ('fortran-function', [common, functions], ['--fortran-common'], ['ld.lld']),
        ('weak-default-versions', [version_strong, version_weak], ['-shared', '--allow-multiple-definition', '--version-script=' + str(versions)], ['ld', 'ld.lld']),
        ('static-dynamic-list', [simple, strong], ['--gc-sections', '--dynamic-list=' + str(dynamic_list)], ['ld', 'ld.lld']),
    ]
    if args.cases:
        selected = set(args.cases.split(','))
        cases = [case for case in cases if case[0] in selected]
        assert {case[0] for case in cases} == selected
    def facts(path):
        image = Elf(path)
        symbols = image.symbols()
        dynamic_symbols = image.symbols(dynamic=True)
        names = ['xa', '__wrap_xa', 'xa_1', 'xa_2', 'c0', 'c255', 'f0', 'f63']
        return {'symbols': {name: [symbols[name][1], symbols[name][2], symbols[name][3], symbols[name][4] != 0, symbols[name][0] if symbols[name][4] == 0xfff1 else None] for name in names if name in symbols and not (symbols[name][4] == 0 and symbols[name][3] == 2)},
                'dynamic': sorted(name for name in dynamic_symbols if name.startswith('xa') or name.startswith('c')),
                'init_array_size': image.sections.get('.init_array', (0,) * 6)[5]}
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    report = {'counter': 'instructions:u', 'cpu': args.cpu, 'pairs': 0 if args.oracle_only else args.samples,
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'harness_sha256': digest(Path(__file__)), 'rows': []}
    randomizer = random.Random(12411267)
    for case, objects, flags, flavors in cases:
        for flavor in flavors:
            reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')
            oracle = root / 'oracle'
            run([reference, *flags, *objects, '-o', oracle])
            expected = facts(oracle)
            if case == 'weak-default-versions':
                expected['versions'] = versioned_symbols(Elf(oracle))
                expected['symbols'].pop('xa', None)
            counts = {arm: [] for arm in binaries}
            observed = {}
            for pair in range(1 if args.oracle_only else args.samples):
                order = list(binaries)
                randomizer.shuffle(order)
                for arm in order:
                    alias = root / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(binaries[arm])
                    output = root / ('image-' + arm)
                    command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                    if args.oracle_only:
                        run(command)
                    else:
                        if pair == 0: run(command)
                        log = root / f'{case}-{flavor}-{pair}-{arm}.perf'
                        run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                        count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                        assert count > 0
                        counts[arm].append(count)
                    observed[arm] = facts(output)
                    if case == 'weak-default-versions':
                        observed[arm]['versions'] = versioned_symbols(Elf(output))
                        observed[arm]['symbols'].pop('xa', None)
                    if arm == 'candidate': assert observed[arm] == expected, (case, flavor, expected, observed[arm])
                    if case == 'ordinary' or case.startswith('dso-'):
                        executed = subprocess.run([str(output)], cwd=root, env=environment, capture_output=True, timeout=20)
                        assert executed.returncode == 42, (case, flavor, arm, executed.returncode)
            change = None if args.oracle_only else (statistics.median(counts['candidate']) / statistics.median(counts['baseline']) - 1) * 100
            row = {'case': case, 'flavor': flavor, 'samples': counts, 'percent_change': change,
                   'reference_facts': expected, 'arm_facts': observed, 'baseline_matches_oracle': observed['baseline'] == expected,
                   'pass': change is None or change < 1,
                   'commands': {arm: [str(binaries[arm]), '--no-fork', '--threads=1', *map(str, flags), *map(str, objects), '-o', str(root / ('image-' + arm))] for arm in binaries}}
            report['rows'].append(row)
            print(case, flavor, change, 'PASS' if row['pass'] else 'FAIL', flush=True)
    for arm, path in binaries.items(): assert digest(path) == report['artifacts'][arm]['sha256']
    report['status'] = 'passed' if all(row['pass'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
