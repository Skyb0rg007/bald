#!/usr/bin/env python3
"""Matched-work archive/COMMON chronology controls, preserving the strict 1% gate."""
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
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=29)
    parser.add_argument('--oracle-only', action='store_true')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    assert not root.exists(), 'retain previous evidence'
    root.mkdir(parents=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command, cwd=root):
        result = subprocess.run(list(map(str, command)), cwd=cwd, env=env,
                                capture_output=True, timeout=120)
        assert result.returncode == 0, (list(map(str, command)), result.returncode, result.stderr.decode(errors='replace'))
        return result

    start_source = ('.text\n.globl _start\n_start: call read_sum\n'
                    'push %rax\nmov $1,%eax\nmov $1,%edi\nmov %rsp,%rsi\nmov $8,%edx\nsyscall\n'
                    'mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
    (root / 'start.s').write_text(start_source)
    run(['clang', '-c', root / 'start.s', '-o', root / 'start.o'])

    def cc(folder, name, source):
        path = folder / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        run(['gcc', '-O1', '-fPIC', '-fcommon', '-fno-asynchronous-unwind-tables',
             '-fno-stack-protector', '-c', path, '-o', output])
        return output

    def declarations(count, prefix='v', weak=False):
        return ''.join('extern int ' + prefix + str(i) + (' __attribute__((weak))' if weak else '') + ';' for i in range(count))

    def initialized(count, prefix='v', base=8000, weak=False):
        return ''.join(('__attribute__((weak)) ' if weak else '') + f'int {prefix}{i}={base+i};' for i in range(count))

    def commons(count):
        return ''.join(f'int v{i};' for i in range(count))

    def terms(count, prefix='v', weak=False):
        return '+'.join(('(&' + prefix + str(i) + '?' + prefix + str(i) + ':0)')
                        if weak else prefix + str(i) for i in range(count))

    def probe(folder, count, prefix='v', weak=False, extra=''):
        return cc(folder, 'probe', declarations(count, prefix, weak) + extra +
                  'unsigned long read_sum(void){return ' + terms(count, prefix, weak) + ';}')

    def library(folder, source):
        obj = cc(folder, 'shared', source)
        path = folder / 'libcase.so'
        run(['/usr/bin/ld', '-shared', '-soname', path.name, obj, '-o', path])
        return path

    def archive(folder, name, objects):
        path = folder / (name + '.a')
        run(['ar', 'rcs', path, *objects])
        return path

    cases = []

    def add(name, objects, flags=()):
        folder = root / name
        cases.append((name, folder, [root / 'start.o', *objects],
                      ['-e', '_start', '-rpath', folder, *flags]))

    def folder(name):
        path = root / name
        path.mkdir()
        return path

    f = folder('ordinary-256')
    data = cc(f, 'data', initialized(256))
    add(f.name, [probe(f, 256), data])

    f = folder('common-initialized-provider-256')
    common = cc(f, 'common', commons(256))
    shared = library(f, initialized(256, base=90000))
    member = cc(f, 'member', initialized(256) + 'int archive_marker=1;')
    lib = archive(f, 'provider', [member])
    add(f.name, [probe(f, 256), shared, common, lib], ['--no-as-needed'])

    f = folder('weak-common-forced-member-64')
    shared = library(f, initialized(64, base=90000))
    weak = cc(f, 'weak', initialized(64, base=3000, weak=True))
    common = cc(f, 'common', commons(64))
    member = cc(f, 'member', initialized(64) + 'int archive_marker=1;')
    lib = archive(f, 'provider', [member])
    add(f.name, [probe(f, 64), shared, weak, common, lib], ['--no-as-needed', '-u', 'archive_marker'])

    for name, mode in [('root-unrelated-as-needed-128', 'unrelated'),
                       ('root-needed-as-needed-128', 'needed'), ('root-unconditional-128', 'unconditional')]:
        f = folder(name)
        shared = library(f, initialized(128, prefix='other' if mode == 'unrelated' else 'v', base=90000))
        member = cc(f, 'member', initialized(128) + 'int archive_marker=1;')
        lib = archive(f, 'provider', [member])
        main = probe(f, 128, weak=mode != 'needed')
        objects = [main, shared, lib] if mode == 'needed' else [shared, main, lib]
        roots = [part for i in range(128) for part in ['-u', 'v' + str(i)]]
        add(name, objects, ['--no-as-needed' if mode == 'unconditional' else '--as-needed', *roots])

    for name, count, needed in [('common-reference-release-64', 64, False),
                                ('common-side-demand-256', 256, True)]:
        f = folder(name)
        common = cc(f, 'common', commons(count))
        shared = library(f, initialized(count, base=90000) + 'int anchor=9;' + declarations(64, 'a')
                         + 'void *references[]={' + ','.join('&a' + str(i) for i in range(64)) + '};')
        member = cc(f, 'member', initialized(64, 'a', 10000) + 'int archive_marker=1;')
        lib = archive(f, 'provider', [member])
        text = declarations(count) + declarations(64, 'a') + 'extern int anchor;'
        text += 'unsigned long read_sum(void){return ' + terms(count) + '+' + terms(64, 'a') + '+anchor;}'
        main = cc(f, 'probe', text)
        add(name, [common, main, shared, lib], ['--as-needed' if needed else '--no-as-needed'])

    f = folder('group-weak-reference-common-64')
    main = probe(f, 64, weak=True)
    strong = cc(f, 'strong', initialized(64) + 'int archive_marker=1;')
    tentative = cc(f, 'common', commons(64) + 'int trigger=1;')
    first, second = archive(f, 'first', [strong]), archive(f, 'second', [tentative])
    add(f.name, [main, '--start-group', first, second, '--end-group'], ['-u', 'trigger'])

    for name, weak, forward in [('group-weak-common-forward-64', True, True),
                                 ('group-strong-common-64', False, False)]:
        f = folder(name)
        main = probe(f, 64, weak=True)
        a = cc(f, 'A', initialized(64) + 'int archive_marker=1;')
        b = cc(f, 'B', initialized(64, base=7000, weak=weak) + 'int trigger=1; extern int s6; void *rb=&s6;')
        d = cc(f, 'D', 'int s6=6; extern int s4; void *rd=&s4;')
        c = cc(f, 'C', commons(64) + 'int s4=4;')
        first = archive(f, 'chain', [d, b, c] if forward else [a, d, b, c])
        objects = ['--start-group', first]
        if forward:
            objects.append(archive(f, 'later', [a]))
        add(name, [main, *objects, '--end-group'], ['-u', 'trigger'])

    f = folder('group-common-upgrade-256')
    common = cc(f, 'common', commons(256))
    member = cc(f, 'member', initialized(256) + 'int archive_marker=1;')
    lib = archive(f, 'provider', [member])
    add(f.name, [probe(f, 256), common, '--start-group', lib, '--end-group'])
    assert len(cases) == 12

    def facts(path):
        image = Elf(path)
        symbols = image.symbols()
        # Explicit loading also handles an as-needed input that disappears:
        # static images have no dynamic segment and need no interpreter.
        result = run(['/lib64/ld-linux-x86-64.so.2', path] if '.dynamic' in image.sections else [path])
        assert len(result.stdout) == 8
        dynamic = run(['readelf', '-dW', path]).stdout
        return {'runtime_u64': int.from_bytes(result.stdout, 'little'),
                'archive_marker': 'archive_marker' in symbols,
                'needed_case': b'[libcase.so]' in dynamic,
                'variables': {name: list(value[1:4]) + [value[4] != 0]
                              for name, value in symbols.items() if re.fullmatch(r'[va][0-9]+', name)}}

    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'counter': 'instructions:u', 'cpu': args.cpu, 'pairs': 0 if args.oracle_only else args.samples,
              'harness_sha256': digest(Path(__file__)),
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'rows': []}
    rng = random.Random(13071310)
    for case, work, objects, flags in cases:
        for flavor in ['ld', 'ld.lld']:
            oracle = work / ('oracle-' + flavor)
            reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')
            run([reference, *flags, *objects, '-o', oracle])
            expected = facts(oracle)
            samples, observed, commands = {arm: [] for arm in binaries}, {}, {}
            rounds = 1 if args.oracle_only else args.samples
            first = [0, 1] * (rounds // 2) + ([rng.randrange(2)] if rounds % 2 else [])
            rng.shuffle(first)
            for pair, reverse in enumerate(first):
                order = ['candidate', 'baseline'] if reverse else ['baseline', 'candidate']
                for arm in order:
                    alias = work / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(binaries[arm])
                    image = work / ('image-' + arm)
                    command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', image]
                    commands[arm] = list(map(str, command))
                    if args.oracle_only:
                        run(command)
                    else:
                        if pair == 0:
                            run(command)
                        log = work / f'{flavor}-{pair}-{arm}.perf'
                        run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                        count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                        assert count > 0
                        samples[arm].append(count)
                    observed[arm] = facts(image)
                    assert observed[arm] == expected, (case, flavor, arm, expected, observed[arm])
            change = None if args.oracle_only else (statistics.median(samples['candidate']) / statistics.median(samples['baseline']) - 1) * 100
            passed = change is None or sorted(samples['candidate'])[args.samples // 2] * 100 < sorted(samples['baseline'])[args.samples // 2] * 101
            report['rows'].append({'case': case, 'flavor': flavor, 'samples': samples,
                                   'percent_change': change, 'pass': passed, 'commands': commands,
                                   'pair_first_arms': ['candidate' if reverse else 'baseline' for reverse in first],
                                   'reference_facts': expected, 'arm_facts': observed, 'baseline_matches_oracle': True})
            print(case, flavor, change, 'PASS' if passed else 'FAIL', flush=True)
    for arm, path in binaries.items():
        assert digest(path) == report['artifacts'][arm]['sha256']
    report['status'] = 'passed' if all(row['pass'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
