#!/usr/bin/env python3
"""Shipping matched instruction controls for oldest20 script and alias repairs."""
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


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
    parser.add_argument('--cpu', type=int, default=30)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cases')
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve earlier attempts'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {args.cpu})
    environment = controlled_environment()
    environment['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                                capture_output=True, timeout=120)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result

    def obj(name, text):
        source = root / (name + '.s')
        source.write_text(text + '\n.section .note.GNU-stack,"",@progbits\n')
        output = source.with_suffix('.o')
        run(['clang', '-c', source, '-o', output])
        return output

    def script(name, text):
        path = root / (name + '.ld')
        path.write_text(text + '\n')
        return path

    entry = obj('entry', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n.data\n.globl kept\nkept:.quad 7\n.bss\n.zero 8\n')
    provider = obj('provider', '.globl foo\n.type foo,@function\nfoo:mov $42,%eax;ret\n')
    run(['/usr/bin/ld', '-shared', provider, '-o', root / 'provider.so'])
    imported = obj('imported', '.globl _start\n_start:call foo;mov %eax,%ebx;call alias;add %ebx,%eax;mov %eax,%edi;mov $60,%eax;syscall\n')
    positional = script('positional', 'other = 52; seen = other;')
    insert = script('insert', 'SECTIONS { marker = 5; } INSERT AFTER .text;')
    observation = script('observation', 'SECTIONS { seen = DEFINED(marker) ? marker : 99; marker = 5; after = marker; } INSERT AFTER .text;')
    body_insert = script('body-insert', 'SECTIONS { .extra : { marker = 5; } } INSERT AFTER .text;')
    queries = script('queries', 'sz = SIZEOF(.data); al = ALIGNOF(.data); address = ADDR(.data) - ADDR(.text);')
    many = script('many', ''.join(f'v{i} = {i}; seen{i} = v{i};\n' for i in range(512)))
    manyflags = [f'--defsym=cli{i}={i}' for i in range(128)]
    linear = script('linear', 'SECTIONS { .text 0x400000 : { *(.text) } . = ALIGN(4096); .data : { *(.data) } .bss : { *(.bss) } ' + ''.join(f'v{i} = {i};\n' for i in range(256)) + '}')
    cases = [('ordinary', [entry], [], []),
             ('positional-number', [entry], [positional, '--defsym=marker=7'], ['marker', 'other', 'seen']),
             ('positional-expression', [entry], [positional, '--defsym=marker=3+4'], ['marker', 'other', 'seen']),
             ('positional-alias', [entry], [positional, '--defsym=marker=_start'], ['marker', 'other', 'seen']),
             ('positional-growth512-cli128', [entry], [*manyflags, many], ['v511', 'seen511', 'cli127']),
             ('insert-number-overwrite', [entry], ['-T', insert, '--defsym=marker=256'], ['marker']),
             ('insert-observation', [entry], ['-T', observation, '--defsym=marker=256'], ['seen', 'marker', 'after']),
             ('insert-body-number-overwrite', [entry], ['-T', body_insert, '--defsym=marker=256'], ['marker']),
             ('default-query-nogc', [entry], [queries], ['sz', 'al', 'address']),
             ('default-query-live-gc', [entry], [queries, '--gc-sections', '-u', 'kept'], ['sz', 'al', 'address']),
             ('ordinary-gc', [entry], ['--gc-sections'], []),
             ('linear256', [entry], ['-T', linear], ['v255']),
             ('dynamic-alias-needed', [imported], ['-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '--no-as-needed', root / 'provider.so', '--defsym=alias=foo'], ['alias'])]
    if args.cases:
        selected = set(args.cases.split(','))
        cases = [case for case in cases if case[0] in selected]
        assert {case[0] for case in cases} == selected
    report = {'phase': 'performance', 'counter': 'instructions:u', 'pairs': args.samples,
              'cpu': args.cpu, 'frontend': args.frontend, 'strict_limit_percent': 1,
              'environment': {'BALD_CACHE': 'off', 'workers': 1, 'filesystem': 'warm'},
              'harness_sha256': digest(Path(__file__)),
              'dependencies': {name: digest(Path(__file__).with_name(name)) for name in ['bench_env.py', 'correctness_elf_support.py', 'reference_lld.py']},
              'references': {'gnu': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
                             'lld': run([reference_lld('ld.lld'), '--version']).stdout.decode().splitlines()[0]},
              'manifests': {}, 'rows': [],
              'inputs': {path.name: digest(path) for path in root.iterdir() if path.is_file()}}
    drivers = {}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        manifest = json.loads(path.read_text())
        assert manifest['profile'] == 'release'
        for name, binary in manifest['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == binary['sha256']
        report['manifests'][arm] = {'path': str(path), 'sha256': digest(path), 'data': manifest}
        folder = root / arm
        folder.mkdir()
        for flavor in ['ld', 'ld.lld']:
            driver = folder / flavor
            driver.symlink_to(getattr(args, arm).resolve() / ('bald' if args.frontend == 'universal' else 'bald-elf'))
            drivers[arm, flavor] = driver

    def facts(path, names, case):
        image = Elf(path)
        syms = image.symbols()
        values = {name: syms[name][0] - syms['_start'][0] if syms[name][0] >= 0x100000 else syms[name][0] for name in names}
        if 'address' in values:
            # Built-in GNU/LLD layouts may choose different page offsets.
            # Independently require the query to equal the emitted geometry.
            assert values['address'] == image.sections['.data'][3] - image.sections['.text'][3]
            values['address_error_from_emitted_geometry'] = values.pop('address') - (image.sections['.data'][3] - image.sections['.text'][3])
        executed = subprocess.run([path], cwd=root, env=environment, capture_output=True, timeout=20)
        exitcode = 84 if case == 'dynamic-alias-needed' else 42
        assert executed.returncode == exitcode, (path, executed.returncode, executed.stderr)
        if case == 'dynamic-alias-needed':
            return {'alias_plt_offset': syms['alias'][0] - image.sections['.plt'][3], 'exit': exitcode}
        sections = {name: {'size': row[5], 'bytes': hashlib.sha256(bytes(row[5]) if row[1] == 8 else image.section_bytes(row)).hexdigest()} for name, row in image.sections.items() if name in ['.text', '.data', '.bss']}
        return {'symbols': values, 'sections': sections, 'exit': exitcode}

    rng = random.Random(12811300)
    for flavor in ['ld', 'ld.lld']:
        for case, objects, flags, names in cases:
            if flavor == 'ld.lld' and case in ['dynamic-alias-needed', 'insert-observation']:
                # F1281/F1296 controls target GNU: LLD rejects shared aliases
                # and has a separate, inherited INSERT DEFINED phase contract.
                continue
            reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')
            oracle = root / 'oracle'
            reference_command = [reference, *flags, *objects, '-o', oracle]
            run(reference_command)
            expected = facts(oracle, names, case)
            counts = {arm: [] for arm in ['baseline', 'candidate']}
            commands, observed, hashes = {}, {}, {}
            for pair in range(args.samples):
                order = ['baseline', 'candidate']
                rng.shuffle(order)
                for arm in order:
                    output = root / 'image'
                    command = [drivers[arm, flavor], '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                    if pair == 0:
                        run(command)
                    log = root / f'{flavor}-{case}-{pair}-{arm}.perf'
                    result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                    (root / f'{flavor}-{case}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                    count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                    assert count > 0
                    counts[arm].append(count)
                    if pair == 0:
                        observed[arm] = facts(output, names, case)
                    if arm == 'candidate':
                        assert observed[arm] == expected, (flavor, case, expected, observed[arm])
                    commands[arm] = list(map(str, command))
                    hashes[arm] = digest(output)
            medians = {arm: statistics.median(samples) for arm, samples in counts.items()}
            change = (medians['candidate'] / medians['baseline'] - 1) * 100
            report['rows'].append({'case': case, 'flavor': flavor, 'samples': counts, 'medians': medians,
                                   'percent_change': change, 'pass': medians['candidate'] * 100 < medians['baseline'] * 101,
                                   'reference_command': list(map(str, reference_command)), 'reference_facts': expected,
                                   'arm_facts': observed, 'baseline_matches_oracle': observed['baseline'] == expected,
                                   'output_sha256': hashes, 'commands': commands})
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(flavor, case, f'{change:+.5f}%', flush=True)
    report['pass'] = all(row['pass'] for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
