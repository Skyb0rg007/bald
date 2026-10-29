#!/usr/bin/env python3
"""F1302 supplemental existing-valid all-u32 ICF growth; exact GNU preflight."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import struct
import subprocess
from bench_env import controlled_environment
from correctness_pe_image import Pe


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def symbols(path):
    data = path.read_bytes()
    nt = struct.unpack_from('<I', data, 60)[0]
    start, count = struct.unpack_from('<II', data, nt + 12)
    strings = start + count * 18
    result, index = {}, 0
    while index < count:
        record = data[start + index * 18:start + (index + 1) * 18]
        if record[:4] == bytes(4):
            offset = strings + struct.unpack_from('<I', record, 4)[0]
            name = data[offset:].split(b'\0', 1)[0].decode()
        else:
            name = record[:8].split(b'\0', 1)[0].decode()
        result[name] = struct.unpack_from('<Ih', record, 8)
        index += 1 + record[17]
    return result


def facts(path, count, folding):
    decoded, names = Pe(path), symbols(path)
    text = decoded.sections[b'.text'][1]
    representatives = set()
    for index in range(count):
        expected = 0x20000000 + index * 8
        for prefix in ['f', 'g']:
            offset, section = names[prefix + str(index)]
            assert section == names['entry'][1]
            assert bytes(decoded.memory[text + offset:text + offset + 2]) == b'\x48\xb8'
            assert decoded.integer(text + offset + 2) == expected
        assert (names['f' + str(index)] == names['g' + str(index)]) == folding
        representatives.add(names['f' + str(index)])
        assert names[f'abs{index:04d}'] == (expected, -1)
    assert len(representatives) == count, 'different absolute values must not fold together'
    runtime = subprocess.run(['wine', path], capture_output=True, timeout=90,
        env=dict(os.environ, WINEDEBUG='-all', WINEDLLOVERRIDES='winedbg.exe=d'))
    assert runtime.returncode == 42, (runtime.returncode, runtime.stdout, runtime.stderr)
    return {'wine_exit': 42, 'verified_absolute_values': count, 'verified_movabs_bodies': count * 2,
            'folded_equal_pairs': count if folding else 0, 'distinct_f_representatives': count,
            'image_sha256': sha(path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
    parser.add_argument('--oracle-only', action='store_true')
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve previous evidence'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {24})
    environment = controlled_environment()
    environment.update(BALD_CACHE='off', DEBUGINFOD_URLS='')
    (root / 'benchmark.py').write_bytes(Path(__file__).read_bytes())
    metadata, drivers = {}, {}
    for arm in ['baseline', 'candidate']:
        manifest = getattr(args, arm + '_manifest').resolve()
        data = json.loads(manifest.read_text())
        assert data['profile'] == 'release' and not data.get('development_only')
        binary = getattr(args, arm).resolve() / ('bald-pe' if args.frontend == 'native' else 'bald')
        assert sha(binary) == data['binaries'][binary.name]['sha256']
        directory = root / arm
        directory.mkdir()
        drivers[arm] = directory / 'ld'
        drivers[arm].symlink_to(binary)
        metadata[arm] = {'path': str(manifest), 'sha256': sha(manifest), 'data': data}
    report = {'phase': 'semantic' if args.oracle_only else 'performance', 'frontend': args.frontend,
              'harness_sha256': sha(__file__), 'cpu': 24, 'workers': 1, 'pairs': 0 if args.oracle_only else 15,
              'counter': None if args.oracle_only else 'instructions:u', 'environment': 'controlled_environment; BALD_CACHE=off',
              'manifests': metadata, 'preflights': [], 'rows': []}
    cases = []
    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment, capture_output=True, timeout=120)
        assert result.returncode == 0, (command, result.stdout, result.stderr)
        return result
    for count in [1, 64, 4096]:
        case = root / ('icf-u32-' + str(count))
        case.mkdir()
        source = '.text\n.globl entry\nentry:sub $40,%rsp;call f0;movabs $0x20000000,%rcx;cmp %rcx,%rax;jne fail;call g' + str(count - 1) + ';movabs $' + hex(0x20000000 + (count - 1) * 8) + ',%rcx;cmp %rcx,%rax;jne fail;mov $42,%eax;add $40,%rsp;ret\nfail:mov $99,%eax;add $40,%rsp;ret\n'
        (case / 'entry.s').write_text(source)
        for prefix in ['f', 'g']:
            body = ''.join(f'.section .rdata$anchor_{prefix}_{i},"dr",discard,anchor_{prefix}_{i}\n.globl anchor_{prefix}_{i}\nanchor_{prefix}_{i}:.quad 0\n.section .text$body,"xr",associative,anchor_{prefix}_{i}\n.globl {prefix}{i}\n{prefix}{i}:movabs $abs{i:04d},%rax;ret\n' for i in range(count))
            (case / (prefix + '.s')).write_text(body)
        objects = []
        for name in ['entry', 'f', 'g']:
            output = case / (name + '.o')
            run(['clang', '--target=x86_64-pc-windows-msvc', '-c', case / (name + '.s'), '-o', output])
            objects.append(output)
        flags = ['-m', 'i386pep', '--entry=entry', '--subsystem=console', '--no-insert-timestamp', '--build-id=none',
                 *[f'--defsym=abs{i:04d}={0x20000000 + i * 8:#x}' for i in range(count)]]
        commands = {}
        for arm in ['reference', 'baseline', 'candidate']:
            output = root / ('reference-' + str(count) + '.exe') if arm == 'reference' else root / arm / ('icf-u32-' + str(count) + '.exe')
            command = ['x86_64-w64-mingw32-ld'] if arm == 'reference' else [drivers[arm], '--no-fork', '--threads=1', '--icf=all']
            command += [*objects, *flags, '-o', output]
            result = run(command)
            (case / (arm + '-preflight.stderr')).write_bytes(result.stderr)
            preflight = {'case': case.name, 'arm': arm, 'command': list(map(str, command)), 'status': 0,
                         'facts': facts(output, count, arm != 'reference')}
            report['preflights'].append(preflight)
            if arm != 'reference':
                commands[arm] = command
            write(root / 'report.json', report)
        cases.append((case, commands))
    # Every GNU/reference and both release preflights must pass before any counter.
    rng = random.Random(13024096)
    for case, commands in cases:
        samples = {arm: [] for arm in ['baseline', 'candidate']}
        orders = [['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline'] for pair in range(15)]
        rng.shuffle(orders)
        for pair, order in enumerate([] if args.oracle_only else orders):
            for arm in order:
                counter = case / f'{pair}-{arm}.perf'
                result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counter, '--', *commands[arm]])
                (case / f'{pair}-{arm}.stderr').write_bytes(result.stderr)
                rows = [line for line in counter.read_text().splitlines() if line and not line.startswith('#')]
                assert len(rows) == 1
                fields = rows[0].split(',')
                assert fields[2] == 'instructions:u' and fields[4] == '100.00'
                count = int(fields[0])
                assert count > 0
                samples[arm].append(count)
        medians = {arm: statistics.median(values) for arm, values in samples.items()} if not args.oracle_only else {}
        passed = args.oracle_only or 100 * medians['candidate'] < 101 * medians['baseline']
        row = {'case': case.name, 'commands': {arm: list(map(str, command)) for arm, command in commands.items()},
               'samples': samples, 'medians': medians, 'pair_orders': [] if args.oracle_only else orders, 'pass': passed,
               'percent_change': None if args.oracle_only else 100 * (medians['candidate'] / medians['baseline'] - 1)}
        report['rows'].append(row)
        write(root / 'report.json', report)
        print(args.frontend, case.name, row['percent_change'], passed, flush=True)
    report['pass'] = all(row['pass'] for row in report['rows'])
    write(root / 'report.json', report)
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
