#!/usr/bin/env python3
"""Alternating paired Mach-O instruction controls with independently checked output facts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import struct
from bench_env import controlled_environment
from correctness_completion_support import macho


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    return result


def build(root, arch, case, env):
    folder = root / (arch + '-' + case)
    folder.mkdir(exist_ok=True)
    flags = ['--no-fork', '--threads=1', '-arch', arch, '-platform_version', 'macos', '13', '13', '-no_uuid']
    call = 'bl' if arch == 'arm64' else 'callq'
    sources = []
    if case == 'ordinary':
        text = '.text\n' + ''.join(f'.globl _f{i}\n_f{i}:ret\n' for i in range(256)) + '.data\n_payload:.quad 0x1122334455667788\n'
        flags += ['-dylib', '-install_name', '/perf']
    elif case == 'dead_strip':
        text = f'.text\n.globl _main,_kept,_dead\n_main:{call} _kept\nret\n_kept:nop\nret\n_dead:nop\nnop\nret\n'
        flags += ['-static', '-e', '_main', '-dead_strip']
    elif case == 'icf':
        text = '.text\n.globl _f,_g\n_f:ret\n_g:ret\n'
        flags += ['-dylib', '-install_name', '/perf', '--icf=all']
    elif case == 'cfstrings':
        for index in range(2):
            source = folder / f'cf{index}.m'
            source.write_text(f'const void *f{index}(void){{return @"hello";}}')
            sources.append(source)
        flags += ['-dylib', '-install_name', '/perf', '-undefined', 'dynamic_lookup']
    elif case == 'debug':
        for index in range(32):
            source = folder / f'debug{index}.c'
            source.write_text(f'static volatile int d{index}; int f{index}(int x){{return x+d{index};}}')
            sources.append(source)
        flags += ['-dylib', '-install_name', '/perf']
    else:
        flags += ['-static', '-e', '_f']
        if case == 'absolute':
            text = '.globl _f\n_f:ret\n.data\n' + '.quad _f\n' * 10000
        elif case == 'subtractor':
            text = '.globl _f\n_f:ret\n.data\n.globl _g\n_g:.quad 1\n' + '.quad _g-_f\n' * 5000
        else:
            instruction = 'adrp x0,_g@PAGE\nadd x0,x0,_g@PAGEOFF\n' if arch == 'arm64' else 'leaq _g(%rip),%rax\n'
            text = '.globl _f\n_f:\n' + instruction * (5000 if arch == 'arm64' else 10000) + 'ret\n.data\n.globl _g\n_g:.quad 1\n'
    if not sources:
        source = folder / 'input.s'
        source.write_text(text + '.subsections_via_symbols\n')
        sources.append(source)
    objects = []
    for source in sources:
        obj = source.with_suffix('.o')
        run(['clang', '--target=' + arch + '-apple-macos13', '-O1', *(['-g'] if case == 'debug' else []), '-c', source, '-o', obj], root, env)
        objects.append(obj)
    return objects, flags


def facts(path, case):
    image = macho(path)
    syms = image['symbols']
    if case == 'ordinary':
        assert all('_f' + str(i) in syms for i in range(256))
        data = image['sections'][('__DATA', '__data')][3]
        assert data[:8] == bytes.fromhex('8877665544332211')
        return {'functions': 256, 'data': data.hex()}
    if case == 'dead_strip':
        assert '_main' in syms and '_kept' in syms and '_dead' not in syms
        return {'dead_absent': True}
    if case == 'icf':
        assert syms['_f'][3] == syms['_g'][3]
        return {'folded': True}
    if case == 'cfstrings':
        size = image['sections'][('__DATA_CONST', '__cfstring')][1]
        assert size == 32
        return {'cfstring_bytes': size}
    if case == 'debug':
        assert all('_f' + str(i) in syms for i in range(32))
        raw = path.read_bytes()
        command = next(command for kind, command in image['commands'] if kind == 2)
        offset, count = struct.unpack_from('<II', command, 8)
        oso = [struct.unpack_from('<Q', raw, offset + index * 16 + 8)[0] for index in range(count) if raw[offset + index * 16 + 4] == 0x66]
        assert oso == [0] * 32
        return {'functions': 32, 'debug_map_oso_count': len(oso), 'oso_dates_zero': True}
    data = image['sections'][('__DATA', '__data')][3]
    if case == 'absolute':
        assert data == syms['_f'][3].to_bytes(8, 'little') * 10000
    elif case == 'subtractor':
        assert data == (1).to_bytes(8, 'little') + (syms['_g'][3] - syms['_f'][3]).to_bytes(8, 'little') * 5000
    else:
        assert data == (1).to_bytes(8, 'little')
    return {'relocations': 10000, 'payload_sha256': hashlib.sha256(data).hexdigest()}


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
    env.update(BALD_CACHE='off', ZERO_AR_DATE='1')
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        folder = root / ('base' if arm == 'baseline' else 'cand')
        folder.mkdir(exist_ok=True)
        driver = folder / 'ld64.lld'
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        drivers[arm] = driver
    report = {'counter': 'instructions:u', 'pairs': args.samples, 'cpu': args.cpu,
              'harness_sha256': digest(Path(__file__)), 'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'environment': {key: env.get(key) for key in ['BALD_CACHE', 'ZERO_AR_DATE', 'LANG', 'LC_ALL', 'TZ', 'LD_PRELOAD', 'MALLOC_CONF']}, 'rows': []}
    for arch in ['arm64', 'x86_64']:
        for case in ['ordinary', 'dead_strip', 'icf', 'cfstrings', 'debug', 'absolute', 'pcrel', 'subtractor']:
            objects, flags = build(root, arch, case, env)
            row = {'arch': arch, 'case': case, 'samples': {'baseline': [], 'candidate': []}, 'inputs': {str(obj): digest(obj) for obj in objects}, 'commands': {}, 'facts': {}, 'output_sha256': {}}
            for pair in range(args.samples):
                for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                    output = root / 'output'
                    command = [drivers[arm], *flags, *objects, '-o', output]
                    log = root / f'{arch}-{case}-{pair}-{arm}.perf'
                    run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u', '-o', log, '--', *command], root, env)
                    match = re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)
                    assert match, log.read_text()
                    row['samples'][arm].append(int(match[1]))
                    row['commands'][arm] = list(map(str, command))
                    row['facts'][arm] = facts(output, case)
                    row['output_sha256'][arm] = digest(output)
            assert row['facts']['baseline'] == row['facts']['candidate']
            assert row['output_sha256']['baseline'] == row['output_sha256']['candidate']
            row['percent_change'] = (statistics.median(row['samples']['candidate']) / statistics.median(row['samples']['baseline']) - 1) * 100
            row['pass'] = row['percent_change'] < 1
            report['rows'].append(row)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(arch, case, f'{row["percent_change"]:+.5f}%', flush=True)


if __name__ == '__main__':
    main()
