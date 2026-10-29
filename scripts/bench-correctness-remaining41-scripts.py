#!/usr/bin/env python3
"""Matched script/PHDR/LMA controls for the remaining41 script repairs."""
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


def facts(case, path):
    image = Elf(path)
    symbols = image.symbols()
    names = ['.text', '.data', '.data2'] if case != 'overlay-memory' else ['.o1', '.o2', '.o3', '.data']
    result = {'sections': {name: {'address': image.sections[name][3], 'size': image.sections[name][5],
                                  'bytes': hashlib.sha256(image.section_bytes(image.sections[name])).hexdigest()}
                           for name in names if name in image.sections},
              'symbols': {name: symbols[name][0] for name in ['chosen', 'l2'] if name in symbols}}
    if case == 'ordinary':
        for section in result['sections'].values():
            section.pop('address')
    if case == 'linear-script':
        result['payloads'] = {name: [header[3], header[5], hashlib.sha256(image.section_bytes(header)).hexdigest()] for name, header in image.sections.items() if name.startswith('.payload')}
    if case == 'insert-norelro':
        result['sections'] = {name: {'size': image.sections[name][5], 'bytes': hashlib.sha256(image.section_bytes(image.sections[name])).hexdigest()} for name in ['.text', '.init_array'] if name in image.sections}
    if case in ['phdr-duplicate', 'phdr-at', 'backwards-vma']:
        result['loads'] = [list(p[1:]) for p in image.segments if p[0] == 1]
        result['data_offset'] = image.sections['.data'][4]
    if case == 'insert-norelro':
        result['relro_headers'] = sum(p[0] == 0x6474e552 for p in image.segments)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--samples', type=int, default=15)
    p.add_argument('--cpu', type=int, default=30)
    p.add_argument('--cases')
    p.add_argument('--oracle-only', action='store_true')
    a = p.parse_args()
    os.sched_setaffinity(0, {a.cpu})
    root = a.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'report.json').exists(), 'preserve earlier qualification attempts'
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    def run(command):
        r = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        assert r.returncode == 0, (list(map(str, command)), r.stderr.decode(errors='replace'))
        return r
    def obj(name, source):
        path = root / (name + '.s')
        path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
        output = path.with_suffix('.o')
        run(['clang', '-c', path, '-o', output])
        return output
    entry = '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'
    simple = obj('simple', entry + '.data\n.long 0x11223344\n')
    large = obj('large', entry + ''.join(f'.section .payload{i},"a"\n.quad {i}\n' for i in range(256)))
    data = obj('data', entry + '.data\n.byte 1,2,3\n.section .data2,"aw"\n.p2align 3\n.quad 0x4444\n')
    overlay = obj('overlay', entry + '.section .ov1,"ax"\n.byte 1,1,1\n.section .ov2,"ax"\n.byte 2,2,2,2,2\n.section .ov3,"ax"\n.byte 3\n.data\n.space 8,9\n')
    constructor = obj('constructor', entry + '.section .init_array,"aw"\n.quad 0\n')
    def script(name, text):
        path = root / (name + '.ld')
        path.write_text(text + '\n')
        return path
    linear = script('linear', 'SECTIONS { . = 0x400000; .text : { *(.text) } ' + ''.join(
        f'.payload{i} : {{ *(.payload{i}) }}\n' for i in range(256)) + ' }')
    numeric = script('numeric', 'SECTIONS { .text 0x400000 : { *(.text) } chosen = DEFINED(option) ? 3 : 1; .data : { *(.data) } }')
    memory = script('memory', 'MEMORY { R : ORIGIN = DEFINED(option) ? 0x400000 : 0x800000, LENGTH = 0x10000 } SECTIONS { .text : { chosen = .; *(.text) } > R .data : { *(.data) } > R }')
    lma = script('lma', 'SECTIONS { .text 0x1000 : { *(.text) } .data 0x8000 : AT(ADDR(.text)+SIZEOF(.text)) { *(.data) } .data2 : { *(.data2) } l2 = LOADADDR(.data2); }')
    def phdr(name, at):
        return script(name, 'PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD ' + at + '; both PT_LOAD; } SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text . = ALIGN(4096); .data : { *(.data) } :data :both }')
    over = script('overlay', 'MEMORY { ROM : ORIGIN = 0x1000, LENGTH = 0x1000 RAM : ORIGIN = 0x20000000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } > ROM OVERLAY : { .o1 { *(.ov1) } .o2 { *(.ov2) } .o3 { *(.ov3) } } > RAM .data : { *(.data) } > RAM }')
    insert = script('insert', 'SECTIONS { .init_array : { *(.init_array) } } INSERT AFTER .text;')
    backward = script('backward', 'SECTIONS { . = 0x10000; .text : { *(.text) } . = . - 0x100; .data : { *(.data) } }')
    cases = [
        ('ordinary', [simple], []),
        ('linear-script', [large], ['-T', linear]),
        ('numeric-cli-script', [simple], ['-T', numeric, '--defsym=option=3']),
        ('memory-defined-cli', [simple], ['-T', memory, '--defsym=option=3']),
        ('lma-chain', [data], ['-T', lma]),
        ('phdr-duplicate', [simple], ['-T', phdr('phdr-duplicate', '')]),
        ('phdr-at', [simple], ['-T', phdr('phdr-at', 'AT(0x900000)')]),
        ('overlay-memory', [overlay], ['-T', over]),
        ('insert-norelro', [constructor], ['-z', 'norelro', '-T', insert]),
        ('backwards-vma', [simple], ['-T', backward]),
    ]
    if a.cases:
        selected = set(a.cases.split(','))
        cases = [case for case in cases if case[0] in selected]
        assert {case[0] for case in cases} == selected
    binaries = {'baseline': a.baseline.resolve(), 'candidate': a.candidate.resolve()}
    report = {'counter': None if a.oracle_only else 'instructions:u', 'cpu': a.cpu, 'pairs': 0 if a.oracle_only else a.samples,
              'phase': 'semantic-smoke' if a.oracle_only else 'performance',
              'environment': {'BALD_CACHE': 'off', 'workers': 1, 'filesystem': 'warm'},
              'harness_sha256': digest(Path(__file__)),
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'inputs': {path.name: digest(path) for path in root.iterdir() if path.suffix in ['.o', '.s', '.ld']},
              'rows': []}
    rng = random.Random(12391273)
    for flavor in ['ld', 'ld.lld']:
        reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')
        for case, objects, flags in cases:
            oracle = root / 'reference'
            run([reference, *flags, *objects, '-o', oracle])
            expected = facts(case, oracle)
            if a.oracle_only:
                observed = {}
                for arm in binaries:
                    alias = root / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(binaries[arm])
                    image = root / ('image-' + arm)
                    run([alias, '--no-fork', '--threads=1', *flags, *objects, '-o', image])
                    observed[arm] = facts(case, image)
                    if arm == 'candidate':
                        assert observed[arm] == expected, (flavor, case, expected, observed[arm])
                    if case in ['ordinary', 'linear-script', 'insert-norelro']:
                        executed = subprocess.run([str(image)], cwd=root, env=env, capture_output=True, timeout=20)
                        assert executed.returncode == 42, (flavor, case, arm, executed.returncode, executed.stderr)
                report['rows'].append({'case': case, 'flavor': flavor, 'arm_facts': observed,
                                       'reference_facts': expected, 'pass': True})
                print(flavor, case, 'ORACLE PASS', flush=True)
                continue
            counts = {arm: [] for arm in binaries}
            observed = {}
            for pair in range(a.samples):
                order = list(binaries)
                rng.shuffle(order)
                for arm in order:
                    alias = root / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(binaries[arm])
                    image = root / ('image-' + arm)
                    command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', image]
                    if pair == 0:
                        run(command)
                    log = root / f'{flavor}-{case}-{pair}-{arm}.perf'
                    result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                    (root / f'{flavor}-{case}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                    count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                    assert count > 0
                    counts[arm].append(count)
                    observed[arm] = facts(case, image)
                    if arm == 'candidate':
                        assert observed[arm] == expected, (flavor, case, expected, observed[arm])
                    if pair == 0 and case in ['ordinary', 'linear-script', 'insert-norelro']:
                        executed = subprocess.run([str(image)], cwd=root, env=env, capture_output=True, timeout=20)
                        assert executed.returncode == 42, (flavor, case, arm, executed.returncode, executed.stderr)
            medians = {arm: statistics.median(values) for arm, values in counts.items()}
            change = (medians['candidate'] / medians['baseline'] - 1) * 100
            row = {'case': case, 'flavor': flavor, 'samples': counts,
                   'reference_facts': expected, 'arm_facts': observed,
                   'baseline_matches_oracle': observed['baseline'] == expected,
                   'percent_change': change, 'pass': change < 1,
                   'commands': {arm: [str(binaries[arm]), '--no-fork', '--threads=1', *map(str, flags), *map(str, objects), '-o', str(root / ('image-' + arm))] for arm in binaries}}
            report['rows'].append(row)
            print(flavor, case, change, 'PASS' if change < 1 else 'FAIL', flush=True)
    for arm, path in binaries.items():
        assert digest(path) == report['artifacts'][arm]['sha256']
    report['status'] = 'passed' if all(row['pass'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
