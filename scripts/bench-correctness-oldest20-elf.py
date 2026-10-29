#!/usr/bin/env python3
"""Matched single-worker instruction controls for ELF oldest20 changes."""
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
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=29)
    parser.add_argument('--oracle-only', action='store_true')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'report.json').exists(), 'retain previous measurements'
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        assert result.returncode == 0, (list(map(str, command)), result.stderr.decode(errors='replace'))
        return result

    def obj(name, source):
        path = root / (name + '.s')
        path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
        output = path.with_suffix('.o')
        run(['clang', '-c', path, '-o', output])
        return output

    def cc(name, source, flags=()):
        path = root / (name + '.c')
        path.write_text(source)
        output = path.with_suffix('.o')
        run(['clang', '-O1', '-c', *flags, path, '-o', output])
        return output

    entry = '.globl _start\n_start: mov $60,%eax; mov $42,%edi; syscall\n'
    ordinary = obj('ordinary', entry + '.data\n' + ''.join(f'.globl v{i}\nv{i}: .quad {i}\n' for i in range(256)))
    common = obj('common', entry + ''.join(f'.comm c{i},8,8\n' for i in range(64)))
    bss = obj('bss', '.bss\n.balign 64\n' + ''.join(f'.globl c{i}\n.type c{i},@object\n.size c{i},32\nc{i}:.zero 32\n' for i in range(64)))
    data = obj('data', '.data\n.balign 64\n' + ''.join(f'.globl c{i}\n.type c{i},@object\n.size c{i},64\nc{i}:.zero 64\n' for i in range(64)))
    libraries = []
    for label, source in [('bss', bss), ('data', data)]:
        library = root / ('lib' + label + '.so')
        run(['/usr/bin/ld', '-shared', '-soname', library.name, source, '-o', library])
        libraries.append(library)
    names = ['a' + str(i) for i in range(64)]
    got = obj('got', entry + '.text\n' + ''.join(f'mov {name}@GOTPCREL(%rip),%rax\n' for name in names)
              + '.data\n.globl arr\narr: .quad 1,2,3\n')
    script = root / 'aliases.ld'
    script.write_text(''.join(f'{name} = arr + 8;\n' for name in names))
    metadata = obj('metadata', entry + ''.join(f'.section .text.dead{i},"ax",@progbits\ndead{i}:ret\n' for i in range(64))
                   + '.section .mymeta,"",@progbits\n' + ''.join(f'.quad dead{i}\n' for i in range(64)))
    notes = obj('notes', entry + ''.join(f'.section .text.note{i},"ax",@progbits\nnote{i}:ret\n' for i in range(64))
                + '.section .note.stapsdt,"",@note\n' + ''.join(f'.quad note{i}\n' for i in range(64)))
    debug = obj('debug', entry + ''.join(f'.section .text.debug{i},"ax",@progbits\ndebug{i}:ret\n' for i in range(64))
                + '.section .debug_info,"",@progbits\n' + ''.join(f'.quad debug{i}\n' for i in range(64)))
    one = cc('one', 'int s5(void){return 1;}')
    two = cc('two', 'int s5(void); int s6=6; void *r=(void*)&s5;')
    archive = root / 'lib.a'
    run(['ar', 'rcs', archive, one, two])
    shared = cc('shared', 'extern int s6; int *so_r=&s6; int s5(void){return 2;}', ['-fPIC'])
    library = root / 'liborder.so'
    run(['/usr/bin/ld', '-shared', '-soname', library.name, shared, '-o', library])
    main = obj('order-main', '.globl _start\n_start: call s5; mov %eax,%edi; mov $60,%eax; syscall\n')
    thin = cc('thin', 'int value(void){return 42;}', ['-flto=thin'])
    ir = cc('ir', 'inline __attribute__((used)) int group(void){return 31;} int irmarker=91;', ['-flto'])
    index_dir = root / 'dir'
    index_dir.mkdir(exist_ok=True)
    nested = cc('nested', 'int value(void){return 42;}', ['-flto=thin'])
    (index_dir / 'nested.o').write_bytes(nested.read_bytes())
    nested_archive = index_dir / 'nested.a'
    run(['llvm-ar', 'rcsT', nested_archive, index_dir / 'nested.o'])
    mixed_ll = root / 'mixed.ll'
    mixed_ll.write_text('target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"\n'
                        'target triple = "x86_64-unknown-linux-gnu"\n$foo = comdat any\n'
                        '@foo = linkonce_odr global i32 31, comdat($foo), align 4\n@irmarker = global i32 91\n')
    mixed_ir = root / 'mixed.o'
    run(['llvm-as', mixed_ll, '-o', mixed_ir])
    mixed_native = obj('mixed-native', '.section .data.foo,"awG",@progbits,foo,comdat\n.weak foo\n.type foo,@object\nfoo:.long 32\n.size foo,4\n')
    mixed_entry = obj('mixed-entry', '.globl _start\n_start:mov foo(%rip),%edi;mov $60,%eax;syscall\n')
    cases = [
        ('ordinary', [ordinary], [], ['ld', 'ld.lld']),
        ('common-competing', [common, *libraries], ['--no-as-needed'], ['ld', 'ld.lld']),
        ('moving-got-aliases', [got, script], ['-pie', '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2'], ['ld', 'ld.lld']),
        ('moving-got-aliases-no-relax', [got, script], ['-pie', '--no-relax', '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2'], ['ld', 'ld.lld']),
        ('gc-debug', [debug], ['--gc-sections'], ['ld', 'ld.lld']),
        ('gc-notes', [notes], ['--gc-sections'], ['ld', 'ld.lld']),
        ('dso-symbol-order', [archive, library, main], ['--no-as-needed', '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-rpath', root], ['ld.lld']),
        ('thinlto', [thin], ['-e', 'value'], ['ld.lld']),
        ('thinlto-nested', [nested_archive], ['-e', 'value'], ['ld.lld']),
        ('ir-group', [ir], ['-shared', '-u', 'irmarker'], ['ld.lld']),
        ('ir-native-comdat', [mixed_entry, mixed_ir, mixed_native], ['-u', 'irmarker'], ['ld.lld']),
    ]
    def facts(path):
        image = Elf(path)
        symbols = image.symbols()
        return {'symbols': {name: [symbol[1], symbol[2], symbol[3], symbol[4] != 0,
                                    symbol[0] if symbol[4] == 0xfff1 else None]
                            for name, symbol in symbols.items() if name in ['c0', 'c63', 's5', 's6', 'value', 'irmarker', 'foo']},
                'metadata': '.mymeta' in image.sections,
                'note': '.note.stapsdt' in image.sections,
                'debug': '.debug_info' in image.sections,
                'relative_relocations': (run(['readelf', '-rW', path]).stdout.count(b'R_X86_64_RELATIVE')
                                         if case.startswith('moving-got') else None)}
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    report = {'counter': 'instructions:u', 'cpu': args.cpu, 'pairs': 0 if args.oracle_only else args.samples,
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'harness_sha256': digest(Path(__file__)), 'rows': []}
    rng = random.Random(12841298)
    for case, objects, flags, flavors in cases:
        for flavor in flavors:
            reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')
            oracle = root / 'oracle'
            run([reference, *flags, *objects, '-o', oracle])
            expected = facts(oracle)
            counts = {arm: [] for arm in binaries}
            observed = {}
            for pair in range(1 if args.oracle_only else args.samples):
                order = list(binaries)
                rng.shuffle(order)
                for arm in order:
                    alias = root / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(binaries[arm])
                    output = root / ('image-' + arm)
                    command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                    if args.oracle_only:
                        run(command)
                    else:
                        if pair == 0:
                            run(command)
                        log = root / f'{case}-{flavor}-{pair}-{arm}.perf'
                        run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                        count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                        assert count > 0
                        counts[arm].append(count)
                    observed[arm] = facts(output)
                    if arm == 'candidate':
                        assert observed[arm] == expected, (case, flavor, expected, observed[arm])
            change = None if args.oracle_only else (statistics.median(counts['candidate']) / statistics.median(counts['baseline']) - 1) * 100
            row = {'case': case, 'flavor': flavor, 'samples': counts, 'percent_change': change,
                   'reference_facts': expected, 'arm_facts': observed, 'baseline_matches_oracle': observed['baseline'] == expected,
                   'pass': change is None or change < 1,
                   'commands': {arm: [str(binaries[arm]), '--no-fork', '--threads=1', *map(str, flags), *map(str, objects), '-o', str(root / ('image-' + arm))] for arm in binaries}}
            report['rows'].append(row)
            print(case, flavor, change, 'PASS' if row['pass'] else 'FAIL', flush=True)
    for arm, path in binaries.items():
        assert digest(path) == report['artifacts'][arm]['sha256']
    report['status'] = 'passed' if all(row['pass'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
