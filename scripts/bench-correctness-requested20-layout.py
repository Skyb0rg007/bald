#!/usr/bin/env python3
"""Hardware instruction and paired wall controls for script layout repairs."""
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
    parser.add_argument('--cpu', type=int, default=27)
    parser.add_argument('--pairs', type=int, default=15)
    parser.add_argument('--instruction-pairs', type=int, default=15)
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
    roots = ['-u', '_edata', '-u', 'edata', '-u', '_end', '-u', 'end', '-u', '__bss_start']
    cases = []
    for name, body in [
        ('text-only', ''), ('bss-only', '.bss\n.zero 4096\n'),
        ('ordinary-data', '.data\n.quad 17\n.bss\n.zero 4096\n'),
        ('readonly-bss', '.section .rodata,"a"\n.quad 17\n.bss\n.p2align 12\n.zero 4096\n'),
        ('ordinary-sections-1024', ''.join(f'.section .text.f{i},"ax"\nf{i}:ret\n' for i in range(1024)) + '.data\n.quad 17\n'),
    ]:
        cases.append((name, [obj(name, entry + body)], roots))
    for name, data, bss, side, anchor, address in [
        ('ro-insert-empty-data', '', '', 'AFTER', '.data', ''),
        ('ro-insert-initialized-data', '.data\n.quad 17\n', '.zero 8\n', 'AFTER', '.data', ''),
        ('ro-insert-custom-data', '.section .custom,"aw"\n.quad 17\n', '', 'AFTER', '.data', ''),
        ('ro-insert-before-data1', '', '.zero 8\n', 'BEFORE', '.data1', ''),
        ('ro-insert-low-after-bss', '', '', 'AFTER', '.bss', '0x200800'),
    ]:
        source = obj(name, entry + data + '.data\n.section .data1,"aw"\n'
                     + '.section .extra,"a"\n.byte 19\n.bss\n.p2align 12\n' + bss)
        script = root / (name + '.ld')
        script.write_text('SECTIONS { .ins ' + address + ' : { *(.extra) } } INSERT ' + side + ' ' + anchor + ';')
        cases.append((name, [source], [*roots, '-T', script]))
    lma = obj('lma-orphan', '.section .bbb,"a"\n.byte 2\n.section .ccc,"ax"\n.p2align 2\n.byte 4\n')
    script = root / 'orphan.ld'
    script.write_text('SECTIONS { . = 0x1000; .bbb : AT(0x2000) { *(.bbb) } .ccc : { *(.ccc) } }')
    cases.append(('lma-orphan', [lma], ['-T', script]))
    named = obj('lma-named', entry + '.section .rodata,"a"\n.long 7\n.data\n.byte 9\n')
    script = root / 'named.ld'
    script.write_text('SECTIONS { .text 0x1000 : AT(0x2000) { *(.text) } .rela.dyn : { *(.rela*) } .data : { *(.data) } }')
    cases.append(('lma-named', [named], ['-T', script]))
    assignment = root / 'assign.ld'
    assignment.write_text('PROVIDE(pv = pt);')
    for arch, target, emulation, entry in [
        ('arm', 'armv7a-linux-gnueabihf', 'armelf_linux_eabi', '.syntax unified\n.arm\n.globl _start\n_start:bl get\nmov r7,#1\nsvc #0\n'),
        ('thumb', 'thumbv7a-linux-gnueabihf', 'armelf_linux_eabi', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start:bl get\nmov r7,#1\nsvc #0\n'),
        ('aarch64', 'aarch64-linux-gnu', 'aarch64linux', '.globl _start\n_start:bl get\nmov x8,#93\nsvc #0\n'),
        ('riscv64', 'riscv64-linux-gnu', 'elf64lriscv', '.globl _start\n_start:call get\nli a7,93\necall\n'),
    ]:
        source = root / ('got-' + arch + '.c')
        source.write_text('extern int pv; int pt=21; int get(void){return pv+pt;}')
        data = source.with_suffix('.o')
        run(['clang-18', '--target=' + target, '-fPIC', '-O1', '-ffreestanding', '-c', source, '-o', data])
        source = root / ('entry-' + arch + '.s')
        source.write_text(entry + '.section .note.GNU-stack,"",%progbits\n')
        start = source.with_suffix('.o')
        run(['clang-18', '--target=' + target, '-c', source, '-o', start])
        cases.append(('script-got-' + arch, [start, data, assignment], ['-m', emulation, '-static', '--no-relax']))
    report = {'counter': 'instructions:u',
              'cpu': args.cpu, 'wall_pairs': args.pairs, 'instruction_pairs': args.instruction_pairs,
              'gate': 'candidate median instructions < baseline median instructions * 1.01', 'rows': []}
    report['harness_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report['fixtures'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()}
    report['binaries'] = {arm: {name: hashlib.sha256((getattr(args, arm) / name).read_bytes()).hexdigest()
                               for name in ['bald', 'bald-elf']} for arm in ['baseline', 'candidate']}
    for binary in ['bald', 'bald-elf']:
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
                counts = {arm: [] for arm in drivers}
                wall = {arm: [] for arm in drivers}
                commands = {arm: [driver, '--no-fork', '--threads=1', *flags, *inputs,
                                  '-o', root / (arm + '-out')] for arm, driver in drivers.items()}
                for arm in drivers:
                    run(commands[arm])
                for pair in range(args.instruction_pairs):
                    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                        raw = root / f'{binary}-{flavor}-{name}-{pair}-{arm}.perf'
                        result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', raw, '--', *commands[arm]])
                        (raw.with_suffix('.stderr')).write_bytes(result.stderr)
                        counts[arm].append(int(re.search(r'^(\d+),[^\n]*instructions:u', raw.read_text(), re.M)[1]))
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
