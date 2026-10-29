#!/usr/bin/env python3
"""Paired output-policy and partial-ELF instruction controls for F1186–F1237."""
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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--samples', type=int, default=15)
    p.add_argument('--cpu', type=int, default=29)
    a = p.parse_args()
    os.sched_setaffinity(0, {a.cpu})
    root = a.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    arms = {'baseline': a.baseline.resolve(), 'candidate': a.candidate.resolve()}
    rng = random.Random(11861237)
    def run(command):
        r = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        assert r.returncode == 0, (command, r.stderr.decode(errors='replace'))
        return r
    def obj(name, text, target='x86_64-linux-gnu'):
        src = root / (name + '.s')
        src.write_text(text)
        dst = src.with_suffix('.o')
        run(['clang', '--target=' + target, '-c', src, '-o', dst])
        return dst
    ordinary = obj('ordinary', '.globl _start\n_start: mov $60,%eax; mov $42,%edi; syscall\n'
                   + ''.join(f'.globl f{i}\nf{i}: ret\n' for i in range(1024))
                   + '.data\n.byte 1\n.bss\n.space 7\n.section .note.GNU-stack,"",@progbits\n')
    eh = obj('eh', '.globl _start\n_start: ret\n' + ''.join(
             f'.globl e{i}\ne{i}:\n.cfi_startproc\nret\n.cfi_endproc\n' for i in range(1024)))
    many_eh = [obj('ehpart' + str(part), ''.join(
        f'.globl p{part}_{i}\np{part}_{i}:\n.cfi_startproc\nret\n.cfi_endproc\n' for i in range(32))) for part in range(32)]
    retain = root / 'retain.txt'
    retain.write_text('_start\nf1\nf2\n')
    locals_obj = obj('locals', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n' + ''.join(
        f'local{i}:.byte 0\n' for i in range(4096)))
    large_retain = root / 'large-retain.txt'
    large_retain.write_text('_start\n' + ''.join(f'absent{i}\n' for i in range(4096)))
    script = root / 'regions.ld'
    script.write_text('MEMORY { ram (rwx) : ORIGIN = 0x10000, LENGTH = 16M } '
                      'SECTIONS { .text : { *(.text) } > ram .data : { *(.data) } > ram .bss : { *(.bss) } > ram }')
    arm = obj('arm', '.globl _start\n_start: bx lr\n.data\n.word 1\n.bss\n.space 3\n', 'arm-none-eabi')
    aarch = obj('aarch64', '.globl _start\n_start: ret\n.data\n.word 1\n', 'aarch64-none-elf')
    cases = [('ordinary', [ordinary], []), ('partial-symbols', [ordinary], ['-r']),
             ('partial-unwind', [eh], ['-r']), ('partial-unwind-many', many_eh, ['-r']),
             ('partial-retain', [ordinary], ['-r', '--retain-symbols-file=' + str(retain)]),
             ('partial-retain-locals', [locals_obj], ['-r', '--retain-symbols-file=' + str(large_retain)]),
             ('partial-memory', [ordinary], ['-r', '-T', script]),
             ('arm-defaults', [arm], []), ('arm-bare', [arm], ['-m', 'armelf']),
             ('aarch64-bare', [aarch], ['-m', 'aarch64elf'])]
    report = {'cpu': a.cpu, 'counter': 'instructions:u', 'pairs': a.samples,
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'environment': {'BALD_CACHE': 'off', 'workers': 1, 'filesystem': 'warm'},
              'inputs': {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                         for path in root.iterdir() if path.suffix in ['.o', '.s', '.ld', '.txt']},
              'artifacts': {k: {'path': str(v), 'sha256': hashlib.sha256(v.read_bytes()).hexdigest()}
                            for k, v in arms.items()}, 'rows': []}
    for flavor in ['ld', 'ld.lld']:
        for case, objects, flags in cases:
            # A GNU MEMORY partial link accounts regions; LLD deliberately ignores them.
            counts = {k: [] for k in arms}
            facts = {}
            for pair in range(a.samples):
                order = list(arms)
                rng.shuffle(order)
                for arm_name in order:
                    alias = root / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(arms[arm_name])
                    output = root / f'{flavor}-{case}-{arm_name}.out'
                    command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                    # Warm filesystem and process paths before the first measured pair.
                    if pair == 0:
                        run(command)
                    log = root / f'{flavor}-{case}-{pair}-{arm_name}.perf'
                    run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                    count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                    counts[arm_name].append(count)
                    parsed = Elf(output)
                    facts[arm_name] = {'machine': int.from_bytes(parsed.data[18:20], 'little'),
                                       'sections': len(parsed.sections), 'text_size': parsed.sections['.text'][5]}
                    if case == 'ordinary':
                        child = subprocess.run([str(output)], capture_output=True, timeout=20)
                        assert child.returncode == 42
                    if arm_name == 'candidate' and case == 'partial-retain':
                        assert set(parsed.symbols()) == {'_start', 'f1', 'f2'}
                    if arm_name == 'candidate' and case == 'partial-retain-locals':
                        assert set(parsed.symbols()) == {'_start'}
                    if arm_name == 'candidate' and case == 'arm-bare' and flavor == 'ld':
                        assert parsed.sections['.text'][3] == 0x8000
            change = (statistics.median(counts['candidate']) / statistics.median(counts['baseline']) - 1) * 100
            row = {'case': case, 'flavor': flavor, 'samples': counts, 'facts': facts,
                   'percent_change': change, 'pass': change < 1}
            report['rows'].append(row)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(flavor, case, f'{change:+.6f}%', flush=True)


if __name__ == '__main__':
    main()
