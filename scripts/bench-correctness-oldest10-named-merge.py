#!/usr/bin/env python3
"""Matched live named-merge pools with unrelated global-relocation growth (F759)."""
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
from correctness_elf_support import Elf


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=28)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--oracle-only', action='store_true')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    assert not root.exists(), 'preserve previous evidence'
    root.mkdir(parents=True)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=120)
        assert result.returncode == 0, (list(map(str, command)), result.stderr.decode(errors='replace'))
        return result

    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'counter': 'instructions:u', 'cpu': args.cpu,
              'pairs': 0 if args.oracle_only else args.samples,
              'harness_sha256': digest(Path(__file__)), 'rows': [],
              'artifacts': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()}}
    rng = random.Random(759)
    for count in [64, 4096]:
        work = root / str(count)
        work.mkdir()
        source = work / 'globals.s'
        source.write_text('.section .data.globals,"aw",@progbits\n' + ''.join(
            f'.globl g{i}\n.type g{i},@object\ng{i}:.quad {i+1}\n.size g{i},8\n' for i in range(count))
            + '.section .note.GNU-stack,"",@progbits\n')
        entry = work / 'entry.s'
        entry.write_text('.text\n.globl _start\n_start:\nlea refs(%rip),%rsi\n'
            + f'mov ${count},%ecx\nxor %edi,%edi\n1: lodsq\nadd (%rax),%rdi\nloop 1b\n'
            + 'movzbl pool0+5(%rip),%eax\nadd %rax,%rdi\nmovzbl pool1+5(%rip),%eax\nadd %rax,%rdi\n'
            + 'push %rdi\nmov $1,%eax\nmov $1,%edi\nmov %rsp,%rsi\nmov $8,%edx\nsyscall\n'
            + 'mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .data.refs,"aw",@progbits\n'
            + '.globl refs\nrefs:\n' + ''.join(f'.quad g{i}\n' for i in range(count))
            + '.section .rodata.named,"aMS",@progbits,1\n.globl pool0,pool1\n'
            + 'pool0:.asciz "LIVE-A"\npool1:.asciz "LIVE-B"\n.section .note.GNU-stack,"",@progbits\n')
        objects = [entry.with_suffix('.o'), source.with_suffix('.o')]
        for assembly, obj in zip([entry, source], objects):
            run(['clang', '-c', assembly, '-o', obj])
        input_relocs = run(['readelf', '-rW', objects[0]]).stdout
        assert input_relocs.count(b'R_X86_64_64') == count
        flags = ['--gc-sections', '-e', '_start']

        def facts(path):
            image = Elf(path)
            symbols = image.symbols()
            checksum = int.from_bytes(run([path]).stdout, 'little')
            assert checksum == count * (count + 1) // 2 + 65 + 66
            values = [symbols[f'g{i}'] for i in range(count)]
            assert all(value[1:4] == (8, 1, 1) and value[4] != 0 for value in values)
            addresses = struct.unpack('<' + 'Q' * count, image.bytes_at(symbols['refs'][0], count * 8))
            assert list(addresses) == [value[0] for value in values]
            assert [int.from_bytes(image.bytes_at(value[0], 8), 'little') for value in values] == list(range(1, count + 1))
            pools = [image.bytes_at(symbols[f'pool{i}'][0], 7).decode() for i in range(2)]
            assert pools == ['LIVE-A\0', 'LIVE-B\0']
            assert image.sections['.rodata'][5] == 14
            return {'runtime_checksum_u64': checksum, 'unrelated_global_references': len(addresses),
                    'defined_global_variables': len(values), 'live_named_fragments': pools,
                    'merge_output_bytes': image.sections['.rodata'][5]}

        oracle = work / 'oracle'
        run(['/usr/bin/ld', *flags, *objects, '-o', oracle])
        expected = facts(oracle)
        samples, observed, commands = {arm: [] for arm in binaries}, {}, {}
        rounds = 1 if args.oracle_only else args.samples
        first = [0, 1] * (rounds // 2) + ([rng.randrange(2)] if rounds % 2 else [])
        rng.shuffle(first)
        for pair, reverse in enumerate(first):
            for arm in (['candidate', 'baseline'] if reverse else ['baseline', 'candidate']):
                alias = work / 'ld'
                alias.unlink(missing_ok=True)
                alias.symlink_to(binaries[arm])
                output = work / ('image-' + arm)
                command = [alias, '--no-fork', '--threads=1', *flags, *objects, '-o', output]
                commands[arm] = list(map(str, command))
                if args.oracle_only:
                    run(command)
                else:
                    if pair == 0:
                        run(command)
                    log = work / f'{pair}-{arm}.perf'
                    run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                    value = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                    assert value > 0
                    samples[arm].append(value)
                observed[arm] = facts(output)
                assert observed[arm] == expected, (arm, count, observed[arm], expected)
        change = None if args.oracle_only else (statistics.median(samples['candidate']) / statistics.median(samples['baseline']) - 1) * 100
        passed = change is None or sorted(samples['candidate'])[args.samples // 2] * 100 < sorted(samples['baseline'])[args.samples // 2] * 101
        report['rows'].append({'case': f'named-merge-unrelated-global-relocs-{count}', 'flavor': 'ld',
            'samples': samples, 'percent_change': change, 'pass': passed, 'reference_facts': expected,
            'arm_facts': observed, 'baseline_matches_oracle': True, 'commands': commands,
            'pair_first_arms': ['candidate' if arm else 'baseline' for arm in first]})
        print(count, change, 'PASS' if passed else 'FAIL', flush=True)
    for arm, path in binaries.items():
        assert digest(path) == report['artifacts'][arm]['sha256']
    report['status'] = 'passed' if all(row['pass'] for row in report['rows']) else 'failed'
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
