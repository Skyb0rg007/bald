#!/usr/bin/env python3
"""F735 ordinary and marker-heavy equivalent GC instruction controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
from bench_env import cold_link_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=30)
    parser.add_argument('--runs', type=int, default=15)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    arms = {arm: getattr(args, arm).resolve() for arm in ['baseline', 'candidate']}
    env = cold_link_environment()
    rng, rows, summary = random.Random(735), [], {}
    with tempfile.TemporaryDirectory(prefix='bald-marker-gc-perf-', dir='/dev/shm') as directory:
        root = Path(directory)
        loader = next(Path('/lib64').glob('ld-linux-x86-64.so.*'))
        def checked(command):
            result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
            assert result.returncode == 0, (command, result.stderr)
            return result
        def obj(name, source):
            path = root / (name + '.s')
            path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
            checked(['as', path, '-o', path.with_suffix('.o')])
            return path.with_suffix('.o')
        for flavor in ['ld', 'ld.lld']:
            cases = [('ordinary', 0)] + [(kind, count) for kind in ['strong', 'weak', 'definition-live']
                                          for count in [1, 128]]
            for kind, count in cases:
                label = f'{flavor}-{kind}-{count}'
                live = kind == 'definition-live' or flavor == 'ld.lld'
                main = '.text\n.globl _start\n_start:\n'
                main += ''.join(f'lea own{i}(%rip),%rax\n' for i in range(count)) if live else ''
                main += 'call foo\nmov %eax,%edi\nmov $60,%eax\nsyscall\n'
                main += ''.join(f'.section wsec{i},"aw"\nown{i}:.long 6\n' for i in range(count))
                library = '.text\n.globl foo\n.type foo,@function\nfoo:mov $42,%eax\nret\n'
                for i in range(count):
                    if kind == 'definition-live':
                        library += (f'.section wsec{i},"aw"\n.globl __start_wsec{i}\n'
                                    f'__start_wsec{i}:.long 5\n')
                    else:
                        library += (('.weak ' if kind == 'weak' else '.globl ') + f'__start_wsec{i}\n'
                                    f'.data\n.quad __start_wsec{i}\n')
                main_obj, library_obj = obj(label + '-main', main), obj(label + '-library', library)
                lib = root / (label + '.so')
                checked(['ld', '-shared', library_obj, '-soname', lib.name, '-o', lib])
                outputs = {}
                for pair in range(args.runs):
                    order = list(arms)
                    rng.shuffle(order)
                    for arm in order:
                        alias = root / flavor
                        alias.unlink(missing_ok=True)
                        alias.symlink_to(arms[arm])
                        output, counters = root / 'image', root / 'counters'
                        checked(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counters, '--',
                                 alias, '--no-fork', '--threads=1', '--strip-all', '--gc-sections',
                                 '-z', 'nostart-stop-gc', '--dynamic-linker=' + str(loader),
                                 '-rpath', root, main_obj, lib, '-o', output])
                        assert subprocess.run([output], env=env, capture_output=True).returncode == 42
                        data = output.read_bytes()
                        digest = hashlib.sha256(data).hexdigest()
                        assert arm not in outputs or outputs[arm] == digest
                        outputs[arm] = digest
                        instructions = sum(int(line.split(',')[0]) for line in counters.read_text().splitlines()
                                           if ',instructions:u,' in line)
                        assert instructions > 0
                        rows.append({'cell': label, 'arm': arm, 'pair': pair, 'instructions': instructions})
                assert outputs['baseline'] == outputs['candidate'], (label, outputs)
                medians = {arm: statistics.median(row['instructions'] for row in rows
                           if row['cell'] == label and row['arm'] == arm) for arm in arms}
                summary[label] = {**medians, 'change_percent':
                                  (medians['candidate'] / medians['baseline'] - 1) * 100,
                                  'byte_identical': True, 'runtime': 42}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({'cpu': args.cpu, 'runs': args.runs, 'counter': 'instructions:u',
        'binary_sha256': {arm: hashlib.sha256(path.read_bytes()).hexdigest() for arm, path in arms.items()},
        'rows': rows, 'summary': summary}, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
