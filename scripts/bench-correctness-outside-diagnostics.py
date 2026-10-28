#!/usr/bin/env python3
"""Matched F1043 ordinary and enabled-diagnostic instruction controls."""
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
    parser.add_argument('--cpu', type=int, default=31)
    parser.add_argument('--runs', type=int, default=15)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    arms = {name: getattr(args, name).resolve() for name in ['baseline', 'candidate']}
    env = cold_link_environment()
    rng = random.Random(1043)
    rows = []
    summary = {}
    with tempfile.TemporaryDirectory(prefix='bald-diagnostic-perf-') as directory:
        root = Path(directory)
        (root / 'ld').symlink_to(arms['baseline'])
        loader = next(Path('/lib64').glob('ld-linux-x86-64.so.*'))
        def checked(command):
            result = subprocess.run(list(map(str, command)), capture_output=True, env=env)
            assert result.returncode == 0, result.stderr
            return result
        def obj(name, source):
            source_path = root / (name + '.s'); source_path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
            output = source_path.with_suffix('.o'); checked(['as', source_path, '-o', output]); return output
        user = obj('user', '.text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall')
        warning = obj('warning', '.section .gnu.warning.foo,"",@progbits\n.asciz "F1043 measured diagnostic"')
        direct = obj('direct', '.text\n.globl foo\n.type foo,@function\nfoo: mov $42,%eax; ret')
        cells = [('object-warning-existing', [user, direct, warning], [], True)]
        for count in [1, 2048]:
            body = '.text\n.globl foo\n.type foo,@function\nfoo: mov $42,%eax; ret\n'
            body += ''.join('.globl extra%d\n.type extra%d,@function\nextra%d: ret\n' % (i, i, i) for i in range(count - 1))
            for kind in ['plain', 'unused', 'triggered']:
                text = body
                if kind != 'plain':
                    text += '.section .gnu.warning.' + ('foo' if kind == 'triggered' else 'unreferenced') + ',"",@progbits\n.asciz "F1043 measured diagnostic"\n'
                libobj = obj(kind + str(count), text)
                lib = root / (kind + str(count) + '.so')
                checked(['ld', '-shared', libobj, '-soname', lib.name, '-o', lib])
                cells.append((kind + '-' + str(count), [user, lib], ['--dynamic-linker=' + str(loader), '-rpath', str(root)], kind != 'triggered'))
        cells += [(name + '-gc', inputs, [*flags, '--gc-sections'], equivalent) for name, inputs, flags, equivalent in cells]
        for name, inputs, flags, equivalent in cells:
            hashes = {}
            for pair in range(args.runs):
                order = list(arms); rng.shuffle(order)
                for arm in order:
                    image = root / 'output'; counters = root / 'counters'
                    command = ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counters, '--', arms[arm], '--no-fork', '--threads=1', '--strip-all', *flags, *inputs, '-o', image]
                    result = checked(command)
                    instructions = sum(int(line.split(',')[0]) for line in counters.read_text().splitlines() if ',instructions:u,' in line)
                    assert instructions > 0
                    assert subprocess.run([image], env=env, capture_output=True).returncode == 42
                    diagnostic = b'F1043 measured diagnostic' in result.stderr
                    assert diagnostic == (name.startswith('object-warning-existing') or name.startswith('triggered') and arm == 'candidate'), result.stderr
                    hashes[arm] = hashlib.sha256(image.read_bytes()).hexdigest()
                    rows.append({'cell': name, 'pair': pair, 'arm': arm, 'instructions': instructions, 'diagnostic': diagnostic})
                    image.unlink()
            assert hashes['baseline'] == hashes['candidate'], (name, hashes)
            before = statistics.median(row['instructions'] for row in rows if row['cell'] == name and row['arm'] == 'baseline')
            after = statistics.median(row['instructions'] for row in rows if row['cell'] == name and row['arm'] == 'candidate')
            summary[name] = {'baseline_median': before, 'candidate_median': after, 'change_percent': 100 * (after / before - 1), 'equivalent_diagnostics': equivalent, 'byte_identical': True, 'executes': 42}
    report = {'baseline_source': '0d9da5dff', 'cpu': args.cpu, 'runs': args.runs, 'counter': 'instructions:u', 'sha256': {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in arms.items()}, 'summary': summary, 'rows': rows}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
