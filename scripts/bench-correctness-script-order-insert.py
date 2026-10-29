#!/usr/bin/env python3
"""Matched release instruction controls for ordered scripts and INSERT replay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
from correctness_completion_support import elf, elf_symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=3)
    parser.add_argument('--case', action='append', help='Run only the named flavor-case control')
    args = parser.parse_args()
    binaries = [args.baseline.resolve(), args.candidate.resolve()]
    report = {'counter': 'Callgrind Ir', 'profile': 'release/ThinLTO, default features',
              'limit_percent': 1, 'samples': args.samples,
              'sha256': [hashlib.sha256(p.read_bytes()).hexdigest() for p in binaries], 'cases': {}}
    with tempfile.TemporaryDirectory(prefix='bald-script-perf-') as directory:
        root = Path(directory)
        env = dict(os.environ, BALD_CACHE='off')

        def run(command):
            result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                    capture_output=True, timeout=180)
            assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
            return result

        (root / 'entry.s').write_text('.globl _start, b\n_start: ret\n.data\nb: .quad 2\n.section .payload,"aw"\n.long 7\n')
        run(['as', 'entry.s', '-o', 'entry.o'])
        (root / 'aligned.s').write_text('.section .payload,"aw"\n.p2align 8\n.long 7\n')
        run(['as', 'aligned.s', '-o', 'aligned.o'])
        scripts = {
            'assign.ld': 'a = 2;',
            'implicit.ld': 'other = 7;',
            'insert.ld': 'SECTIONS { .extra : { *(.payload) } end = .; } INSERT AFTER .data;',
            'address.ld': 'SECTIONS { .extra 0x410000 : { *(.payload) } } INSERT AFTER .data;',
            'aligned-body.ld': 'SECTIONS { .extra : { *(.payload) . = ALIGN(16); } } INSERT AFTER .data;',
            'large.ld': '\n'.join(f'x{i} = {i};' for i in range(512)),
        }
        for name, text in scripts.items():
            (root / name).write_text(text + '\n')
        cases = {
            'plain': [],
            'numeric': ['--defsym=a=7'],
            'explicit': ['-T', 'assign.ld'],
            'positional': ['implicit.ld'],
            'explicit-positional': ['-T', 'assign.ld', 'implicit.ld'],
            'positional-explicit': ['implicit.ld', '-T', 'assign.ld'],
            'large-explicit': ['-T', 'large.ld'],
            'large-explicit-cli': ['-T', 'large.ld', '--defsym=pick=1'],
            'large-explicit-positional': ['-T', 'large.ld', 'implicit.ld'],
            'aligned-body': ['-T', 'aligned-body.ld', 'aligned.o'],
            'partial': ['-r', '--defsym=a=b+1', '-T', 'assign.ld'],
            'insert': ['-T', 'insert.ld'],
            'addressed-insert': ['-T', 'address.ld'],
        }
        for flavor in ['gnu', 'lld']:
            for name, flags in cases.items():
                if args.case and flavor + '-' + name not in args.case:
                    continue
                options = [*(['-flavor', 'gnu'] if flavor == 'lld' else []), '--no-fork', '--threads=1',
                           *flags, 'entry.o', '-o', 'out']
                counts = [[], []]
                expected = None
                raw = []
                for sample in range(args.samples):
                    for arm in ([0, 1] if sample % 2 == 0 else [1, 0]):
                        counter = root / 'counter'
                        result = run(['valgrind', '--tool=callgrind', '--collect-jumps=no',
                                      '--callgrind-out-file=' + str(counter), binaries[arm], *options])
                        count = int(re.search(r'^summary: (\d+)', counter.read_text(), re.M)[1])
                        counts[arm].append(count)
                        raw.append({'sample': sample, 'arm': arm, 'instructions': count,
                                    'stderr': result.stderr.decode(errors='replace')})
                        parsed = elf(root / 'out')
                        image = {'symbols': {name: (value[0], value[2:]) for name, value in elf_symbols(parsed).items()},
                                 'sections': {name: (tuple(row[i] for i in [1, 2, 3, 5, 8]), data.hex())
                                              for name, (row, data) in parsed['sections'].items()
                                              if name not in ['', '.symtab', '.strtab', '.shstrtab']},
                                 'programs': parsed['programs']}
                        if expected is None:
                            expected = image
                        assert image == expected, (flavor, name)
                before, after = map(statistics.median, counts)
                key = flavor + '-' + name
                report['cases'][key] = {'baseline': counts[0], 'candidate': counts[1],
                                        'change_percent': 100 * (after / before - 1),
                                        'passed': after < before * 1.01, 'runs': raw}
                print(key, f'{100 * (after / before - 1):+.3f}%', flush=True)
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(report, indent=2) + '\n')
    assert all(case['passed'] for case in report['cases'].values()), args.output


if __name__ == '__main__':
    main()
