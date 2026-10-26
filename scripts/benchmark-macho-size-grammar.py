#!/usr/bin/env python3
"""Short paired whole-link instruction controls for the F55-R5 parser repair."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--valgrind', default='valgrind')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, BALD_CACHE='off')

    def run(command):
        return subprocess.run(list(map(str, command)), cwd=root, env=env,
                              check=True, capture_output=True, timeout=90)

    binaries = {}
    report = {'binary_sha256': {}, 'cases': []}
    for arm in ['baseline', 'candidate']:
        src = getattr(args, arm).resolve()
        folder = root / arm
        folder.mkdir()
        dest = folder / 'ld64.lld'
        shutil.copy2(src, dest)
        binaries[arm] = dest
        report['binary_sha256'][arm] = hashlib.sha256(src.read_bytes()).hexdigest()
    source = root / 'input.s'
    source.write_text('.text\n' + ''.join(f'.globl _f{i}\n_f{i}: ret\n' for i in range(1000)))
    run(['clang', '--target=arm64-apple-macos11', '-c', source, '-o', 'input.o'])
    for label, flags in [('ordinary', []), ('size-options', ['-headerpad', '0X20',
                                '-sectalign', '__TEXT', '__text', '0x10'])]:
        row = {'case': label, 'instructions': {}, 'output_sha256': {}}
        for arm in binaries:
            row['instructions'][arm] = []
        for pair in range(3):
            for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                counts = root / f'{label}-{pair}-{arm}.callgrind'
                command = [args.valgrind, '--tool=callgrind', '--quiet',
                    '--callgrind-out-file='+str(counts), binaries[arm], '--no-fork',
                    '--threads=1', '-arch', 'arm64', '-dylib', '-platform_version',
                    'macos', '11', '11', '-no_uuid', '-install_name', '/sizes',
                    *flags, 'input.o', '-o', 'out']
                run(command)
                digest = hashlib.sha256((root/'out').read_bytes()).hexdigest()
                row['output_sha256'][arm] = digest
                total = next(int(line.split()[1]) for line in counts.read_text().splitlines()
                             if line.startswith('summary:'))
                row['instructions'][arm].append(total)
        assert len(set(row['output_sha256'].values())) == 1, row
        row['candidate_over_baseline'] = (sum(row['instructions']['candidate']) /
                                          sum(row['instructions']['baseline']))
        report['cases'].append(row)
        print(label, row['candidate_over_baseline'], flush=True)
    (root / 'summary.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
