#!/usr/bin/env python3
"""Matched mixed native/IR Mach-O archive controls (parent-process instructions)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--members', type=int, default=32)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    vg = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    vg_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if vg_lib.is_dir():
        env['VALGRIND_LIB'] = str(vg_lib)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def compile(name, text, options=()):
        source = root / f'{name}.c'
        source.write_text(text)
        obj = source.with_suffix('.o')
        run(['clang', '-target', 'x86_64-apple-macos13', '-O2', *options, '-c', source, '-o', obj])
        return obj

    count = args.members
    entry = compile('entry', ''.join(f'int bc{i}(int);\n' for i in range(count)) +
                    'int get(int x) { return ' + ' + '.join(f'bc{i}(x)' for i in range(count)) + '; }\n')
    native = [compile(f'native{i}', f'int native{i}(int x) {{ return x + {i}; }}\n') for i in range(count)]
    native_archive = root / 'libnative.a'
    run(['llvm-ar', 'rcs', native_archive, *native])
    archives = {}
    for mode in ('full', 'thin'):
        members = [compile(f'{mode}{i}', f'int native{i}(int);\n'
                           f'int bc{i}(int x) {{ return native{i}(x) + 2; }}\n', (f'-flto={mode}',))
                   for i in range(count)]
        archive = root / f'lib{mode}.a'
        run(['llvm-ar', 'rcs', archive, *members])
        archives[mode] = archive
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {
        'scope': 'Parent process including provider selection, libLTO metadata and native output; '
                 'LLVM helper subprocess instructions excluded. No wall-time qualification.',
        'pairs': args.pairs, 'members_per_archive': count,
        'binaries': {arm: sha(binary) for arm, binary in binaries.items()},
        'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
        'fixtures': {p.name: sha(p) for p in root.iterdir() if p.suffix in ('.c', '.o', '.a')},
        'cases': {},
    }
    for mode, archive in archives.items():
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        for pair in range(args.pairs):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                folder = root / arm
                folder.mkdir(exist_ok=True)
                driver = folder / 'ld64.lld'
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                image = root / 'image.dylib'
                profile = root / f'{mode}-{pair}-{arm}.cg'
                command = [vg, '--tool=callgrind', '--trace-children=no', f'--callgrind-out-file={profile}',
                           driver, '--no-fork', '--threads=1', '-dylib', '-arch', 'x86_64',
                           '-platform_version', 'macos', '13', '13', '-no_uuid', '-install_name',
                           'audit.dylib', entry, native_archive, archive, '-o', image]
                result = run(command)
                (root / f'{mode}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                counts[arm].append(int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]))
                hashes[arm].append(sha(image))
        delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        report['cases'][mode] = {'instructions': counts, 'output_sha256': hashes,
                                 'outputs_equal': equal, 'paired_median_percent': delta,
                                 'pass': delta < 1 and equal}
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'{mode}: {delta:+.6f}%; outputs equal={equal}', flush=True)
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
