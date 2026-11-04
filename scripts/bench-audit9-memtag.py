#!/usr/bin/env python3
"""Matched AArch64 ordinary and MTE-global linking controls, no workload padding."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--calibrate', action='store_true')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    environment['VALGRIND_LIB'] = '/workspace/tooling/valgrind/usr/libexec/valgrind'
    if environment.get('LD_PRELOAD'):
        raise RuntimeError('Run performance outside the rootless functional runner')
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment, capture_output=True, timeout=180)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    cases = {}
    for mode in ['ordinary', 'tagged']:
        for count in [4, 256]:
            name = f'{mode}-{count}'
            source = root / f'{name}.c'
            # One real global and accessor per translation-unit entity. Tagged
            # and ordinary objects have the same source and optimization level.
            source.write_text(''.join(f'static int g{i}[16] = {{{i + 1}}};\n'
                                      f'int *get{i}(void) {{ return g{i}; }}\n' for i in range(count)))
            obj = source.with_suffix('.o')
            flags = ['-march=armv8.5a+memtag', '-fsanitize=memtag-globals'] if mode == 'tagged' else []
            run(['clang', '--target=aarch64-linux-android34', '-fPIC', '-O2', *flags, '-c', source, '-o', obj])
            cases[name] = ['-shared', '-z', 'memtag-mode=sync', '-z', 'memtag-heap', obj]
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        directory = root / arm
        directory.mkdir(exist_ok=True)
        driver = directory / 'ld.lld'
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        drivers[arm] = driver
    report = {'scope': 'Matched parent-process Callgrind instructions; three alternating pairs; '
                       'default allocator controls, one worker, cache disabled, no fork. '
                       'Tagged output changes are required MTE descriptors/GOT slots. '
                       'No wall-time or MTE hardware runtime claim.',
              'calibration': args.calibrate, 'cpu': cpu,
              'binaries': {arm: digest(binary) for arm, binary in binaries.items()},
              'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
              'runner_sha256': digest(Path(__file__)),
              'fixtures': {p.name: digest(p) for p in root.iterdir() if p.suffix in ['.c', '.o']}, 'cases': {}}
    for name, options in cases.items():
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        descriptors = {}
        for pair in range(1 if args.verify_only else 3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                image = root / f'{arm}.so'
                profile = root / f'{name}-{pair}-{arm}.cg'
                command = [drivers[arm], '--no-fork', '--threads=1', *options, '-o', image]
                if not args.verify_only:
                    command = ['/workspace/tooling/valgrind/usr/bin/valgrind', '--tool=callgrind',
                               '--trace-children=no', f'--callgrind-out-file={profile}', *command]
                result = run(command)
                (root / f'{name}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                if not args.verify_only:
                    count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
                    if count <= 0:
                        raise RuntimeError('Nonpositive Callgrind count')
                    counts[arm].append(count)
                hashes[arm].append(digest(image))
                decoded = run(['llvm-readelf', '--memtag', image]).stdout.decode()
                descriptors[arm] = len(re.findall(r'^\s+0x[0-9a-fA-F]+:', decoded, re.M))
                (root / f'{name}-{arm}-memtag.txt').write_text(decoded)
        delta = None if args.verify_only else 100 * statistics.median(
            b / a - 1 for a, b in zip(counts['baseline'], counts['candidate']))
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        expected_descriptors = int(name.split('-')[1]) if name.startswith('tagged') else 0
        semantics = args.calibrate or descriptors['candidate'] == expected_descriptors
        passed = semantics and (delta is None or delta < 1) and (equal or name.startswith('tagged') and not args.calibrate)
        report['cases'][name] = dict(instructions=counts, output_sha256=hashes,
                                   outputs_equal=equal, decoded_descriptor_counts=descriptors,
                                   expected_candidate_descriptors=expected_descriptors,
                                   semantic_pass=semantics, paired_median_percent=delta, passed=passed)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(name, delta, f'descriptors={descriptors}', f'passed={passed}', flush=True)
    if not all(case['passed'] for case in report['cases'].values()):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
