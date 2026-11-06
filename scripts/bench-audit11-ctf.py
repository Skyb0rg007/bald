#!/usr/bin/env python3
"""Matched native CTF link controls: shared, conflicting-pointer and enum graphs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--profile-label', default='release default features Rust1.99.0 ThinLTO codegen-units1',
                        help='Describe the matched build profile recorded in the report')
    parser.add_argument('--calibrate', action='store_true')
    parser.add_argument('--verify-only', action='store_true')
    parser.add_argument('--reuse-fixtures', action='store_true',
                        help='Reuse compiled fixture bytes across calibrated A/B runs')
    parser.add_argument('--pointer-first', action='store_true',
                        help='Measure the two pointer regressions before the other unchanged controls')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    environment['VALGRIND_LIB'] = '/workspace/tooling/valgrind/usr/libexec/valgrind'
    if environment.get('LD_PRELOAD'):
        raise RuntimeError('Run measurements natively, outside the cross/reference wrapper')
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                                capture_output=True, timeout=180)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    cases = {}
    fixture_paths = []
    for mode, count in [('ordinary', 128), ('shared', 128), ('pointer', 4), ('pointer', 128), ('enum', 128)]:
        name = f'{mode}-{count}'
        objects = []
        for unit in ['first', 'second']:
            if mode == 'pointer':
                scalar = 'int' if unit == 'first' else 'long'
                text = f'struct node {{ {scalar} value; struct node *next; }};\n'
                text += ''.join(f'struct head{i} {{ struct node *first; }}; struct head{i} {unit}{i};\n'
                                for i in range(count))
            elif mode == 'enum':
                value = 0 if unit == 'first' else 7
                text = ''.join(f'enum {unit}{i} {{ SHARED{i} = {value}, {unit}_END{i} }}; '
                               f'enum {unit}{i} {unit}_value{i};\n' for i in range(count))
            else:
                text = ''.join(f'struct item{i} {{ int value; long stamp; }}; struct item{i} {unit}{i};\n'
                               for i in range(count))
            source = root / f'{name}-{unit}.c'
            if args.reuse_fixtures:
                if not source.is_file() or source.read_text() != text:
                    raise RuntimeError(f'Reused fixture source differs: {source}')
            else:
                source.write_text(text)
            obj = source.with_suffix('.o')
            fixture_paths.extend([source, obj])
            flags = [] if mode == 'ordinary' else ['-gctf']
            if args.reuse_fixtures:
                if not obj.is_file():
                    raise RuntimeError(f'Missing reused fixture object: {obj}')
            else:
                run(['gcc', '-O2', '-frandom-seed=audit10-ctf', '-fno-asynchronous-unwind-tables',
                     *flags, '-c', source.name, '-o', obj.name])
            objects.append(obj.name)
        cases[name] = (mode, objects)
    if args.pointer_first:
        cases = dict(sorted(cases.items(), key=lambda item: item[1][0] != 'pointer'))
    binaries = {'baseline': args.baseline.resolve(),
                'candidate': args.baseline.resolve() if args.calibrate else args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        directory = root / arm
        directory.mkdir(exist_ok=True)
        driver = directory / 'ld'
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        drivers[arm] = driver
    fixtures = {p.name: digest(p) for p in fixture_paths}
    report = {'profile': args.profile_label,
              'scope': 'Parent linker Callgrind instructions; one worker, cache off, no fork; three alternating pairs',
              'cpu': cpu, 'calibration': args.calibrate, 'case_order': list(cases),
              'reuse_fixtures': args.reuse_fixtures,
              'runner_sha256': digest(__file__),
              'binary_sha256': {arm: digest(binary) for arm, binary in binaries.items()},
              'fixture_sha256': fixtures, 'compiler': run(['gcc', '--version']).stdout.decode().splitlines()[0],
              'cases': {}}
    for name, (mode, objects) in cases.items():
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        semantics = {}
        for pair in range(1 if args.verify_only else 3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                image = root / f'{name}-{arm}.o'
                command = [drivers[arm], '--no-fork', '--threads=1', '-r', *objects, '-o', image]
                profile = root / f'{name}-{pair}-{arm}.cg'
                actual = command if args.verify_only else [
                    '/workspace/tooling/valgrind/usr/bin/valgrind', '--tool=callgrind', '--trace-children=no',
                    f'--callgrind-out-file={profile}', *command]
                result = run(actual)
                (root / f'{name}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                if not args.verify_only:
                    count_value = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
                    assert count_value > 0
                    counts[arm].append(count_value)
                hashes[arm].append(digest(image))
                if mode != 'ordinary':
                    decoded = run(['objdump', '--ctf=.ctf', image]).stdout.decode()
                    (root / f'{name}-{arm}-ctf.txt').write_text(decoded)
                    parent = decoded.split('CTF archive member:')[0]
                    semantics[arm] = ('(kind 6) struct head0 (size' in parent if mode == 'pointer'
                                      else '(kind 8) enum first0 (size' in parent if mode == 'enum'
                                      else '(kind 6) struct item0 (size' in parent)
        delta = None if args.verify_only else statistics.median(
            100 * (b / a - 1) for a, b in zip(counts['baseline'], counts['candidate']))
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        stable = all(len(set(values)) == 1 for values in hashes.values())
        semantic_pass = mode == 'ordinary' or all(semantics.values())
        output_pass = equal
        passed = (delta is None or (abs(delta) if args.calibrate else delta) < 1) and semantic_pass and output_pass
        report['cases'][name] = {'arguments': ['-r', *objects], 'instructions': counts,
                                 'paired_median_percent': delta, 'output_sha256': hashes,
                                 'outputs_equal': equal, 'outputs_stable_per_arm': stable,
                                 'output_change_expected': False,
                                 'shared_parent_semantics': semantics, 'semantic_pass': semantic_pass,
                                 'output_check_pass': output_pass, 'passed': passed}
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(name, delta, passed, flush=True)
    report['runner_sha256_after'] = digest(__file__)
    report['runner_unchanged'] = report['runner_sha256'] == report['runner_sha256_after']
    report['binary_sha256_after'] = {arm: digest(binary) for arm, binary in binaries.items()}
    report['fixture_sha256_after'] = {p.name: digest(p) for p in fixture_paths}
    report['immutable_inputs'] = (report['binary_sha256'] == report['binary_sha256_after']
                                  and fixtures == report['fixture_sha256_after'])
    report['passed'] = report['immutable_inputs'] and report['runner_unchanged'] and all(case['passed'] for case in report['cases'].values())
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
