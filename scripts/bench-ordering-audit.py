#!/usr/bin/env python3
"""Strict Callgrind controls for ELF explicit/profile ordering precedence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import statistics
import subprocess


_support = runpy.run_path(str(Path(__file__).with_name('bench-current-audit.py')))
digest = _support['digest']
allocated_sections = _support['allocated_sections']
source_digest = _support['source_digest']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    for arm in ('baseline', 'candidate'):
        parser.add_argument(f'--{arm}-revision', required=True)
        parser.add_argument(f'--{arm}-source', type=Path)
        parser.add_argument(f'--{arm}-original', type=Path)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--profile-label', default='release, default features (shipping ThinLTO, codegen-units=1)')
    parser.add_argument('--case', action='append', help='Select controls; profile-only is an additional diagnostic lane')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    vg_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if vg_lib.is_dir():
        env['VALGRIND_LIB'] = str(vg_lib)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=300)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    reference = args.reference
    if reference is None:
        sysroot = Path(run(['rustc', '--print', 'sysroot']).stdout.decode().strip())
        host = next(line.removeprefix('host: ') for line in
                    run(['rustc', '-vV']).stdout.decode().splitlines() if line.startswith('host: '))
        reference = sysroot / 'lib' / 'rustlib' / host / 'bin' / 'rust-lld'
    reference = reference.resolve()
    reference_dir = root / 'reference'
    reference_dir.mkdir(exist_ok=True)
    reference_driver = reference_dir / 'ld.lld'
    reference_driver.unlink(missing_ok=True)
    reference_driver.symlink_to(reference)
    reference_version = run([reference_driver, '--version']).stdout.decode().strip()
    if not re.search(r'LLD (?:2[3-9]|[3-9]\d)\.', reference_version):
        raise RuntimeError(f'expected pinned LLD 23 or newer, got {reference_version}')

    source = root / 'profile.s'
    text = ['.text\n.globl _start\n.type _start,@function\n_start: ret\n']
    for index in range(1280):
        text.append(f'.section .text.f{index},"ax",@progbits\n.globl f{index}\n'
                    f'.type f{index},@function\nf{index}: mov ${index},%eax; ret\n')
    for group in range(256):
        base = group * 5
        for caller, callee, weight in [(3, 1, 100000), (4, 2, 100000),
                                        (4, 3, 100000), (0, 4, 50001)]:
            text.append(f'.cg_profile f{base + caller}, f{base + callee}, {weight + group}\n')
    source.write_text(''.join(text))
    obj = source.with_suffix('.o')
    run(['clang', '-target', 'x86_64-linux-gnu', '-c', source, '-o', obj])
    symbols = root / 'symbols.txt'
    symbols.write_text(''.join(f'f{group * 5 + 1}\n' for group in range(256)))
    edges = root / 'edges.txt'
    edges.write_text(''.join(f'f{group * 5 + caller} f{group * 5 + callee} {weight + group}\n'
                            for group in range(256)
                            for caller, callee, weight in [(3, 1, 100), (4, 2, 100), (0, 4, 30)]))
    available = {'symbol-prefix-profile': [f'--symbol-ordering-file={symbols}'],
                 'graph-file-replacement': [f'--call-graph-ordering-file={edges}'],
                 'profile-only': []}
    selected = args.case or ['symbol-prefix-profile', 'graph-file-replacement']
    unknown = set(selected) - available.keys()
    if unknown:
        parser.error(f'unknown controls: {sorted(unknown)}')
    cases = {case: available[case] for case in selected}
    binaries = {arm: getattr(args, arm).resolve() for arm in ('baseline', 'candidate')}
    report = {
        'source_baseline': args.baseline_revision, 'source_candidate': args.candidate_revision,
        'profile': args.profile_label,
        'pairs': 3, 'instruction_budget_percent_strict': 1, 'threads': 1,
        'cache': 'disabled', 'fork': False, 'cases': {},
        'binaries': {arm: digest(binary) for arm, binary in binaries.items()},
        'fixtures': {path.name: digest(path) for path in (source, obj, symbols, edges)},
        'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
        'reference': {'version': reference_version, 'sha256': digest(reference)},
        'source_trees': {}, 'stripped_debug_provenance': {},
    }
    same_binary = report['binaries']['baseline'] == report['binaries']['candidate']
    report['same_binary_calibration'] = same_binary
    for arm in binaries:
        tree = getattr(args, f'{arm}_source')
        if tree:
            report['source_trees'][arm] = source_digest(tree.resolve())
        original = getattr(args, f'{arm}_original')
        if original:
            sections = allocated_sections(original)
            if sections != allocated_sections(binaries[arm]):
                raise RuntimeError(f'{arm}: stripping changed allocated sections')
            report['stripped_debug_provenance'][arm] = {
                'original_sha256': digest(original), 'measured_sha256': digest(binaries[arm]),
                'allocated_sections_unchanged': True,
                'allocated_sections_sha256': hashlib.sha256(
                    json.dumps(sections, sort_keys=True).encode()).hexdigest(),
            }

    def semantics(image):
        nm = run(['llvm-nm', '-n', '--defined-only', image]).stdout.decode()
        order = [fields[2] for line in nm.splitlines()
                 if len(fields := line.split()) == 3 and fields[1] == 'T']
        return {'function_count': len(order), 'first_20': order[:20],
                'function_order_sha256': hashlib.sha256(json.dumps(order).encode()).hexdigest(),
                'text_sha256': allocated_sections(image)['.text'][-1]}

    for case, options in cases.items():
        expected = root / f'{case}-reference'
        run([reference_driver, obj, *options, '-o', expected])
        oracle = semantics(expected)
        if oracle['function_count'] != 1281:
            raise RuntimeError(f'{case}: incomplete reference fixture')
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        behavior = {arm: [] for arm in binaries}
        commands = []
        for pair in range(3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                driver = root / 'ld.lld'
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                image = root / 'image'
                profile = root / f'{case}-{pair}-{arm}.cg'
                command = [str(driver), '--no-fork', '--threads=1', str(obj), *options, '-o', str(image)]
                result = run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *command])
                (root / f'{case}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M).group(1))
                if count <= 0:
                    raise RuntimeError(f'nonpositive instruction count: {profile}')
                counts[arm].append(count)
                hashes[arm].append(digest(image))
                behavior[arm].append(semantics(image))
                commands.append({'pair': pair, 'arm': arm, 'argv': command})
        delta = statistics.median((c / b - 1) * 100 for b, c in
                                  zip(counts['baseline'], counts['candidate']))
        stable = all(len(set(values)) == 1 for values in hashes.values())
        matches_reference = all(value == oracle for value in behavior['candidate'])
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        passed = stable and (abs(delta) < 1 if same_binary else delta < 1 and matches_reference)
        passed = passed and (case != 'profile-only' or equal)
        report['cases'][case] = {
            'commands': commands, 'instructions': counts, 'output_sha256': hashes,
            'outputs_equal': equal,
            'outputs_stable_per_arm': stable, 'reference_semantics': oracle,
            'semantics': behavior, 'candidate_matches_reference': matches_reference,
            'calibration_only': same_binary, 'paired_median_percent': delta, 'pass': passed,
        }
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'{case}: {delta:+.6f}%; reference={matches_reference}; pass={passed}', flush=True)
    for arm, binary in binaries.items():
        if digest(binary) != report['binaries'][arm]:
            raise RuntimeError(f'{arm}: measured binary changed during qualification')
        tree = getattr(args, f'{arm}_source')
        if tree and source_digest(tree.resolve()) != report['source_trees'][arm]:
            raise RuntimeError(f'{arm}: source changed during qualification')
        original = getattr(args, f'{arm}_original')
        if original and digest(original) != report['stripped_debug_provenance'][arm]['original_sha256']:
            raise RuntimeError(f'{arm}: original binary changed during qualification')
    report['provenance_unchanged_after_measurement'] = True
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit('Performance qualification failed; see report.json')


if __name__ == '__main__':
    main()
