#!/usr/bin/env python3
"""Strict unchanged-output Callgrind controls for COPY, ARM TLS and RISC-V IFUNC."""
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


# Share provenance parsing with the common audit controls.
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
    parser.add_argument('--case', action='append')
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

    def obj(name, source, target, suffix='s', options=()):
        path = root / f'{name}.{suffix}'
        path.write_text(source)
        output = path.with_suffix('.o')
        run(['clang', '-target', target, *options, '-c', path, '-o', output])
        return str(output)

    binaries = {arm: getattr(args, arm).resolve() for arm in ('baseline', 'candidate')}
    provider = obj('provider', '.data\n' + ''.join(
        f'.globl obj{i}\n.type obj{i},@object\n.size obj{i},8\nobj{i}: .quad {i}\n'
        for i in range(2000)), 'x86_64-linux-gnu')
    library = root / 'libobjects.so'
    run([binaries['baseline'], '--no-fork', '--threads=1', '-shared', provider, '-o', library])
    caller = obj('copies', '.text\n.globl _start\n_start:\n' + ''.join(
        f'mov obj{i}(%rip), %rax\n' for i in range(2000)) + 'ret\n.data\n' + ''.join(
        f'.quad obj{i}\n' * 4 for i in range(2000)), 'x86_64-linux-gnu')
    tls = obj('arm-tls', ''.join(
        f'__thread int tls{i} = {i}; int *get{i}(void) {{ return &tls{i}; }}\n'
        for i in range(500)), 'armv7a-linux-gnueabihf', 'c', ('-O1', '-fPIC'))
    ifunc = obj('riscv-ifunc', '.option norelax\n.text\n' + ''.join(
        f'impl{i}: ret\nres{i}: lla a0, impl{i}\nret\n.globl f{i}\n'
        f'.type f{i},%gnu_indirect_function\n.set f{i},res{i}\n'
        f'.globl use{i}\nuse{i}: lla a0, f{i}\ncall f{i}\nret\n'
        for i in range(200)), 'riscv64-linux-gnu')
    cases = {
        'gnu-copies': ['-no-pie', caller, str(library)],
        'gnu-copies-pie': ['-pie', caller, str(library)],
        'arm-tls-shared': ['-shared', tls],
        'riscv-ifunc-default': ['-shared', ifunc],
    }
    if args.case:
        unknown = set(args.case) - cases.keys()
        if unknown:
            raise ValueError(f'unknown controls: {sorted(unknown)}')
        cases = {key: value for key, value in cases.items() if key in args.case}
    report = {
        'source_baseline': args.baseline_revision, 'source_candidate': args.candidate_revision,
        'profile': 'release, default features (shipping ThinLTO, codegen-units=1)',
        'pairs': 3, 'instruction_budget_percent_strict': 1, 'threads': 1,
        'cache': 'disabled', 'fork': False, 'cases': {},
        'binaries': {arm: digest(binary) for arm, binary in binaries.items()},
        'fixtures': {path.name: digest(path) for path in root.iterdir()
                     if path.suffix in ('.s', '.c', '.o', '.so')},
        'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
        'source_trees': {}, 'stripped_debug_provenance': {},
    }
    same_binary = report['binaries']['baseline'] == report['binaries']['candidate']
    report['same_binary_calibration'] = same_binary
    for arm in binaries:
        source = getattr(args, f'{arm}_source')
        if source:
            report['source_trees'][arm] = source_digest(source.resolve())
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
    for case, options in cases.items():
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        commands = []
        for pair in range(3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                # The same driver and output path exclude argv/path length noise.
                driver = root / 'bald'
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                output = root / 'image'
                profile = root / f'{case}-{pair}-{arm}.cg'
                command = [str(driver), '--no-fork', '--threads=1', *options, '-o', str(output)]
                result = run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *command])
                (root / f'{case}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M).group(1))
                if count <= 0:
                    raise RuntimeError(f'nonpositive instruction count: {profile}')
                counts[arm].append(count)
                hashes[arm].append(digest(output))
                commands.append({'pair': pair, 'arm': arm, 'argv': command})
        delta = statistics.median((c / b - 1) * 100 for b, c in
                                  zip(counts['baseline'], counts['candidate']))
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        passed = equal and (abs(delta) < 1 if same_binary else delta < 1)
        report['cases'][case] = {
            'commands': commands, 'instructions': counts, 'output_sha256': hashes,
            'outputs_equal': equal, 'paired_median_percent': delta, 'pass': passed,
        }
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'{case}: {delta:+.6f}%; outputs_equal={equal}; pass={passed}', flush=True)
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit('Performance qualification failed; see report.json')


if __name__ == '__main__':
    main()
