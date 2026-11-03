#!/usr/bin/env python3
"""Strict Callgrind controls for ELF audit repairs and cross-target output semantics."""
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
cross_check = runpy.run_path(str(Path(__file__).with_name('bench-elf-cross-checks.py')))['check']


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
    parser.add_argument('--preflight-only', action='store_true',
                        help='Compile and link fixtures without measuring; not a performance qualification')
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
    cross_wrapper = Path('/workspace/tooling/bald-cross-run')
    cross_prefix = [str(cross_wrapper)] if cross_wrapper.is_file() else []
    twins = []
    need_twins = not args.case or 'riscv-comdat-debug' in args.case
    for unit in (('first', 'second') if need_twins else ()):
        source = root / f'riscv-twins-{unit}.cpp'
        source.write_text('void release(void *);\n' + ''.join(
            f'struct Holder{i} {{ void *p; Holder{i}(void *q):p(q){{}} '
            f'virtual ~Holder{i}(){{ release(p); }} }};\n'
            f'Holder{i} *make_{unit}{i}(void *q) {{ return new Holder{i}(q); }}\n'
            for i in range(64)))
        output = source.with_suffix('.o')
        run([*cross_prefix, 'riscv64-linux-gnu-g++',
             '-O2', '-g', '-fPIC', f'-ffile-prefix-map={root}=/bald-audit',
             '-c', source, '-o', output])
        twins.append(str(output))
    canonical = obj('riscv-canonical', '.option norelax\n.text\n' + ''.join(
        f'body{i}: ret\nresolver{i}: lla a0, body{i}\nret\n'
        f'.globl operation{i}\n.type operation{i},%gnu_indirect_function\n.set operation{i},resolver{i}\n'
        f'.globl got_use{i}\n.type got_use{i},@function\ngot_use{i}:\n'
        f'.Lhi{i}: auipc a0,%got_pcrel_hi(operation{i})\nld a0,%pcrel_lo(.Lhi{i})(a0)\nret\n'
        for i in range(200)) + '.data\n' + ''.join(
        f'.globl op_table{i}\nop_table{i}: .quad operation{i}\n' for i in range(200)),
        'riscv64-linux-gnu')
    s390_provider = obj('s390-provider', '.text\n' + ''.join(
        f'.globl ext{i}\n.type ext{i},@function\next{i}: br %r14\n' for i in range(1024)),
        's390x-linux-gnu')
    s390_library = root / 'libs390.so'
    run([binaries['baseline'], '--no-fork', '--threads=1', '-m', 'elf64_s390',
         '-shared', s390_provider, '-o', s390_library])
    s390 = obj('s390-calls', '.text\n' + ''.join(
        f'.globl use_ext{i}\n.type use_ext{i},@function\nuse_ext{i}: brasl %r14,ext{i}@PLT\nbr %r14\n'
        for i in range(1024)), 's390x-linux-gnu')
    ppc = obj('ppc-glink', ''.join(
        f'extern int ext{i}(int); int use{i}(int x) {{ return ext{i}(x) + 1; }}\n'
        for i in range(512)), 'powerpc64le-linux-gnu', 'c', ('-O2', '-fPIC', '-funwind-tables'))
    cases = {
        'gnu-copies': ['-no-pie', caller, str(library)],
        'gnu-copies-pie': ['-pie', caller, str(library)],
        'arm-tls-shared': ['-shared', tls],
        'riscv-ifunc-default': ['-shared', ifunc],
        'riscv-comdat-debug': ['-shared', *twins],
        'riscv-ifunc-canonical': ['-no-pie', '-e', 'got_use0', canonical],
        's390x-plt-1024': ['-m', 'elf64_s390', '-shared', s390, str(s390_library)],
        'ppc64-glink-cfi': ['-m', 'elf64lppc', '-shared', '--eh-frame-hdr', ppc],
    }
    if args.case:
        unknown = set(args.case) - cases.keys()
        if unknown:
            raise ValueError(f'unknown controls: {sorted(unknown)}')
        cases = {key: value for key, value in cases.items() if key in args.case}
    report = {
        'source_baseline': args.baseline_revision, 'source_candidate': args.candidate_revision,
        'profile': ('unmeasured preflight; executable profile is not certified' if args.preflight_only else
                    'release, default features (shipping ThinLTO, codegen-units=1)'),
        'pairs': 0 if args.preflight_only else 3, 'instruction_budget_percent_strict': 1, 'threads': 1,
        'cache': 'disabled', 'fork': False, 'cases': {},
        'binaries': {arm: digest(binary) for arm, binary in binaries.items()},
        'fixtures': {path.name: digest(path) for path in root.iterdir()
                     if path.suffix in ('.s', '.c', '.cpp', '.o', '.so')},
        'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
        'cross_compiler': (run([*cross_prefix, 'riscv64-linux-gnu-g++', '--version'])
                           .stdout.decode().splitlines()[0] if need_twins else None),
        'cross_fixture_command_prefix': cross_prefix if need_twins else [],
        'semantic_reader': run(['readelf', '--version']).stdout.decode().splitlines()[0],
        'harness_sha256': {name: digest(Path(__file__).with_name(name)) for name in (
            'bench-elf-audit.py', 'bench-elf-cross-checks.py', 'bench-current-audit.py')},
        'preflight_only': args.preflight_only,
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
        semantics = {arm: [] for arm in binaries}
        for pair in range(1 if args.preflight_only else 3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                # The same driver and output path exclude argv/path length noise.
                driver = root / 'bald'
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                output = root / 'image'
                profile = root / f'{case}-{pair}-{arm}.cg'
                command = [str(driver), '--no-fork', '--threads=1', *options, '-o', str(output)]
                result = run(command if args.preflight_only else
                             [valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *command])
                (root / f'{case}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                if not args.preflight_only:
                    count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M).group(1))
                    if count <= 0:
                        raise RuntimeError(f'nonpositive instruction count: {profile}')
                    counts[arm].append(count)
                hashes[arm].append(digest(output))
                checked = cross_check(case, output, run)
                if checked is not None:
                    semantics[arm].append(checked)
                commands.append({'pair': pair, 'arm': arm, 'argv': command})
        delta = None if args.preflight_only else statistics.median(
            (c / b - 1) * 100 for b, c in zip(counts['baseline'], counts['candidate']))
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        stable = all(len(set(values)) == 1 for values in hashes.values())
        intentional = case in ('riscv-ifunc-default', 'riscv-comdat-debug', 'riscv-ifunc-canonical',
                               's390x-plt-1024', 'ppc64-glink-cfi')
        semantic_pass = not intentional or same_binary or (
            bool(semantics['candidate']) and all(s['passed'] for s in semantics['candidate']))
        instruction_pass = args.preflight_only or (abs(delta) < 1 if same_binary else delta < 1)
        passed = stable and (equal or intentional) and semantic_pass and instruction_pass
        report['cases'][case] = {
            'commands': commands, 'instructions': counts, 'output_sha256': hashes,
            'outputs_equal': equal, 'outputs_stable_per_arm': stable,
            'intentional_output_change': intentional, 'semantic_checks': semantics,
            'semantic_checks_required': intentional and not same_binary,
            'semantic_gate_pass': semantic_pass,
            'paired_median_percent': delta, 'pass': passed,
        }
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        label = 'unmeasured preflight' if delta is None else f'{delta:+.6f}%'
        print(f'{case}: {label}; outputs_equal={equal}; semantic_gate={semantic_pass}; '
              f'semantics_required={intentional and not same_binary}; pass={passed}', flush=True)
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit('Performance qualification failed; see report.json')


if __name__ == '__main__':
    main()
