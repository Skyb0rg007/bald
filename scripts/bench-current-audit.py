#!/usr/bin/env python3
"""Qualify current audit repairs with matched optimized binaries and Callgrind."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import statistics
import struct
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_digest(root):
    """Bind first-party Rust/Cargo sources and vendored dependencies to the report."""
    paths = [root / 'Cargo.toml', root / 'Cargo.lock', root / 'rust-toolchain.toml']
    for folder in ('crates', 'third-party'):
        paths.extend(path for path in (root / folder).rglob('*')
                     if path.is_file() and (path.suffix == '.rs' or path.name == 'Cargo.toml'))
    value = hashlib.sha256()
    for path in sorted(paths):
        value.update(str(path.relative_to(root)).encode() + b'\0')
        value.update(bytes.fromhex(digest(path)))
    return {'sha256': value.hexdigest(), 'files': len(paths),
            'method': 'sorted relative path + NUL + binary SHA256 of each Rust/Cargo source'}


def allocated_sections(path):
    data = path.read_bytes()
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError(f'expected little-endian ELF64 host executable: {path}')
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride) for i in range(count)]
    names = sections[names_index]
    strings = data[names[4]:names[4] + names[5]]
    result = {}
    for section in sections:
        name, kind, flags, address, start, size, _, _, alignment, entries = section
        if flags & 2:
            label = strings[name:strings.index(b'\0', name)].decode()
            result[label] = [kind, flags, address, size, alignment, entries,
                             None if kind == 8 else hashlib.sha256(data[start:start + size]).hexdigest()]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=pathlib.Path)
    parser.add_argument('candidate', type=pathlib.Path)
    parser.add_argument('output', type=pathlib.Path)
    parser.add_argument('--baseline-revision', required=True)
    parser.add_argument('--candidate-revision', required=True)
    parser.add_argument('--baseline-source', type=pathlib.Path)
    parser.add_argument('--candidate-source', type=pathlib.Path)
    parser.add_argument('--baseline-original', type=pathlib.Path,
                        help='Original unstripped binary; require identical SHF_ALLOC sections')
    parser.add_argument('--candidate-original', type=pathlib.Path)
    parser.add_argument('--profile-label', default='ci-test, default features (optimized, Rust ThinLTO disabled)',
                        help='Build profile description recorded with the measurements')
    parser.add_argument('--case', action='append', help='Run only a named control (repeatable)')
    parser.add_argument('--allow-output-change', action='append', default=[],
                        help='Named control with an intentional semantic change; hashes remain recorded')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    vg_lib = pathlib.Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if vg_lib.is_dir():
        env['VALGRIND_LIB'] = str(vg_lib)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, check=False)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def obj(name, source, target, suffix='s', options=()):
        path = root / f'{name}.{suffix}'
        path.write_text(source)
        output = path.with_suffix('.o')
        run(['clang', '-target', target, *options, '-c', path, '-o', output])
        return str(output)

    elf = obj('elf', '.text\n.globl _start\n_start: ret\n.data\n.quad 1\n', 'x86_64-linux-gnu')
    macho = obj('macho', '.text\n.globl _get\n_get:\n' +
                'movq _f@GOTPCREL(%rip), %rax\n' * 2000 +
                'ret\n.globl _f\n_f: ret\n.subsections_via_symbols\n', 'x86_64-apple-macos11')
    pe = obj('pe', '.text\n.globl entry\nentry: ret\n' + ''.join(
        f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: ret\n'
        for i in range(256)), 'x86_64-windows-msvc')
    wasm = obj('wasm', 'int add(int x) { return x + 1; }\n', 'wasm32-unknown-unknown', 'c')
    wasm_pic = obj('wasm-pic', 'extern int datum; extern int ext(int);\n'
                   'int compute(int x) { volatile int y[4]; y[0] = x; return ext(y[0]) + datum; }\n',
                   'wasm32-unknown-unknown', 'c', ('-O1', '-fPIC', '-fvisibility=default'))
    wasm_large = obj('wasm-large', ''.join(
        f'int func{i}(int x) {{ return x + {i}; }}\n' for i in range(1000)),
        'wasm32-unknown-unknown', 'c', ('-O1',))
    wasm_pic_large = obj('wasm-pic-large', ''.join(
        f'int datum{i}; extern int imported{i};\n'
        f'int func{i}(int x) {{ return x + datum{i} + imported{i}; }}\n'
        for i in range(500)), 'wasm32-unknown-unknown', 'c', ('-O1', '-fPIC'))
    ppc = obj('ppc', '.text\n.globl _start\n_start:\n' + 'beq target\n' * 2000 + 'blr\ntarget: blr\n',
              'powerpc64le-linux-gnu')
    arm = obj('thumb1', '.syntax unified\n.cpu cortex-m0\n.thumb\n.text\n.globl _start\n'
              '.thumb_func\n_start: bl target\nbx lr\n.thumb_func\ntarget: bx lr\n',
              'armv6m-none-eabi')
    riscv = obj('riscv', '.option norelax\n.text\n.globl _start\n_start: call target\n'
                'ret\ntarget: ret\n', 'riscv64-linux-gnu')
    provider = obj('provider', '.text\n' + ''.join(
        f'.globl foo{i}\n.type foo{i},@function\nfoo{i}: ret\n' for i in range(2000)),
                   'x86_64-linux-gnu')
    caller = obj('caller', '.text\n.globl _start\n_start:\n' + ''.join(
        f'call foo{i}@PLT\n' for i in range(2000)) + 'ret\n',
                 'x86_64-linux-gnu')
    tls = obj('tls', ''.join(
        f'__thread int tls{i}; int *addr{i}(void) {{ return &tls{i}; }}\n' for i in range(200)),
        'x86_64-linux-gnu', 'c', ('-O1', '-fPIC'))
    # Both arms consume the same reference-built dependency, avoiding circular qualification.
    provider_so = root / 'libprovider.so'
    run(['ld.lld', '-shared', '-soname', 'libprovider.so', provider, '-o', provider_so])
    archive_entry = obj('archive-entry', '.text\n.globl _start\n_start: call f0\nret\n',
                        'x86_64-linux-gnu')
    members = [obj(f'member{i}', f'.text\n.globl f{i}\nf{i}: ret\n', 'x86_64-linux-gnu')
               for i in range(64)]
    archive = root / 'libmembers.a'
    run(['llvm-ar', 'rcs', archive, *members])
    wasm_archive_entry = obj('wasm-archive-entry',
                             'extern int f0(int); int run(int x) { return f0(x); }\n',
                             'wasm32-unknown-unknown', 'c', ('-O1',))
    wasm_members = [obj(f'wasm-member{i}', f'int f{i}(int x) {{ return x + {i}; }}\n',
                        'wasm32-unknown-unknown', 'c', ('-O1',)) for i in range(64)]
    wasm_archive = root / 'libwasm-members.a'
    run(['llvm-ar', 'rcs', wasm_archive, *wasm_members])
    script = root / 'memory.ld'
    script.write_text('MEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 0x1000\n'
                      'RAM (rwx) : ORIGIN = 0x20000, LENGTH = 0x1000 }\n'
                      'SECTIONS { .text : { *(.text) } > ROM .data : { *(.data) } > RAM AT> ROM }')
    child_script = root / 'data.ld'
    child_script.write_text('.data : { *(.data) }\n')
    composition = root / 'composition.ld'
    composition.write_text('SECTIONS { . = 0x400000; .text : { *(.text) }\n'
                           f'INCLUDE {child_script}\n}}\n')
    gnu_exports = root / 'exports.ld'
    gnu_exports.write_text('AUDIT_1 { global: foo*; local: *; };\n')
    cases = {
        'elf': ('bald', [elf]),
        'elf-memory': ('bald', ['-T', str(script), elf]),
        'gnu-shared-gc': ('bald', ['-shared', '--gc-sections', '--version-script',
                                  str(gnu_exports), provider]),
        'macho-got': ('ld64.lld', ['-dylib', '-arch', 'x86_64', '-platform_version',
                                 'macos', '11', '11', '-no_uuid', '-install_name', 'audit.dylib', macho]),
        'pe-cfg': ('lld-link', ['/dll', '/noentry', '/nodefaultlib', '/guard:cf', pe,
                                *[f'/export:f{i}' for i in range(256)]]),
        'pe': ('lld-link', ['/dll', '/noentry', '/nodefaultlib', pe]),
        'wasm': ('wasm-ld', ['--no-entry', '--export=add', wasm]),
        'wasm-shared-pic': ('wasm-ld', ['--experimental-pic', '--shared',
                                      '--unresolved-symbols=import-dynamic', wasm_pic]),
        'wasm-large': ('wasm-ld', ['--no-entry', '--no-gc-sections', '--export-all', wasm_large]),
        'wasm-emit-relocs-large': ('wasm-ld', ['--no-entry', '--no-gc-sections',
                                             '--emit-relocs', wasm_large]),
        'wasm-partial-large': ('wasm-ld', ['-r', wasm_large]),
        'wasm-shared-pic-large': ('wasm-ld', ['--experimental-pic', '--shared',
                                            '--unresolved-symbols=import-dynamic', wasm_pic_large]),
        'lld-ordinary': ('ld.lld', [elf]),
        'lld-dynamic': ('ld.lld', [caller, str(provider_so)]),
        'gnu-dynamic': ('bald', [caller, str(provider_so)]),
        'gnu-ibt-dynamic': ('bald', ['-z', 'ibt', caller, str(provider_so)]),
        'lld-ibt-dynamic': ('ld.lld', ['-z', 'force-ibt', caller, str(provider_so)]),
        'lld-tls': ('ld.lld', ['-shared', tls]),
        'elf-script-composition': ('bald', ['-T', str(composition), elf]),
        'ppc-conditional': ('bald', [ppc]),
        'arm-thumb1': ('bald', [arm]),
        'riscv-call': ('bald', [riscv]),
        'archive-lazy': ('ld.lld', [archive_entry, str(archive)]),
        'archive-regular': ('ld.lld', [archive_entry, *members]),
        'gnu-partial': ('bald', ['-r', archive_entry, *members]),
        'wasm-archive-lazy': ('wasm-ld', ['--no-entry', '--export=run',
                                        wasm_archive_entry, str(wasm_archive)]),
    }
    cases['macho-null'] = ('ld64.lld', ['--incremental', '--stats', *cases['macho-got'][1]])
    cases['pe-null'] = ('lld-link', ['/incremental', '--stats', *cases['pe'][1]])
    unknown = set(args.allow_output_change) - set(cases)
    if unknown:
        parser.error(f'unknown output-change controls: {sorted(unknown)}')
    if args.case:
        unknown = set(args.case) - set(cases)
        if unknown:
            parser.error(f'unknown controls: {sorted(unknown)}')
        cases = {name: value for name, value in cases.items() if name in args.case}
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {
        'source_baseline': args.baseline_revision,
        'source_candidate': args.candidate_revision,
        'profile': args.profile_label,
        'pairs': 3, 'instruction_budget_percent_strict': 1,
        'threads': 1, 'cache': 'disabled except explicitly seeded incremental controls', 'fork': False,
        'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
        'binaries': {arm: digest(binary) for arm, binary in binaries.items()},
        'fixtures': {p.name: digest(p) for p in root.iterdir()
                     if p.suffix in ('.s', '.c', '.o', '.ld', '.a', '.so')},
        'cases': {},
    }
    report['source_trees'] = {arm: source_digest(source.resolve()) for arm, source in
                              (('baseline', args.baseline_source), ('candidate', args.candidate_source))
                              if source is not None}
    report['same_binary_calibration'] = report['binaries']['baseline'] == report['binaries']['candidate']
    report['stripped_debug_provenance'] = {}
    for arm, original in (('baseline', args.baseline_original), ('candidate', args.candidate_original)):
        if original is not None:
            original_sections = allocated_sections(original)
            if original_sections != allocated_sections(binaries[arm]):
                raise RuntimeError(f'{arm}: stripping changed an allocated section')
            report['stripped_debug_provenance'][arm] = {
                'original_sha256': digest(original), 'measured_sha256': digest(binaries[arm]),
                'allocated_sections_unchanged': True,
                'allocated_sections_sha256': hashlib.sha256(
                    json.dumps(original_sections, sort_keys=True).encode()).hexdigest(),
                'text_sha256': original_sections['.text'][-1],
                'command': 'llvm-strip --strip-debug --keep-section=.debug_gdb_scripts MEASURED_COPY',
            }
    for case, (driver_name, options) in cases.items():
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        incremental = case.endswith('-null')
        seeded = set()
        for pair in range(3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                folder = root / arm
                folder.mkdir(exist_ok=True)
                driver = folder / driver_name
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                output = root / 'image'
                if incremental:
                    state = folder / f'{case}-state'
                    if arm not in seeded:
                        if state.exists():
                            shutil.rmtree(state)
                        state.mkdir()
                    output = state / 'image'
                    env['BALD_CACHE'] = str(state / 'cache')
                else:
                    env['BALD_CACHE'] = '0'
                profile = root / f'{case}-{pair}-{arm}.cg'
                output_args = [f'/out:{output}'] if driver_name == 'lld-link' else ['-o', str(output)]
                # Wasm has no --no-fork option; disabling its cache already
                # excludes the only path that forks to record patch state.
                process_options = ['--threads=1'] if driver_name == 'wasm-ld' else ['--no-fork', '--threads=1']
                command = [driver, *process_options, *options, *output_args]
                if incremental and arm not in seeded:
                    # Seed under the same instrumented process: the cache key
                    # includes executable identity, which differs under Valgrind.
                    seed_profile = root / f'{case}-seed-{arm}.cg'
                    seed = run([valgrind, '--tool=callgrind',
                                f'--callgrind-out-file={seed_profile}', *command])
                    (root / f'{case}-seed-{arm}.log').write_bytes(seed.stdout + seed.stderr)
                    seeded.add(arm)
                result = run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *command])
                (root / f'{case}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                if incremental and b'null-link:' not in result.stdout + result.stderr:
                    raise RuntimeError(f'{case}/{arm}/{pair}: expected a verified warm null link')
                count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
                if count <= 0:
                    raise RuntimeError(f'nonpositive instruction count: {profile}')
                counts[arm].append(count)
                hashes[arm].append(digest(output))
        delta = statistics.median(b / a - 1 for a, b in
                                  zip(counts['baseline'], counts['candidate'])) * 100
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        stable = all(len(set(values)) == 1 for values in hashes.values())
        semantic_change = case in args.allow_output_change
        instruction_pass = abs(delta) < 1 if report['same_binary_calibration'] else delta < 1
        report['cases'][case] = {
            'driver': driver_name, 'arguments': options,
            'input_sha256': {pathlib.Path(value).name: digest(pathlib.Path(value)) for value in options
                             if pathlib.Path(value).is_file()},
            'instructions': counts, 'output_sha256': hashes, 'outputs_equal': equal,
            'outputs_stable_per_arm': stable, 'intentional_output_change': semantic_change,
            'incremental': incremental,
            'null_link_verified_each_sample': incremental,
            'paired_median_percent': delta,
            'pass': instruction_pass and stable and (equal or semantic_change),
        }
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'{case}: {delta:+.6f}%; output equality={equal}; pass={report["cases"][case]["pass"]}',
              flush=True)
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit('Performance qualification failed; see report.json')


if __name__ == '__main__':
    main()
