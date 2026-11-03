#!/usr/bin/env python3
"""Measure native autolink archive selection with an unrelated explicit dylib."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'output'):
        parser.add_argument(name, type=Path)
    for arm in ('baseline', 'candidate'):
        parser.add_argument('--' + arm + '-revision', required=True)
        parser.add_argument('--' + arm + '-original', type=Path)
        parser.add_argument('--' + arm + '-source', type=Path)
    parser.add_argument('--profile-label', default='matched default-feature shipping release')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('common_audit', Path(__file__).with_name('bench-current-audit.py'))
    common = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(common)
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    vg_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if vg_lib.is_dir():
        env['VALGRIND_LIB'] = str(vg_lib)
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def stub(name, install, symbols):
        path = root / name
        path.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\n'
                        f"install-name: '{install}'\nexports:\n  - targets: [ x86_64-macos ]\n"
                        f'    symbols: [ {symbols} ]\n...\n')
        return path

    stub('libSystem.tbd', '/usr/lib/libSystem.B.dylib', 'dyld_stub_binder')
    unrelated = stub('libunrelated.tbd', '/usr/lib/libunrelated.dylib', '_unrelated')
    count = 128
    (root / 'members.h').write_text(''.join(f'int archive{i}(int);\n' for i in range(count)))
    (root / 'module.modulemap').write_text('module Native { header "members.h" link "native" export * }\n')
    objects = []
    for i in range(count):
        source = root / f'member{i}.c'
        source.write_text(f'int archive{i}(int x) {{ return x + {i}; }}\n')
        obj = source.with_suffix('.o')
        run(['clang', '-target', 'x86_64-apple-macos13', '-O1', '-c', source, '-o', obj])
        objects.append(obj)
    archive = root / 'libnative.a'
    archive.unlink(missing_ok=True)
    run(['llvm-ar', 'rcs', archive, *objects])
    source = root / 'entry.c'
    source.write_text('#include <members.h>\nint get(int x) { return ' +
                      ' + '.join(f'archive{i}(x)' for i in range(count)) + '; }\n')
    entry = source.with_suffix('.o')
    run(['clang', '-target', 'x86_64-apple-macos13', '-O1', '-fmodules',
         f'-fmodules-cache-path={root / "modules-cache"}', '-I', root, '-c', source, '-o', entry])
    load_commands = run(['llvm-objdump', '--macho', '--private-headers', entry]).stdout.decode()
    if 'LC_LINKER_OPTION' not in load_commands or '-lnative' not in load_commands:
        raise RuntimeError('compiler did not emit the requested autolink option')
    binaries = {arm: getattr(args, arm).resolve() for arm in ('baseline', 'candidate')}
    sources = {arm: getattr(args, arm + '_source') for arm in binaries}
    originals = {arm: getattr(args, arm + '_original') for arm in binaries}
    report = {'source_baseline': args.baseline_revision, 'source_candidate': args.candidate_revision,
              'profile': args.profile_label, 'pairs': 3, 'instruction_budget_percent_strict': 1,
              'threads': 1, 'cache': 'disabled', 'fork': False,
              'scope': 'Parent-process instructions; unique native providers in an auto-linked archive, '
                       'with an unrelated explicit dylib. Outputs must remain byte-identical.',
              'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
              'binaries': {arm: common.digest(path) for arm, path in binaries.items()},
              'harness_sha256': common.digest(Path(__file__)),
              'common_harness_sha256': common.digest(Path(__file__).with_name('bench-current-audit.py')),
              'fixtures': {p.name: common.digest(p) for p in root.iterdir() if p.suffix in ('.c', '.h', '.modulemap', '.o', '.a', '.tbd')},
              'source_trees': {arm: common.source_digest(path.resolve()) for arm, path in sources.items() if path},
              'stripped_debug_provenance': {}}
    calibration = report['binaries']['baseline'] == report['binaries']['candidate']
    report['same_binary_calibration'] = calibration
    for arm, original in originals.items():
        if original:
            if common.allocated_sections(original) != common.allocated_sections(binaries[arm]):
                raise RuntimeError(f'{arm}: debug stripping changed allocated sections')
            report['stripped_debug_provenance'][arm] = {'original_sha256': common.digest(original),
                'measured_sha256': common.digest(binaries[arm]), 'allocated_sections_unchanged': True}
    counts = {arm: [] for arm in binaries}
    hashes = {arm: [] for arm in binaries}
    names = {}
    options = ['--no-fork', '--threads=1', '-arch', 'x86_64', '-platform_version', 'macos', '13', '13',
               '-no_uuid', '-dylib', '-install_name', 'audit.dylib', entry, unrelated, '-L', root, '-lSystem', '-o', root / 'image']
    for pair, order in enumerate([('baseline', 'candidate'), ('candidate', 'baseline'), ('baseline', 'candidate')]):
        for arm in order:
            directory = root / arm
            directory.mkdir(exist_ok=True)
            driver = directory / 'ld64.lld'
            driver.unlink(missing_ok=True)
            driver.symlink_to(binaries[arm])
            profile = root / f'autolink-native-{pair}-{arm}.cg'
            result = run([valgrind, '--tool=callgrind', '--trace-children=no', f'--callgrind-out-file={profile}', driver, *options])
            (root / f'autolink-native-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
            instructions = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
            if instructions <= 0:
                raise RuntimeError('nonpositive instruction count')
            counts[arm].append(instructions)
            hashes[arm].append(common.digest(root / 'image'))
            if arm not in names:
                symbols = run(['llvm-nm', '--defined-only', root / 'image']).stdout.decode().splitlines()
                names[arm] = sorted(row.split()[-1] for row in symbols if row.split())
    equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    functional = all(sum(bool(re.fullmatch(r'_archive\d+', name)) for name in symbols) == count
                     and '_get' in symbols and '_unrelated' not in symbols for symbols in names.values())
    delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
    report['cases'] = {'autolink-native': {'arguments': list(map(str, options)), 'instructions': counts,
        'output_sha256': hashes, 'outputs_equal': equal, 'defined_symbols': names,
        'functional_checks_pass': functional, 'paired_median_percent': delta,
        'pass': equal and functional and (abs(delta) < 1 if calibration else delta < 1)}}
    report['binaries_after'] = {arm: common.digest(path) for arm, path in binaries.items()}
    report['source_trees_after'] = {arm: common.source_digest(path.resolve()) for arm, path in sources.items() if path}
    report['originals_after'] = {arm: common.digest(path) for arm, path in originals.items() if path}
    if report['binaries_after'] != report['binaries'] or report['source_trees_after'] != report['source_trees']:
        raise RuntimeError('binaries or source trees changed during qualification')
    for arm, digest in report['originals_after'].items():
        if digest != report['stripped_debug_provenance'][arm]['original_sha256']:
            raise RuntimeError('original binary changed during qualification')
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'autolink-native: {delta:+.6f}%; output equality={equal}; pass={report["cases"]["autolink-native"]["pass"]}', flush=True)
    if not report['cases']['autolink-native']['pass']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
