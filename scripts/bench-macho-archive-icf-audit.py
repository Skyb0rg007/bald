#!/usr/bin/env python3
"""Qualify native Mach-O archive selection and dead-strip ICF instructions."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--baseline-revision', required=True)
    parser.add_argument('--candidate-revision', required=True)
    parser.add_argument('--baseline-original', type=Path)
    parser.add_argument('--candidate-original', type=Path)
    parser.add_argument('--baseline-source', type=Path)
    parser.add_argument('--candidate-source', type=Path)
    parser.add_argument('--profile-label', default='matched default-feature shipping release')
    parser.add_argument('--case', action='append', choices=['archive-native', 'icf-live', 'icf-dead'])
    args = parser.parse_args()
    helper = importlib.util.spec_from_file_location('common_audit', Path(__file__).with_name('bench-current-audit.py'))
    common = importlib.util.module_from_spec(helper)
    helper.loader.exec_module(common)
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    (root / 'libSystem.tbd').write_text(
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\n"
        "install-name: '/usr/lib/libSystem.B.dylib'\nexports:\n"
        "  - targets: [ x86_64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n")
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    vg_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if vg_lib.is_dir():
        env['VALGRIND_LIB'] = str(vg_lib)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def compile(name, source):
        path = root / (name + '.c')
        path.write_text(source)
        obj = path.with_suffix('.o')
        run(['clang', '-target', 'x86_64-apple-macos13', '-O1', '-c', path, '-o', obj])
        return obj

    members = 128
    objects = [compile(f'member{i}', f'int archive{i}(int x) {{ return x + {i}; }}\n')
               for i in range(members)]
    entry = compile('entry', ''.join(f'int archive{i}(int);\n' for i in range(members)) +
                    'int get(int x) { return ' + ' + '.join(f'archive{i}(x)' for i in range(members)) + '; }\n')
    archive = root / 'libnative.a'
    archive.unlink(missing_ok=True)
    run(['llvm-ar', 'rcs', archive, *objects])
    functions = 512
    folded = {}
    for case, unused in [('icf-live', 0), ('icf-dead', functions)]:
        source = ''.join(f'int unused{i}(int x) {{ return x * 7 + 3; }}\n' for i in range(unused))
        source += ''.join(f'int live{i}(int x) {{ return x * 7 + 3; }}\n' for i in range(functions))
        source += 'int (*volatile functions[])(int) = {' + ','.join(f'live{i}' for i in range(functions)) + '};\n'
        source += f'int main(int c, char **v) {{ return functions[(unsigned)c % {functions}](c); }}\n'
        folded[case] = compile(case, source)
    cases = {'archive-native': ['-dylib', '-install_name', 'audit.dylib', entry, archive],
             **{case: ['-e', '_main', '-dead_strip', '--icf=all', obj] for case, obj in folded.items()}}
    if args.case:
        cases = {case: options for case, options in cases.items() if case in args.case}
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'source_baseline': args.baseline_revision, 'source_candidate': args.candidate_revision,
              'profile': args.profile_label, 'pairs': 3, 'instruction_budget_percent_strict': 1,
              'threads': 1, 'cache': 'disabled', 'fork': False,
              'compiler': run(['clang', '--version']).stdout.decode().splitlines()[0],
              'binaries': {arm: common.digest(binary) for arm, binary in binaries.items()},
              'harness_sha256': common.digest(Path(__file__)),
              'common_harness_sha256': common.digest(Path(__file__).with_name('bench-current-audit.py')),
              'fixtures': {p.name: common.digest(p) for p in root.iterdir() if p.suffix in ('.c', '.o', '.a', '.tbd')},
              'cases': {}, 'stripped_debug_provenance': {},
              'scope': 'Parent-process instructions, no subprocess tracing or wall-time qualification. '
                       'Archive control has unique providers; live-only ICF checks overhead separately '
                       'from dead-name removal.'}
    calibration = report['binaries']['baseline'] == report['binaries']['candidate']
    report['same_binary_calibration'] = calibration
    report['source_trees'] = {arm: common.source_digest(source.resolve()) for arm, source in
                              [('baseline', args.baseline_source), ('candidate', args.candidate_source)] if source}
    for arm, original in [('baseline', args.baseline_original), ('candidate', args.candidate_original)]:
        if original:
            sections = common.allocated_sections(original)
            if sections != common.allocated_sections(binaries[arm]):
                raise RuntimeError(f'{arm}: debug stripping changed allocated sections')
            report['stripped_debug_provenance'][arm] = {
                'original_sha256': common.digest(original), 'measured_sha256': common.digest(binaries[arm]),
                'allocated_sections_unchanged': True}

    def inspect(image):
        rows = [line.split() for line in run(['llvm-nm', '--defined-only', image]).stdout.decode().splitlines()
                if line.split()]
        names = [row[-1] for row in rows]
        counts = {prefix: sum(bool(re.fullmatch('_' + prefix + r'\d+', name)) for name in names)
                  for prefix in ['archive', 'live', 'unused']}
        live_addresses = sorted({int(row[0], 16) for row in rows if re.fullmatch(r'_live\d+', row[-1])})
        data = image.read_bytes()
        if struct.unpack_from('<I', data)[0] != 0xfeedfacf:
            raise RuntimeError('expected a thin little-endian 64-bit Mach-O image')
        command = 32
        for _ in range(struct.unpack_from('<I', data, 16)[0]):
            kind, size = struct.unpack_from('<II', data, command)
            if kind == 0x19:
                for section in range(struct.unpack_from('<I', data, command + 64)[0]):
                    name, segment, address, length, offset = struct.unpack_from('<16s16sQQI', data, command + 72 + section * 80)
                    if name.rstrip(b'\0') == b'__text' and segment.rstrip(b'\0') == b'__TEXT':
                        return {'defined_symbols': counts,
                                'live_function_addresses': live_addresses,
                                'text_address': address, 'text_size': length,
                                'text_sha256': hashlib.sha256(data[offset:offset + length]).hexdigest()}
            command += size
        raise RuntimeError('missing __TEXT,__text')

    for case, options in cases.items():
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        symbols = {}
        for pair in range(3):
            for arm in [('baseline', 'candidate'), ('candidate', 'baseline'), ('baseline', 'candidate')][pair]:
                folder = root / arm
                folder.mkdir(exist_ok=True)
                driver = folder / 'ld64.lld'
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                image = root / 'image'
                profile = root / f'{case}-{pair}-{arm}.cg'
                result = run([valgrind, '--tool=callgrind', '--trace-children=no',
                              f'--callgrind-out-file={profile}', driver, '--no-fork', '--threads=1',
                              '-arch', 'x86_64', '-platform_version', 'macos', '13', '13', '-no_uuid',
                              *options, '-L', root, '-lSystem', '-o', image])
                (root / f'{case}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
                if count <= 0:
                    raise RuntimeError('nonpositive instruction count')
                counts[arm].append(count)
                hashes[arm].append(common.digest(image))
                if arm not in symbols:
                    symbols[arm] = inspect(image)
        equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
        stable = all(len(set(values)) == 1 for values in hashes.values())
        expected_live = 0 if case == 'archive-native' else functions
        expected_archive = members if case == 'archive-native' else 0
        functional = all(value['defined_symbols']['live'] == expected_live and
                         value['defined_symbols']['archive'] == expected_archive for value in symbols.values())
        intentional = case == 'icf-dead' and not calibration and not equal
        if case == 'icf-dead':
            functional &= symbols['baseline']['defined_symbols']['unused'] in (0, functions)
            functional &= symbols['candidate']['defined_symbols']['unused'] == (
                symbols['baseline']['defined_symbols']['unused'] if calibration else 0)
            functional &= symbols['baseline']['text_sha256'] == symbols['candidate']['text_sha256']
        else:
            functional &= all(value['defined_symbols']['unused'] == 0 for value in symbols.values())
        if case != 'archive-native':
            functional &= all(len(value['live_function_addresses']) == 1 and
                              value['text_address'] <= value['live_function_addresses'][0] <
                              value['text_address'] + value['text_size'] for value in symbols.values())
            functional &= symbols['baseline']['live_function_addresses'] == symbols['candidate']['live_function_addresses']
        delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
        gate = abs(delta) < 1 if calibration else delta < 1
        report['cases'][case] = {'arguments': list(map(str, options)), 'instructions': counts,
                                 'output_sha256': hashes, 'outputs_equal': equal, 'outputs_stable_per_arm': stable,
                                 'output_inspection': symbols, 'functional_checks_pass': functional,
                                 'intentional_output_change': intentional, 'paired_median_percent': delta,
                                 'pass': gate and stable and functional and (equal or intentional)}
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'{case}: {delta:+.6f}%; output equality={equal}; pass={report["cases"][case]["pass"]}', flush=True)
    report['binaries_after'] = {arm: common.digest(binary) for arm, binary in binaries.items()}
    if report['binaries_after'] != report['binaries']:
        raise RuntimeError('measurement binaries changed during qualification')
    report['source_trees_after'] = {arm: common.source_digest(source.resolve()) for arm, source in
                                   [('baseline', args.baseline_source), ('candidate', args.candidate_source)] if source}
    if report['source_trees_after'] != report['source_trees']:
        raise RuntimeError('source trees changed during qualification')
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
