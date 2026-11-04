#!/usr/bin/env python3
"""Compare AArch64 MTE descriptors, collection and mode handling with pinned LLD."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('reference', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--reference-only', action='store_true')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result.stdout.decode()

    drivers = {}
    for name, binary in [('candidate', args.candidate), ('reference', args.reference)]:
        folder = root / name
        folder.mkdir(exist_ok=True)
        driver = folder / 'ld.lld'
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary.resolve())
        drivers[name] = driver
    sources = {
        'sizes': ''.join(f'static char g{i}[{size}] = {{{i + 1}}};\n'
                         f'char *get{i}(void) {{ return g{i}; }}\n'
                         for i, size in enumerate([1, 16, 17, 112, 113, 128, 2048])),
        'other': 'static int extra[16] = {9}; int *extra_get(void) { return extra; }\n',
        'gc': '__attribute__((visibility("hidden"))) char dead[48] = {4};\n'
              '__attribute__((visibility("hidden"))) char *dead_get(void) { return dead; }\n'
              'static char live[80] = {2}; char *live_get(void) { return live; }\n',
    }
    # Real independent translation units cross the 8192-section parallel
    # classification threshold (code, relocations and data per accessor).
    for tu in range(32):
        sources[f'many_tu{tu}'] = ''.join(
            f'static int tu{tu}_g{i}[16] = {{{i+1}}};\n'
            f'int *tu{tu}_get{i}(void) {{ return tu{tu}_g{i}; }}\n' for i in range(96))
    for name, source in sources.items():
        path = root / f'{name}.c'
        path.write_text(source)
        run(['clang', '--target=aarch64-linux-android34', '-march=armv8.5a+memtag',
             '-fsanitize=memtag-globals', '-fPIC', '-fdata-sections', '-ffunction-sections',
             '-O2', '-c', path, '-o', root / f'{name}.o'])

    def inspect(image):
        text = run(['llvm-readelf', '--memtag', image])
        entries = [(int(a, 16), int(s, 16)) for a, s in
                   re.findall(r'^\s+(0x[0-9a-fA-F]+): (0x[0-9a-fA-F]+)', text, re.M)]
        symbols = {}
        for line in run(['readelf', '-sW', image]).splitlines():
            fields = line.split()
            if len(fields) >= 8 and fields[3] == 'OBJECT':
                symbols.setdefault(int(fields[1], 16), fields[7])
        described = sorted((symbols.get(address, '?'), size) for address, size in entries)
        sections = run(['readelf', '-SW', image])
        return {'sizes': sorted(size for _, size in entries), 'symbols': described,
                'static_metadata_present': '.memtag.globals.static' in sections,
                'has_globals': 'AARCH64_MEMTAG_GLOBALS:' in text,
                'decoded': text}

    cases = {
        'sync': (['sizes.o'], ['-z', 'memtag-mode=sync'], 7),
        'async': (['sizes.o'], ['-z', 'memtag-mode=async'], 7),
        'none': (['sizes.o'], ['-z', 'memtag-mode=none'], 0),
        'absent': (['sizes.o'], [], 0),
        'multi': (['sizes.o', 'other.o'], ['-z', 'memtag-mode=sync'], 8),
        'gc': (['gc.o'], ['-z', 'memtag-mode=sync', '--gc-sections'], 1),
        'strip': (['sizes.o'], ['-z', 'memtag-mode=sync', '-s'], 7),
        'static': (['sizes.o'], ['-static', '-e', 'get0', '-z', 'memtag-mode=sync'], 0),
    }
    many = [f'many_tu{tu}.o' for tu in range(32)]
    section_count = sum(int.from_bytes((root / name).read_bytes()[60:62], 'little') for name in many)
    assert section_count >= 8192, section_count
    for threads in [1, 4]:
        cases[f'many-threads{threads}'] = (many, ['-z', 'memtag-mode=sync', f'--threads={threads}'], 3072)
    report = {}
    for name, (objects, options, expected) in cases.items():
        details = {}
        for arm, driver in drivers.items():
            image = root / f'{arm}-{name}.so'
            run([driver, *([] if name == 'static' else ['-shared']), *options, *objects, '-o', image])
            details[arm] = inspect(image)
        (root / f'{name}-details.json').write_text(json.dumps(details, indent=2) + '\n')
        candidate, reference = details['candidate'], details['reference']
        assert len(reference['sizes']) == expected, (name, reference)
        assert candidate['sizes'] == reference['sizes'], (name, 'descriptor sizes differ; see details artifact')
        assert candidate['has_globals'] == reference['has_globals'], (name, 'dynamic tag presence differs')
        assert candidate['static_metadata_present'] == reference['static_metadata_present'] is False, (name, 'STATIC metadata was not consumed', candidate['static_metadata_present'], reference['static_metadata_present'])
        if name != 'strip':
            assert candidate['symbols'] == reference['symbols'], (name, 'tagged symbols differ; see details artifact')
        if name in ['sync', 'none', 'absent']:
            for arm in drivers:
                disassembly = run(['llvm-objdump', '-d', root / f'{arm}-{name}.so'])
                function = disassembly.split('<get0>:', 1)[1].split('\n\n', 1)[0]
                assert ('ldr' in function) == (name == 'sync'), (arm, name, function)
        report[name] = details
        print(name, candidate['sizes'] if expected < 10 else f'{expected} descriptors, {section_count} input sections', 'passed', flush=True)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    # Pinned LLD23 drops metadata with plain -r and crashes with -r plus
    # active memtag-mode. Preservation is an input/output invariant instead.
    report['relocatable_reference_limit'] = 'LLD23 strips STATIC metadata without mode and crashes with active mode'
    if not args.reference_only:
        for mode in ['absent', 'sync']:
            partial = root / f'candidate-partial-{mode}.o'
            flags = ['-z', 'memtag-mode=sync'] if mode == 'sync' else []
            run([drivers['candidate'], '-r', *flags, 'sizes.o', '-o', partial])
            assert '.memtag.globals.static' in run(['readelf', '-SW', partial])
            memberships = run(['readelf', '-rW', partial]).count('R_AARCH64_NONE')
            assert memberships == 7, (mode, memberships)
            image = partial.with_suffix('.so')
            run([drivers['candidate'], '-shared', '-z', 'memtag-mode=sync', partial, '-o', image])
            actual, expected = inspect(image), inspect(root / 'reference-sync.so')
            assert actual['sizes'] == expected['sizes'] and actual['symbols'] == expected['symbols'], (mode, actual, expected)
            assert actual['has_globals'] and not actual['static_metadata_present'], actual
            report[f'relocatable-{mode}'] = {'membership_relocations': memberships, 'relinked': actual}
            print(f'relocatable-{mode}', 'preserved and relinked', flush=True)
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
