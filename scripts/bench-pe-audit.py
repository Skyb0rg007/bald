#!/usr/bin/env python3
"""Measure PE audit repairs using matched binaries and alternating Callgrind pairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def import_library_records(path):
    """Count the emitted COFF work independently of the linker implementation."""
    data = path.read_bytes()
    if not data.startswith(b'!<arch>\n'):
        raise ValueError(f'Expected normal COFF archive: {path}')
    result = dict(archive_bytes=len(data), object_members=0, sections=0,
                  relocations=0, symbols=0, raw_section_bytes=0)
    offset = 8
    while offset < len(data):
        header = data[offset:offset + 60]
        size = int(header[48:58])
        body = data[offset + 60:offset + 60 + size]
        if len(body) >= 20 and body[:2] == b'\x64\x86':
            sections = struct.unpack_from('<H', body, 2)[0]
            optional = struct.unpack_from('<H', body, 16)[0]
            result['object_members'] += 1
            result['sections'] += sections
            result['symbols'] += struct.unpack_from('<I', body, 12)[0]
            for index in range(sections):
                section = 20 + optional + index * 40
                result['raw_section_bytes'] += struct.unpack_from('<I', body, section + 16)[0]
                result['relocations'] += struct.unpack_from('<H', body, section + 32)[0]
        offset += 60 + size + (size & 1)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--baseline-revision', required=True)
    parser.add_argument('--candidate-revision', required=True)
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--case', action='append')
    parser.add_argument('--reference-lld', type=Path)
    args = parser.parse_args()
    if args.pairs < 3:
        parser.error('at least three alternating pairs are required')
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    vg_lib = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if vg_lib.is_dir():
        env['VALGRIND_LIB'] = str(vg_lib)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def obj(name, text):
        source = root / f'{name}.s'
        source.write_text(text)
        output = source.with_suffix('.o')
        run(['llvm-mc', '-triple=x86_64-w64-mingw32', '-filetype=obj', source, '-o', output])
        return str(output)

    libraries = []
    for index in range(8):
        definition = root / f'library{index}.def'
        definition.write_text(f'LIBRARY library{index}.dll\nEXPORTS\n' + ''.join(
            f'f{index * 128 + symbol}\n' for symbol in range(128)))
        library = root / f'lib{index}.a'
        run(['llvm-dlltool', '-m', 'i386:x86-64', '-d', definition, '-l', library])
        libraries.append(str(library))
    imports = obj('imports', '.text\n.globl entry\nentry:\n' + ''.join(
        f'callq f{symbol}\n' for symbol in range(1024)) + 'retq\n')
    umbrella = root / 'umbrella.lib'
    reverse_dlls = [f'library{index}.dll' for index in reversed(range(8))]
    for order in (list(reversed(libraries)), libraries):
        umbrella.unlink(missing_ok=True)
        run(['llvm-lib', '/out:umbrella.lib', *[Path(path).name for path in order]])
        members = run(['llvm-ar', 't', umbrella]).stdout.decode().splitlines()
        if list(dict.fromkeys(members)) == reverse_dlls:
            break
    else:
        raise RuntimeError('Unable to build the reverse-DLL-order umbrella fixture')
    exports = obj('exports', '.text\n' + ''.join(
        f'.globl f{symbol}\n.def f{symbol}; .scl 2; .type 32; .endef\nf{symbol}: retq\n'
        for symbol in range(1024)))
    gc = obj('gc-live', '.text\n.globl entry\nentry:\n' + ''.join(
        f'callq live{symbol}\n' for symbol in range(512)) + 'retq\n' + ''.join(
        f'.section .text$live{symbol},"x"\n.linkonce discard\n.globl live{symbol}\n'
        f'.def live{symbol}; .scl 2; .type 32; .endef\n.seh_proc live{symbol}\n'
        f'live{symbol}:\n.seh_endprologue\nretq\n.seh_endproc\n' for symbol in range(512)))
    ordinary = obj('ordinary', '.text\n.globl entry\nentry: retq\n.data\n.quad 7\n')
    # All arms use identical output names so PE/DLL-name metadata is comparable.
    output = root / 'image.dll'
    implib = root / 'image.a'
    gnu = ['-e', 'entry', '--no-insert-timestamp']
    cases = {
        'msvc-short-1024': ('lld-link', ['/entry:entry', '/subsystem:console', '/nodefaultlib',
                                      '/timestamp:0', imports, *libraries], None, []),
        'gnu-short-1024-ordered': ('x86_64-w64-mingw32-ld', [*gnu, imports, *libraries], None, []),
        'gnu-short-1024-reversed': ('x86_64-w64-mingw32-ld', [*gnu, imports, *reversed(libraries)],
                                    'Corrected archive-name order changes import descriptors', []),
        'gnu-umbrella-short-1024': ('x86_64-w64-mingw32-ld', [*gnu, imports, str(umbrella)],
                                   'GNU sorts synthetic DLL-named members within one archive', []),
        'mingw-lld-umbrella-short-1024': ('ld.lld', ['-m', 'i386pep', *gnu, imports, str(umbrella)],
                                         'LLD preserves import-file discovery rather than physical member order', []),
        'msvc-umbrella-short-1024': ('lld-link', ['/entry:entry', '/subsystem:console', '/nodefaultlib',
                                               '/timestamp:0', imports, str(umbrella)],
                                    'LLD preserves import-file discovery rather than physical member order', []),
        'gnu-implib-1024': ('x86_64-w64-mingw32-ld', ['--shared', '-e0', '--no-insert-timestamp',
                              '--out-implib', str(implib), exports],
                              'Relocation-backed dependencies survive stripping; named hints use zero-based name-table indices', [implib]),
        'gnu-gc-live-comdat-512': ('x86_64-w64-mingw32-ld', [*gnu, '--gc-sections', gc], None, []),
        'gnu-gc-ordinary': ('x86_64-w64-mingw32-ld', [*gnu, '--gc-sections', ordinary], None, []),
    }
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'harness_sha256': digest(Path(__file__)), 'baseline_revision': args.baseline_revision, 'candidate_revision': args.candidate_revision,
              'binaries': {arm: {'path': str(path), 'sha256': digest(path)} for arm, path in binaries.items()},
              'pairs': args.pairs, 'threads': 1, 'cache': 'disabled', 'strict_instruction_limit_percent': 1,
              'profile': 'Shipping release builds supplied by caller', 'cases': {}}
    calibration = report['binaries']['baseline']['sha256'] == report['binaries']['candidate']['sha256']
    report['mode'] = 'same-binary calibration' if calibration else 'qualification'
    expected_orders = {'gnu-umbrella-short-1024': [f'library{index}.dll' for index in range(8)]}
    if not args.case or any('umbrella' in case and case != 'gnu-umbrella-short-1024' for case in args.case):
        reference = args.reference_lld
        if reference is None:
            sysroot = Path(run(['rustc', '--print', 'sysroot']).stdout.decode().strip())
            host = re.search(r'^host: (.+)$', run(['rustc', '-vV']).stdout.decode(), re.M)[1]
            reference = sysroot / 'lib/rustlib' / host / 'bin/rust-lld'
        version = run([reference, '-flavor', 'gnu', '--version']).stdout.decode().strip()
        major = re.search(r'\bLLD (\d+)\.', version)
        if not major or int(major[1]) < 23:
            raise RuntimeError(f'Expected pinned LLD23 or newer: {version}')
        report['reference_lld'] = dict(path=str(reference), sha256=digest(reference), version=version)
        for case, flavor in [('mingw-lld-umbrella-short-1024', 'gnu'), ('msvc-umbrella-short-1024', 'link')]:
            image = root / ('reference-' + flavor + '.exe')
            options = ['-m', 'i386pep', *gnu, '-o', str(image)] if flavor == 'gnu' else [
                '/entry:entry', '/subsystem:console', '/nodefaultlib', '/timestamp:0', '/out:' + str(image)]
            run([reference, '-flavor', flavor, *options, imports, str(umbrella)])
            text = run(['llvm-readobj', '--coff-imports', image]).stdout.decode()
            names = re.findall(r'^  Name: (.+)$', text, re.M)
            if sorted(names) != sorted(reverse_dlls) or len(re.findall(r'^  Symbol:', text, re.M)) != 1024:
                raise RuntimeError(f'Invalid reference umbrella imports: {names}')
            expected_orders[case] = names
    for name, (personality, options, semantic_change, artifacts) in cases.items():
        if args.case and name not in args.case:
            continue
        counts = {arm: [] for arm in binaries}
        hashes = {arm: [] for arm in binaries}
        records = {}
        descriptor_orders = {arm: [] for arm in binaries}
        for pair in range(args.pairs):
            for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                folder = root / arm
                folder.mkdir(exist_ok=True)
                driver = folder / personality
                driver.unlink(missing_ok=True)
                driver.symlink_to(binaries[arm])
                profile = root / f'{name}-{pair}-{arm}.callgrind'
                output_options = [f'/out:{output}'] if personality == 'lld-link' else ['-o', str(output)]
                run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}',
                     driver, '--no-fork', '--threads=1', *options, *output_options])
                summary = re.search(r'^summary: (\d+)', profile.read_text(), re.M)
                if not summary or int(summary[1]) == 0:
                    raise RuntimeError(f'No positive Callgrind instruction count in {profile}')
                counts[arm].append(int(summary[1]))
                hashes[arm].append({path.name: digest(path) for path in [output, *artifacts]})
                if name == 'gnu-implib-1024' and arm not in records:
                    records[arm] = import_library_records(implib)
                if 'short-1024' in name:
                    imports_text = run(['llvm-readobj', '--coff-imports', output]).stdout.decode()
                    names = re.findall(r'^  Name: (.+)$', imports_text, re.M)
                    descriptor_orders[arm].append(names)
                    expected = [f'library{index}.dll' for index in range(8)]
                    expected = expected_orders.get(name, expected)
                    if name.endswith('reversed') or 'umbrella' in name:
                        if calibration or arm == 'baseline' and name.endswith('reversed'):
                            if names not in [expected, reverse_dlls]:
                                raise RuntimeError(f'Unexpected known-baseline descriptor order: {names}')
                            expected = names
                        elif arm == 'baseline':
                            expected = reverse_dlls
                    if names != expected or len(re.findall(r'^  Symbol:', imports_text, re.M)) != 1024:
                        raise RuntimeError(f'{name}/{arm}: incorrect import descriptors or missing imports: {names}')
        delta = statistics.median((candidate / baseline - 1) * 100 for baseline, candidate in
                                  zip(counts['baseline'], counts['candidate']))
        stable = all(all(value == hashes[arm][0] for value in hashes[arm]) for arm in binaries)
        equal = hashes['baseline'][0] == hashes['candidate'][0]
        instruction_pass = abs(delta) < 1 if calibration else delta < 1
        report['cases'][name] = {'instructions': counts, 'output_sha256': hashes,
                                 'paired_median_percent': delta, 'outputs_equal': equal,
                                 'outputs_stable': stable, 'intentional_semantic_change': semantic_change,
                                 'instruction_gate_applies': True,
                                 'pass': stable and instruction_pass and (equal or (semantic_change is not None and not calibration))}
        if any(descriptor_orders.values()):
            report['cases'][name]['descriptor_orders'] = descriptor_orders
            report['cases'][name]['required_import_count'] = 1024
            report['cases'][name]['required_candidate_descriptor_order'] = expected_orders.get(
                name, [f'library{index}.dll' for index in range(8)])
        if records:
            report['cases'][name]['emitted_records'] = records
            report['cases'][name]['emitted_record_delta'] = {
                key: records['candidate'][key] - value for key, value in records['baseline'].items()}
        print(f'{name}: {delta:+.4f}% instructions; equal={equal}; semantic-change={semantic_change is not None}',
              flush=True)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    if not report['cases']:
        parser.error('no cases selected')
    if not all(case['pass'] for case in report['cases'].values()):
        raise SystemExit('PE audit performance/output qualification failed; see report.json')


if __name__ == '__main__':
    main()
