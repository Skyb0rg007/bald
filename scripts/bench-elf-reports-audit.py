#!/usr/bin/env python3
"""Qualify ELF reports and GNU INSERT neighbors with paired instruction counts."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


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
    valgrind = '/workspace/tooling/valgrind/usr/bin/valgrind'
    library = Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if library.is_dir():
        env['VALGRIND_LIB'] = str(library)
    helper_path = Path(__file__).with_name('bench-current-audit.py')
    spec = importlib.util.spec_from_file_location('audit_helpers', helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def assemble(name, text):
        source = root / (name + '.s')
        source.write_text(text + '\n.section .note.GNU-stack,"",@progbits\n')
        run(['llvm-mc', '-triple=x86_64-linux-gnu', '-filetype=obj', source, '-o', root / (name + '.o')])

    functions = '.section .text._start,"ax",@progbits\n.globl _start\n_start: ret\n'
    functions += ''.join(f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}: ret\n' for i in range(2000))
    assemble('functions', functions)
    many = '.text\n.globl _start\n_start: ret\n' + ''.join(
        f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}: ret\n' for i in range(8300))
    assemble('functions-many', many)
    (root / 'insert.ld').write_text('SECTIONS { .audit (READONLY) : { BYTE(0x41) } } INSERT AFTER .text;\n')
    assemble('dynamic-main', '.text\n.globl _start\n_start: call foo\nret\n.data\n.quad datum\n')
    assemble('provider', '.text\n.globl foo\n.type foo,@function\nfoo: ret\n.data\n.globl datum\ndatum: .quad 1\n')
    run(['ld.lld', '-shared', 'provider.o', '-soname', 'provider.so', '-o', 'provider.so'])
    assemble('main', '.text\n.globl _start\n_start:\n' + ''.join(f'call f{i}\n' for i in range(64)) + 'ret\n')
    members = []
    for i in range(64):
        name = f'member{i}'
        assemble(name, f'.text\n.globl f{i}\nf{i}: ret\n')
        members.append(name + '.o')
    (root / 'archive.a').unlink(missing_ok=True)
    run(['llvm-ar', 'rcs', 'archive.a', *members])
    cases = {
        'lld-map': {'args': ['functions.o', '-Map=report.txt'], 'inputs': ['functions.o'],
                    'scope': 'requested map output', 'driver': 'ld.lld', 'report': True},
        'lld-archive-stats': {'args': ['main.o', 'archive.a', 'archive.a', '--print-archive-stats=report.txt'],
                              'inputs': ['main.o', 'archive.a'], 'scope': 'requested archive statistics',
                              'driver': 'ld.lld', 'report': True},
        'gnu-insert-many-sections': {'args': ['functions-many.o', '-T', 'insert.ld'],
                                    'inputs': ['functions-many.o', 'insert.ld'], 'driver': 'bald',
                                    'scope': 'ordinary link with INSERT and 8,300 function sections'},
        'gnu-insert-relocations': {'args': ['dynamic-main.o', 'provider.so', '-T', 'insert.ld',
                                          '--dynamic-linker=/lib64/ld-linux-x86-64.so.2'],
                                  'inputs': ['dynamic-main.o', 'provider.so', 'insert.ld'], 'driver': 'bald',
                                  'scope': 'INSERT dynamic relocation section repair', 'output_change': True},
    }
    selected = args.case or list(cases)
    if any(name not in cases for name in selected):
        parser.error(f'unknown control; choose from {list(cases)}')
    binaries = {arm: getattr(args, arm).resolve() for arm in ('baseline', 'candidate')}
    calibration = digest(binaries['baseline']) == digest(binaries['candidate'])
    report = {
        'source_baseline': args.baseline_revision, 'source_candidate': args.candidate_revision,
        'scope': 'Requested report work and GNU INSERT neighbors; general common-path controls are separate.',
        'pairs': 3, 'instruction_budget_percent_strict': 1, 'same_binary_calibration': calibration,
        'threads': 1, 'cache': 'disabled', 'fork': 'disabled',
        'assembler': run(['llvm-mc', '--version']).stdout.decode().splitlines()[:2],
        'harness_sha256': {Path(__file__).name: digest(__file__), helper_path.name: digest(helper_path)},
        'binaries': {}, 'source_trees': {}, 'cases': {},
    }
    for arm, binary in binaries.items():
        original = getattr(args, arm + '_original')
        provenance = {'path': str(binary), 'sha256': digest(binary)}
        if original:
            assert helper.allocated_sections(binary) == helper.allocated_sections(original), arm
            provenance.update(original_path=str(original.resolve()), original_sha256=digest(original),
                              allocated_sections_unchanged=True)
        report['binaries'][arm] = provenance
        source = getattr(args, arm + '_source')
        if source:
            report['source_trees'][arm] = helper.source_digest(source.resolve())
        folder = root / arm
        folder.mkdir(exist_ok=True)
        for name in ('bald', 'ld.lld'):
            driver = folder / name
            driver.unlink(missing_ok=True)
            driver.symlink_to(binary)

    def relocation_sections_valid():
        data = (root / 'image').read_bytes()
        offset = struct.unpack_from('<Q', data, 40)[0]
        stride, count, strings = struct.unpack_from('<HHH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride) for i in range(count)]
        names_header = headers[strings]
        names = data[names_header[4]:names_header[4] + names_header[5]]
        sections = {names[h[0]:names.index(b'\0', h[0])].decode(): h for h in headers}
        if any(name not in sections for name in ('.rela.plt', '.rela.dyn', '.dynamic')):
            return False
        header = sections['.dynamic']
        tags = dict(struct.iter_unpack('<QQ', data[header[4]:header[4] + header[5]]))
        return (tags.get(23), tags.get(2), tags.get(8)) == (
            sections['.rela.plt'][3], sections['.rela.plt'][5], sections['.rela.dyn'][5])

    for name in selected:
        case = cases[name]
        counts = {arm: [] for arm in binaries}
        outputs = {arm: [] for arm in binaries}
        reports = {arm: [] for arm in binaries}
        report_sizes = {arm: [] for arm in binaries}
        valid = {arm: [] for arm in binaries}
        for pair in range(3):
            arms = ('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')
            for arm in arms:
                profile = root / f'{name}-{pair}-{arm}.cg'
                command = [root / arm / case['driver'], '--no-fork', '--threads=1', *case['args'], '-o', 'image']
                result = run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *command])
                (root / f'{name}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
                count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
                assert count > 0
                counts[arm].append(count)
                outputs[arm].append(digest(root / 'image'))
                text = (root / 'report.txt').read_text() if case.get('report') else ''
                reports[arm].append(digest(root / 'report.txt') if case.get('report') else None)
                report_sizes[arm].append(len(text.encode()))
                if name == 'lld-map':
                    valid[arm].append(text.splitlines()[0].split() == ['VMA', 'LMA', 'Size', 'Align', 'Out', 'In', 'Symbol']
                                      and 'functions.o:(.text.f1999)' in text)
                elif name == 'lld-archive-stats':
                    valid[arm].append(text == 'members\textracted\tarchive\n64\t64\tarchive.a\n64\t0\tarchive.a\n')
                elif name == 'gnu-insert-relocations':
                    valid[arm].append(relocation_sections_valid())
                else:
                    valid[arm].append(True)
        delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
        stable = all(len(set(values)) == 1 for values in [*outputs.values(), *reports.values()])
        equal = len(set(outputs['baseline'] + outputs['candidate'])) == 1
        gate = ((abs(delta) < 1 if calibration else delta < 1) and stable
                and (equal or (not calibration and case.get('output_change', False))))
        if not calibration:
            gate = gate and all(valid['candidate'])
        report['cases'][name] = {
            'scope': case['scope'], 'arguments': case['args'],
            'input_sha256': {path: digest(root / path) for path in case['inputs']},
            'instructions': counts, 'output_sha256': outputs, 'report_sha256': reports,
            'report_bytes': report_sizes, 'report_semantics_correct': valid,
            'outputs_equal': equal, 'outputs_stable_per_arm': stable,
            'paired_median_percent': delta, 'pass': gate,
            'intentional_report_change': not calibration and case.get('report', False),
            'intentional_output_change': not calibration and case.get('output_change', False),
        }
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(f'{name}: {delta:+.6f}%; ELF equality={equal}; pass={gate}', flush=True)
    if not all(value['pass'] for value in report['cases'].values()):
        raise SystemExit('Performance qualification failed; see report.json')


if __name__ == '__main__':
    main()
