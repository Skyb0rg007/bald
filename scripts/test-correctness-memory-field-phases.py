#!/usr/bin/env python3
"""Independent, bounded MEMORY field-phase oracle and frozen-image comparison."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from reference_lld import reference_lld

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location('memory_contracts', Path(__file__).with_name('test-correctness-memory-contracts.py'))
CONTRACTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTRACTS)
QEMU = Path('/workspace/backlog-phdr-tools/qemu/usr/bin/qemu-i386-static')
CONFIGS = [(64, False, 'direct'), (64, True, 'include'),
           (32, False, 'include'), (32, True, 'direct')]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, cwd, cache='0'):
    command = list(map(str, command))
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=45,
                            env={**os.environ, 'BALD_CACHE': str(cache), 'LC_ALL': 'C'})
    return dict(command=command, status=result.returncode,
                stdout=result.stdout.decode(errors='replace'),
                stderr=result.stderr.decode(errors='replace'), stderr_hex=result.stderr.hex())


def fixtures():
    # Reference results determine the oracle; labels do not encode assumed values.
    return [
        ('literal', '0x800000', '256', '', ''),
        ('origin-dot', '.', '256', '', ''),
        ('length-dot', '0x800000', '.', '', ''),
        ('origin-implicit-align', 'ALIGN(4096)', '256', '', ''),
        ('length-implicit-align', '0x800000', 'ALIGN(4096) + 64', '', ''),
        ('explicit-align', 'ALIGN(0x800001, 4096)', 'ALIGN(65, 64)', '', ''),
        ('arithmetic', '0x800000 + 3 * 4', '128 + 64', '', ''),
        ('untaken-dot', '1 ? 0x800000 : .', '0 ? . : 256', '', ''),
        ('taken-dot', '1 ? . : 0x800000', '0 ? 256 : .', '', ''),
        ('untaken-error', '1 ? 0x800000 : 1 / 0', '0 ? 1 / 0 : 256', '', ''),
        ('taken-error', '0 ? 0x800000 : 1 / 0', '256', '', ''),
        ('prefix-symbol', 'base', 'span', 'base = 0x800000; span = 256;', ''),
        ('prefix-dot-symbol', 'base', 'span', 'base = .; span = .;', ''),
        ('suffix-symbol', 'base', 'span', '', 'base = 0x800000; span = 256;'),
        ('alias-dot-align', '.', 'ALIGN(4096) + 64', '', 'REGION_ALIAS("selected", FLASH)'),
        ('prior-region', 'ORIGIN(BASE) + LENGTH(BASE)', 'LENGTH(BASE) + 64', '', ''),
        ('missing-region', 'ORIGIN(missing)', 'LENGTH(missing)', '', ''),
        ('lazy-align-dot', '1 ? ALIGN(4096) : .', '0 ? ORIGIN(BASE) : ALIGN(4096) + 64', '', ''),
        ('defined-prefix-dot', 'DEFINED(base) ? 0x800000 : 0x900000', 'DEFINED(base) ? 256 : 128', 'base = .;', ''),
        ('defined-alias-dot', 'DEFINED(dot_alias) ? 0x800000 : dot_alias', '0 ? dot_alias : 256', 'base = .; dot_alias = base;', ''),
    ]


def folding_fixtures():
    return [
        ('untaken-align', '1 ? 0x800000 : ALIGN(4096)', '0 ? ALIGN(4096) : 256', '', ''),
        ('short-circuit-align', '0x800000 + (0 && ALIGN(4096))', '256 + (1 || ALIGN(4096))', '', ''),
        ('prefix-align-symbol', 'base', 'span', 'base = ALIGN(4096); span = ALIGN(4096) + 64;', ''),
        ('defined-prefix-align', 'DEFINED(base) ? 0x800000 : 0', 'DEFINED(dot_alias) ? 256 : 0', 'base = ALIGN(4096); dot_alias = base;', ''),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--baseline-manifest', type=Path, default=Path('/workspace/all-open-evidence/upstream-baseline-manifest.json'))
    parser.add_argument('--candidate-manifest', type=Path, default=Path('/workspace/all-open-evidence/combined-shipping-manifest.json'))
    parser.add_argument('--binary', choices=['bald', 'bald-elf'], default='bald-elf')
    parser.add_argument('--reference-only', action='store_true')
    parser.add_argument('--suite', choices=['core', 'folding', 'all'], default='all')
    parser.add_argument('--gate-candidate-only', action='store_true', help='Preserve historical baseline failures while gating only the supplied candidate')
    args = parser.parse_args()
    work = args.out.resolve()
    work.mkdir(parents=True, exist_ok=True)
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    expected = {'core': 208, 'folding': 16, 'all': 224}[args.suite]
    report = dict(harness_sha256=digest(Path(__file__)), axis_policy='20 core fixtures times two dialects times four paired configurations; three warning fixtures add suppressed/fatal policies. Four folding probes times two dialects times two configurations (64full/direct,32partial/INCLUDE). Raw partial e_entry recorded separately from MEMORY scope.',
                  expected_cells=expected, references={}, manifests={}, rows=[], qemu_sha256=digest(QEMU))
    report['metadata_decoder_sha256'] = digest(Path(CONTRACTS.__file__))
    arms = {}
    for mode, path in refs.items():
        report['references'][mode] = dict(path=str(path), sha256=digest(path), version=run([path, '--version'], work)['stdout'].strip())
    if not args.reference_only:
        for label, manifest_path in [('baseline', args.baseline_manifest), ('candidate', args.candidate_manifest)]:
            manifest = json.loads(manifest_path.read_text())
            binary = manifest['binaries'][args.binary]
            assert digest(Path(binary['path'])) == binary['sha256']
            report['manifests'][label] = manifest
            arms[label] = {}
            for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
                directory = work / label / mode
                directory.mkdir(parents=True, exist_ok=True)
                link = directory / name
                if not link.exists():
                    link.symlink_to(binary['path'])
                assert digest(link) == binary['sha256']
                arms[label][mode] = link
    for bits in [32, 64]:
        source = '.globl _start\n.text\n_start: ' + ('mov $7,%edi; mov $60,%eax; syscall\n' if bits == 64 else 'mov $7,%ebx; mov $1,%eax; int $0x80\n')
        (work / f'input{bits}.s').write_text(source)
        assert run(['as', f'--{bits}', f'input{bits}.s', '-o', f'input{bits}.o'], work)['status'] == 0
    (work / 'consume.ld').write_text('ENTRY(_start) SECTIONS { .text 0x400000 : { *(.text) } .query 0x401000 : { *(.query) } /DISCARD/ : { *(.data .bss .note.GNU-stack) } }')
    selected = ([] if args.suite == 'folding' else fixtures()) + ([] if args.suite == 'core' else folding_fixtures())
    folding_labels = {item[0] for item in folding_fixtures()}
    for label, origin, length, prefix, suffix in selected:
        policies = ['normal', 'suppressed', 'fatal'] if label in ['origin-implicit-align', 'missing-region', 'lazy-align-dot'] else ['normal']
        target = 'selected' if label == 'alias-dot-align' else 'FLASH'
        body = (f'{prefix} MEMORY {{ BASE : ORIGIN = 0x800000, LENGTH = 65536 '
                f'FLASH : ORIGIN = ({origin}), LENGTH = ({length}) '
                'RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 } '
                f'{suffix} PHDRS {{ text PT_LOAD FLAGS(5); }} '
                'ENTRY(_start) SECTIONS { .text 0x400000 : { *(.text) } >RAM :text '
                f'.query 0x401000 : {{ QUAD(ORIGIN({target})); QUAD(LENGTH({target})); }} >RAM :text '
                '/DISCARD/ : { *(.data .bss .note.GNU-stack) } }')
        for mode in refs:
            configurations = [(64, False, 'direct'), (32, True, 'include')] if label in folding_labels else CONFIGS
            for bits, partial, route in configurations:
                for policy in policies:
                    index = len(report['rows'])
                    directory = work / f'cell-{index:03}'
                    directory.mkdir(exist_ok=True)
                    (directory / 'body.ld').write_text(body)
                    (directory / 'layout.ld').write_text(body if route == 'direct' else 'INCLUDE "body.ld"')
                    row = dict(label=label, mode=mode, bits=bits, partial=partial, route=route, policy=policy, script=body, records={}, mismatches=[], incidental_observations=[])
                    records = [('reference', refs[mode], None)]
                    for arm in arms:
                        records += [(arm + '-fresh', arms[arm][mode], None),
                                    (arm + '-warm', arms[arm][mode], directory / (arm + '-cache')),
                                    (arm + '-retained', arms[arm][mode], directory / (arm + '-cache'))]
                    for actor, binary, cache in records:
                        output = directory / (actor.replace('-retained', '-warm') + '.elf')
                        if actor.endswith('-retained'):
                            previous = output.read_bytes() if output.exists() else None
                        else:
                            output.write_bytes(b'publication sentinel\n')
                            previous = output.read_bytes()
                        is_ref = actor == 'reference'
                        options = ([] if is_ref else ['--no-fork', '--threads=1']) if mode == 'gnu' else (['--threads=1'] if is_ref else ['--no-fork', '--threads=1'])
                        if policy == 'suppressed':
                            options += ['--no-warnings']
                        elif policy == 'fatal':
                            options += ['--fatal-warnings']
                        command = [binary, *options, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', *(['-r'] if partial else []), '-T', 'layout.ld', work / f'input{bits}.o', '-o', output]
                        result = run(command, directory, cache or '0')
                        if cache:
                            result['cache_published'] = cache.exists()
                            result['cache_sha256'] = digest(cache) if cache.exists() else None
                        result['publication_unchanged_on_failure'] = (output.read_bytes() if output.exists() else None) == previous if result['status'] else None
                        if result['status'] == 0:
                            data = output.read_bytes()
                            result['sha256'] = hashlib.sha256(data).hexdigest()
                            result['elf'] = CONTRACTS.elf(data)
                            result['query'] = list(struct.unpack('<QQ', bytes.fromhex(result['elf']['sections']['.query']['bytes'])))
                            consumer = output
                            if partial:
                                consumer = output.with_suffix('.consumer')
                                linked = run([refs[mode], *(['--threads=1'] if mode == 'lld' else []), '-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-T', work / 'consume.ld', output, '-o', consumer], directory)
                                result['consumer_link'] = linked
                                if linked['status']:
                                    raise AssertionError(linked)
                                result['consumer_elf'] = CONTRACTS.elf(consumer.read_bytes())
                            result['native_exit'] = run(([QEMU] if bits == 32 else []) + [consumer], directory)['status']
                            assert result['native_exit'] == 7, (label, actor, result)
                        row['records'][actor] = result
                    reference = row['records']['reference']
                    for actor, actual in row['records'].items():
                        if actor == 'reference':
                            continue
                        def scoped(record):
                            metadata = record.get('elf')
                            if metadata and partial:
                                metadata = {key: value for key, value in metadata.items() if key != 'entry'}
                            return record['status'] == 0, metadata, record.get('query'), record.get('consumer_elf'), record.get('native_exit')
                        if partial and reference.get('elf', {}).get('entry') != actual.get('elf', {}).get('entry'):
                            row['incidental_observations'].append(actor + ': partial e_entry differs (outside field-evaluation scope)')
                        if scoped(reference) != scoped(actual):
                            row['mismatches'].append(actor + ': acceptance/artifact/native differs')
                        for marker in ['invalid origin', 'invalid length', 'not declared']:
                            if reference['stderr'].count(marker) != actual['stderr'].count(marker):
                                row['mismatches'].append(actor + ': warning count differs: ' + marker)
                        if actual['status'] and not actual['publication_unchanged_on_failure']:
                            row['mismatches'].append(actor + ': failed link modified prior output')
                        if actor.endswith('-retained') and actual['status'] == 0:
                            warm = row['records'][actor.replace('-retained', '-warm')]
                            if actual['sha256'] != warm.get('sha256'):
                                row['mismatches'].append(actor + ': retained output bytes differ from warm generation')
                    report['rows'].append(row)
                    if len(report['rows']) % 16 == 0:
                        print(json.dumps(dict(completed=len(report['rows']), mismatches=sum(bool(r['mismatches']) for r in report['rows']))), flush=True)
    assert len(report['rows']) == report['expected_cells']
    report['actual_cells'] = len(report['rows'])
    report['mismatching_cells'] = sum(bool(row['mismatches']) for row in report['rows'])
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ['actual_cells', 'mismatching_cells']}), flush=True)
    return any(any(error.startswith('candidate-') for error in row['mismatches']) for row in report['rows']) if args.gate_candidate_only else bool(report['mismatching_cells'])


if __name__ == '__main__':
    sys.exit(main())
