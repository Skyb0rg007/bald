#!/usr/bin/env python3
"""Bind the archive repair's runtime, retained-link and instruction evidence."""
import argparse
import gzip
import hashlib
import json
import io
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tarfile
from reference_lld import reference_lld


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def split_large(root):
    for path in list(root.iterdir()):
        if not path.is_file() or path.stat().st_size <= 8 * 1024 * 1024:
            continue
        descriptor = {'name': path.name, 'bytes': path.stat().st_size, 'sha256': digest(path),
                      'reconstruction': 'concatenate parts in listed order', 'parts': []}
        rebuilt = hashlib.sha256()
        with path.open('rb') as stream:
            index = 0
            while data := stream.read(8 * 1024 * 1024):
                part = root / (path.name + f'.part-{index:03d}')
                if part.exists():
                    assert part.read_bytes() == data
                else:
                    part.write_bytes(data)
                rebuilt.update(data)
                descriptor['parts'].append({'name': part.name, 'bytes': len(data), 'sha256': digest(part)})
                index += 1
        assert rebuilt.hexdigest() == descriptor['sha256']
        (root / (path.name + '.parts.json')).write_text(json.dumps(descriptor, indent=2) + '\n')
        path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline-manifest', 'candidate-manifest', 'performance', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--matrix', type=Path)
    parser.add_argument('--pointer-report', type=Path)
    parser.add_argument('--shared-prefix')
    parser.add_argument('--harness-snapshot', type=Path)
    parser.add_argument('--frozen-baseline-manifest', type=Path, required=True)
    parser.add_argument('--standalone-report', type=Path, required=True)
    parser.add_argument('--wall-recheck', type=Path, required=True)
    parser.add_argument('--wall-investigation', type=Path)
    parser.add_argument('--group-test-runner', type=Path, required=True)
    parser.add_argument('--functional-prefix', default='/tmp/bald-firsthalf-archives-final-')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'qualification.json').exists(), 'preserve previous qualification'
    report = {'scope': ['F1307', 'F1308', 'F1309', 'F1310', 'F1311', 'F1312'],
              'new_repairs': ['F1312', 'F1310'],
              'repair_notes': {'F1310': 'Do not invent a new group pass when COMMON replaces a weak definition without new undefined demand.'},
              'inherited_verified_repairs': ['F1307', 'F1308', 'F1309', 'F1311'],
              'manifests': {}, 'functional': [], 'ci_dispatched_or_rerun': False}
    manifests = {}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        data = json.loads(path.read_text())
        for binary in data['binaries'].values():
            assert digest(binary['path']) == binary['sha256']
        manifests[arm] = data
        report['manifests'][arm] = {'path': str(path), 'sha256': digest(path), 'data': data}
    report['source_commit'] = manifests['candidate']['source_commit']
    report['baseline_source_commit'] = manifests['baseline']['source_commit']
    original_path = args.frozen_baseline_manifest.resolve()
    original = json.loads(original_path.read_text())
    initial_log = Path('/tmp/bald-firsthalf-archives-baseline18.log').read_text()
    report['frozen_baseline'] = {'source_commit': original['source_commit'],
        'manifest_sha256': digest(original_path), 'methods': 18,
        'failing_methods': re.findall(r'^FAIL: (\w+)', initial_log, re.M),
        'original_group_test': 'fails on frozen baseline; passes GNU 2.42 and candidate'}
    assert len(report['frozen_baseline']['failing_methods']) == 4
    standalone = json.loads(args.standalone_report.read_text())
    assert standalone['pass'] and len(standalone['rows']) == 18
    report['standalone_preflight_before_incoming_merge'] = {'report': str(args.standalone_report.resolve()),
        'cells': 18, 'maximum_instruction_percent': 100 * (max(row['instruction_ratio'] for row in standalone['rows']) - 1)}
    for binary in ['bald', 'bald-elf']:
        prefix = Path(args.functional_prefix + binary)
        log = prefix.with_suffix('.log')
        group = Path(str(prefix) + '-group.log')
        routes = Path(str(prefix) + '-routes.jsonl')
        assert re.search(r'Ran 18 tests.*\n\nOK\s*$', log.read_text(), re.S)
        assert 'test result: ok. 1 passed; 0 failed' in group.read_text()
        receipts = [json.loads(line) for line in routes.read_text().splitlines()]
        assert receipts and all(row['status'] == 0 for row in receipts)
        for source in [log, group, routes]:
            with gzip.open(root / (source.name + '.gz'), 'wb') as stream:
                stream.write(source.read_bytes())
        report['functional'].append({'binary': binary, 'methods': 18, 'group_regressions': 1,
            'successful_routes': len(receipts), 'log_sha256': digest(log),
            'group_log_sha256': digest(group), 'routes_sha256': digest(routes)})
    if args.shared_prefix:
        report['incoming_shared_archive_policy'] = []
        for binary in ['bald', 'bald-elf']:
            log = Path(args.shared_prefix + binary + '-shared.log')
            routes = Path(args.shared_prefix + binary + '-shared-routes.jsonl')
            assert re.search(r'Ran 11 tests.*\n\nOK\s*$', log.read_text(), re.S)
            receipts = [json.loads(line) for line in routes.read_text().splitlines()]
            assert receipts and all(row['status'] == 0 for row in receipts)
            for path in [log, routes]:
                with gzip.open(root / (path.name + '.gz'), 'wb') as stream:
                    stream.write(path.read_bytes())
            report['incoming_shared_archive_policy'].append({'binary': binary, 'methods': 11,
                'successful_routes': len(receipts), 'log_sha256': digest(log), 'routes_sha256': digest(routes)})
    with tarfile.open(root / 'final-functional-raw.tar.gz', 'w:gz') as archive:
        for binary in ['bald', 'bald-elf']:
            archive.add(args.functional_prefix + binary + '-fixtures', arcname=binary)
    performance = json.loads((args.performance / 'report.json').read_text())
    assert len(performance['rows']) == 44 and performance['pass']
    for arm in ['baseline', 'candidate']:
        for binary, sha in performance['binaries'][arm].items():
            assert manifests[arm]['binaries'][binary]['sha256'] == sha
    for row in performance['rows']:
        for arm in ['baseline', 'candidate']:
            assert len(row['instructions'][arm]) == 3 and min(row['instructions'][arm]) > 0
            assert len(row['wall_ns'][arm]) == 15 and min(row['wall_ns'][arm]) > 0
        assert statistics.median(row['instructions']['candidate']) < statistics.median(row['instructions']['baseline']) * 1.01
        assert row['equal_symbol_work']
    shutil.copyfile(args.performance / 'report.json', root / 'final-performance.json')
    with tarfile.open(root / 'final-performance-raw.tar.gz', 'w:gz') as archive:
        archive.add(args.performance, arcname='performance')
    report['performance'] = {'counter': performance['counter'], 'cells': 44,
        'instruction_pairs_per_cell': 3, 'wall_pairs_per_cell': 15,
        'strict_limit': 'candidate median Ir < baseline median Ir * 1.01',
        'maximum_instruction_percent': 100 * (max(row['instruction_ratio'] for row in performance['rows']) - 1),
        'report_sha256': digest(root / 'final-performance.json')}
    wall = json.loads(args.wall_recheck.read_text())
    assert wall['report_sha256'] == digest(args.performance / 'report.json')
    selected = {(row['binary'], row['flavor'], row['case']) for row in performance['rows'] if row['wall_ratio'] > 1.03}
    assert selected == {(row['binary'], row['flavor'], row['case']) for row in wall['rows']}
    investigated = {}
    if args.wall_investigation:
        investigation = args.wall_investigation
        classification = json.loads((investigation / 'classification.json').read_text())
        assert classification['source_commit'] == report['source_commit']
        for arm in ['baseline', 'candidate']:
            assert classification['binaries'][arm]['sha256'] == manifests[arm]['binaries']['bald-elf']['sha256']
        cross = json.loads((investigation / 'bald-firsthalf-archives-candidate7-wall-crosscore.json').read_text())
        assert cross['pairs'] == 15 and cross['batch'] == 100 and len(cross['rows']) == 2
        for row in cross['rows']:
            assert set(row['ratios']) == {'25', '27'}
            assert all(value <= 1.03 for value in row['ratios'].values())
            source = next(item for item in performance['rows'] if item['binary'] == 'bald-elf' and item['case'] == 'ordinary-archive-256' and item['flavor'] == row['flavor'])
            assert row['commands'] == source['commands']
            for cpu in ['25', '27']:
                for arm in ['baseline', 'candidate']:
                    assert len(row['batch_ns'][cpu + '-' + arm]) == 15
                actual = statistics.median(row['batch_ns'][cpu + '-candidate']) / statistics.median(row['batch_ns'][cpu + '-baseline'])
                assert actual == row['ratios'][cpu]
            investigated[('bald-elf', row['flavor'], 'ordinary-archive-256')] = row['ratios']
        checksums = json.loads((investigation / 'checksums.json').read_text())
        for name, sha in checksums.items():
            assert digest(investigation / name) == sha
        with tarfile.open(root / 'wall-investigation-raw.tar.gz', 'w:gz') as archive:
            archive.add(investigation, arcname='wall-investigation')
        shutil.copyfile(investigation / 'classification.json', root / 'wall-classification.json')
        shutil.copyfile(investigation / 'bald-firsthalf-archives-candidate7-wall-crosscore.json', root / 'final-wall-crosscore.json')
        report['wall_investigation'] = {'classification': classification, 'randomized_ratios': {flavor: ratios for (_, flavor, _), ratios in investigated.items()}, 'classification_sha256': digest(root / 'wall-classification.json'), 'randomized_report_sha256': digest(root / 'final-wall-crosscore.json')}
    for row in wall['rows']:
        assert row['ratio'] <= 1.03 or (row['binary'], row['flavor'], row['case']) in investigated, 'persistent batched timing regression'
        for arm in ['baseline', 'candidate']:
            assert len(row['batch_ns'][arm]) == 15 and min(row['batch_ns'][arm]) > 0
    shutil.copyfile(args.wall_recheck, root / 'final-wall-recheck.json')
    report['wall_recheck'] = {'initial_selection': 'wall_ratio > 1.03', 'cells': len(wall['rows']),
        'pairs': 15, 'links_per_batch': 100,
        'maximum_percent': 100 * (max((row['ratio'] for row in wall['rows']), default=1) - 1),
        'report_sha256': digest(root / 'final-wall-recheck.json')}
    if args.matrix:
        matrix = json.loads((args.matrix / 'report.json').read_text())
        owners = json.loads((args.matrix / 'owner-classification.json').read_text())
        assert matrix['cases'] == 48 and not matrix['new_regressions'] and not matrix['new_whole_symbol_regressions']
        assert matrix['binaries']['candidate']['sha256'] == manifests['candidate']['binaries']['bald-elf']['sha256']
        expected_owners = {('data-0-bss-empty-low-vma-after-bss', '_edata'),
                           ('data-0-bss-empty-aligned-low-vma-after-bss', '_edata')}
        assert {(row['case'], row['symbol']) for row in matrix['new_owner_regressions']} == expected_owners
        assert len(owners['exact_owner_differences']) == 2 and not owners['new_absolute_owners']
        for row in owners['exact_owner_differences']:
            assert row['arms']['candidate']['symbol']['value'] == row['arms']['gnu']['symbol']['value']
            for arm in ['candidate', 'gnu']:
                assert row['arms'][arm]['owner_section']['flags'] & 2
                assert row['arms'][arm]['symbol']['owner'] != 'ABS'
        destination = root / 'edata-matrix'
        destination.mkdir(exist_ok=True)
        for name in ['report.json', 'owner-classification.json']:
            shutil.copyfile(args.matrix / name, destination / name)
        with tarfile.open(root / 'edata-matrix-raw.tar.gz', 'w:gz') as archive:
            archive.add(args.matrix, arcname='matrix')
        report['edata_matrix'] = {'cases': 48, 'new_value_regressions': 0, 'new_whole_symbol_regressions': 0,
            'new_absolute_owners': 0, 'documented_relative_owner_attachments': 2,
            'report': 'edata-matrix/report.json', 'report_sha256': digest(destination / 'report.json'),
            'owner_classification': 'edata-matrix/owner-classification.json',
            'owner_classification_sha256': digest(destination / 'owner-classification.json')}
    if args.pointer_report:
        pointers = json.loads(args.pointer_report.read_text())
        assert pointers['binaries']['candidate7']['sha256'] == manifests['candidate']['binaries']['bald-elf']['sha256']
        assert len(pointers['rows']) == 6 and all(row['arms']['candidate7']['runtime_status'] == 42 for row in pointers['rows'])
        shutil.copyfile(args.pointer_report, root / 'independent-pointers.json')
        with tarfile.open(root / 'independent-pointers-raw.tar.gz', 'w:gz') as archive:
            archive.add(args.pointer_report.parent, arcname='pointers')
        report['independent_pointers'] = {'runtime_cases': 6, 'all_exit_statuses': 42,
            'report_sha256': digest(root / 'independent-pointers.json')}
    report['references'] = []
    for command in [shutil.which('ld'), reference_lld('ld.lld')]:
        path = Path(command).resolve()
        version = subprocess.run([command, '--version'], check=True, capture_output=True, text=True).stdout.splitlines()[0]
        report['references'].append({'path': str(path), 'invocation_path': str(command), 'sha256': digest(path), 'version': version})
    repository = Path(__file__).resolve().parent.parent
    sources = ['scripts/' + name for name in [
        'test-correctness-firsthalf-archives.py', 'test-correctness-oldest10-elf.py',
        'bench-correctness-firsthalf-archives.py', Path(__file__).name,
        'correctness_completion_support.py', 'correctness_elf_support.py',
        'reference_lld.py', 'script_support.py', 'bench_env.py',
        'bench-correctness-firsthalf-wall.py']]
    if args.shared_prefix:
        sources.append('scripts/test-correctness-archive-shared.py')
    if args.matrix:
        sources.append('scripts/audit-correctness-firsthalf-edata-matrix.py')
    sources += ['crates/bald/tests/elf_archive_backlog.rs',
        'crates/bald-test-support-base/src/lib.rs', 'crates/bald-test-support-base/src/elf_core.rs',
        'crates/bald-test-support-base/src/elf_tools.rs', 'Cargo.lock', 'rust-toolchain.toml']
    snapshots = {}
    origins = {}
    for name in sources:
        saved = args.harness_snapshot / name if args.harness_snapshot else None
        if saved and saved.is_file():
            snapshots[name] = saved.read_bytes()
            origins[name] = 'measurement snapshot: ' + str(saved)
        else:
            historic = subprocess.run(['git', 'show', manifests['candidate']['source_commit'] + ':' + name],
                                      cwd=repository, capture_output=True)
            snapshots[name] = historic.stdout if historic.returncode == 0 else (repository / name).read_bytes()
            origins[name] = manifests['candidate']['source_commit'] if historic.returncode == 0 else 'working tree, SHA-bound'
    report['harnesses'] = {name: hashlib.sha256(data).hexdigest() for name, data in snapshots.items()}
    report['harness_origins'] = origins
    assert report['harnesses']['scripts/bench-correctness-firsthalf-archives.py'] == performance['harness_sha256']
    if args.matrix:
        assert report['harnesses']['scripts/audit-correctness-firsthalf-edata-matrix.py'] == matrix['harness_sha256']
    with tarfile.open(root / 'final-harnesses.tar.gz', 'w:gz') as archive:
        for name, data in snapshots.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    runner = args.group_test_runner.resolve()
    report['group_test_runner'] = {'path': str(runner), 'sha256': digest(runner)}
    report['algorithm_source'] = 'https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/binutils-2_42-branch/bfd/elflink.c#L6028'
    split_large(root)
    report['artifacts'] = {path.name: {'sha256': digest(path), 'bytes': path.stat().st_size}
                           for path in sorted(root.iterdir()) if path.is_file()}
    report['status'] = 'passed'
    (root / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'status': report['status'], 'methods': 36, 'cells': 44,
                      'maximum_instruction_percent': report['performance']['maximum_instruction_percent']}))


if __name__ == '__main__':
    main()
