#!/usr/bin/env python3
"""Archive immutable PE qualification inputs and independently audit matched counters."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import tarfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def archive(source, destination):
    assert not destination.exists(), 'preserve previous evidence'
    with tarfile.open(destination, 'w:gz') as stream:
        stream.add(source, arcname=source.name)
    return {'path': destination.name, 'sha256': digest(destination), 'original': str(source)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shipping', required=True, type=int)
    parser.add_argument('--initial-only', action='store_true')
    args = parser.parse_args()
    output = Path(__file__).resolve().parent / 'results/correctness-oldest10-2026-10-29/pe'
    output.mkdir(parents=True, exist_ok=True)
    if args.initial_only:
        index = output / 'initial-evidence.json'
        evidence = json.loads(index.read_text()) if index.exists() else []
        for source in sorted(Path('/tmp').glob('bald-oldest10-pe-*')):
            if source.name.startswith('bald-oldest10-pe-shipping') and not source.name.startswith(('bald-oldest10-pe-shipping1-', 'bald-oldest10-pe-shipping2-')):
                continue
            destination = output / (source.name + ('.tar.gz' if source.is_dir() else '.gz'))
            if destination.exists():
                continue
            if source.is_dir():
                evidence.append(archive(source, destination))
            elif source.is_file():
                destination.write_bytes(gzip.compress(source.read_bytes(), mtime=0))
                evidence.append({'path': destination.name, 'sha256': digest(destination), 'original': str(source)})
        save(output / 'initial-evidence.json', evidence)
        return
    label = 'shipping' + str(args.shipping)
    observations, cells, routes_audit, raw = [], [], {}, []
    counts = {'cold': 0, 'actual_null': 0, 'actual_patch': 0}
    for frontend in ['native', 'universal']:
        directory = Path(f'/tmp/bald-oldest10-pe-{label}-{frontend}-performance')
        report = json.loads((directory / 'report.json').read_text())
        assert report['pairs'] == 15 and report['counter'] == 'instructions:u' and len(report['rows']) == 16
        assert report['cpu'] == 31
        for row in report['rows']:
            medians = {arm: sorted(row['samples'][arm])[7] for arm in ['baseline', 'candidate']}
            cells.append({'frontend': frontend, 'case': row['case'], 'medians': medians,
                          'strict_1_percent_pass': medians['candidate'] * 100 < medians['baseline'] * 101,
                          'percent_change': 100 * (medians['candidate'] / medians['baseline'] - 1)})
            for arm in ['baseline', 'candidate']:
                assert len(row['samples'][arm]) == 15
                for pair, expected in enumerate(row['samples'][arm]):
                    counter = directory / row['case'] / f'{pair}-{arm}.perf'
                    lines = [line for line in counter.read_text().splitlines() if line and not line.startswith('#')]
                    assert len(lines) == 1
                    fields = lines[0].split(',')
                    assert int(fields[0]) == expected > 0 and fields[2] == 'instructions:u' and fields[4] == '100.00'
                    stderr = (directory / row['case'] / f'{pair}-{arm}.stderr').read_text()
                    if row['case'].startswith('null-'):
                        assert 'bald: null-link:' in stderr
                        counts['actual_null'] += 1
                    elif row['case'].startswith('retained-edit-'):
                        assert 'bald: patch-link:' in stderr and 'bald: pe-patch-proof:' in stderr
                        counts['actual_patch'] += 1
                    else:
                        counts['cold'] += 1
                    observations.append({'frontend': frontend, 'case': row['case'], 'arm': arm, 'pair': pair,
                                         'count': expected, 'raw_sha256': digest(counter), 'running_percent': fields[4]})
        shutil.copyfile(directory / 'report.json', output / f'{label}-{frontend}-performance-report.json')
        raw.append(archive(directory, output / f'{label}-{frontend}-performance.tar.gz'))
        functional = Path(f'/tmp/bald-oldest10-pe-{label}-{frontend}-routes.jsonl')
        records = [json.loads(line) for line in functional.read_text().splitlines()]
        assert {row['harness_sha256'] for row in records} == {digest(Path(__file__).with_name('test-correctness-oldest10-pe.py'))}
        retained = [row for row in records if row['test'].endswith('test_F1302_null_retained_edit_and_high_word_change_match_fresh')]
        assert len(retained) == 22 and all(row['status'] == 0 for row in retained)
        assert sum('bald: null-link:' in row['stderr'] for row in retained) == 6
        assert sum('bald: patch-link:' in row['stderr'] and 'bald: pe-patch-proof:' in row['stderr'] for row in retained) == 2
        log = Path(f'/tmp/bald-oldest10-pe-{label}-{frontend}.log').read_text()
        assert 'Ran 8 tests in ' in log and log.rstrip().endswith('OK')
        for offset in [0, 11]:
            rows = retained[offset:offset + 11]
            for start in [0, 3, 6]:
                assert rows[start]['sha256'] == rows[start + 1]['sha256'] == rows[start + 2]['sha256']
            assert len({rows[index]['sha256'] for index in [0, 3, 6]}) == 3
            assert rows[9]['sha256'] == rows[10]['sha256'] != rows[6]['sha256']
        routes_audit[frontend] = {'total_link_routes': len(records), 'actual_null': 6, 'actual_patch': 2,
                                 'fresh_bytes_equal': True, 'high_word_changes_change_image': True,
                                 'harness_sha256': sorted({row['harness_sha256'] for row in records})}
        for source in [functional, Path(f'/tmp/bald-oldest10-pe-{label}-{frontend}.log')]:
            destination = output / (source.name + '.gz')
            destination.write_bytes(gzip.compress(source.read_bytes(), mtime=0))
        raw.append(archive(Path(f'/tmp/bald-oldest10-pe-{label}-{frontend}-fixtures'), output / f'{label}-{frontend}-fixtures.tar.gz'))
    prior = []
    inherited = ['test_debug_name_flag_and_strip_edits_match_fresh', 'test_section_class_symbol_uses_group_start_after_merge']
    for frontend in ['native', 'universal']:
        for suite, expected in [('oldest20', 'Ran 8 tests'), ('f574', 'Ran 23 tests'),
                                ('round2', '54/54 differential pairs passed'), ('f1166', 'Ran 1 test'),
                                ('f1208', 'Ran 1 test'), ('symbol-audit', 'Ran 21 tests')]:
            path = Path(f'/tmp/bald-oldest10-pe-{label}-prior-{suite}-{frontend}.log')
            text = path.read_text()
            assert expected in text, (suite, frontend)
            if suite == 'symbol-audit':
                baseline = Path(f'/tmp/bald-oldest10-pe-baseline-symbol-audit-{frontend}.log').read_text()
                assert text.count('FAIL: ') == baseline.count('FAIL: ') == 2
                assert 'FAILED (failures=2)' in text and 'FAILED (failures=2)' in baseline
                assert all('FAIL: ' + name + ' ' in text and 'FAIL: ' + name + ' ' in baseline for name in inherited)
            elif suite != 'round2':
                assert text.rstrip().endswith('OK'), (suite, frontend)
            destination = output / (path.name + '.gz')
            destination.write_bytes(gzip.compress(path.read_bytes(), mtime=0))
            prior.append({'frontend': frontend, 'suite': suite, 'result': 'inherited_two_failures' if suite == 'symbol-audit' else 'passed',
                          'path': destination.name, 'sha256': digest(destination)})
    if args.shipping >= 4:
        for frontend in ['native', 'universal']:
            suffix = 'elf-native' if frontend == 'native' else frontend
            path = Path(f'/tmp/bald-oldest10-pe-{label}-prior-insert-leading-{suffix}.log')
            text = path.read_text()
            assert 'Ran 2 tests' in text and text.rstrip().endswith('OK')
            destination = output / (path.name + '.gz')
            destination.write_bytes(gzip.compress(path.read_bytes(), mtime=0))
            prior.append({'frontend': frontend, 'suite': 'insert-F1370-F1371', 'result': 'passed',
                          'path': destination.name, 'sha256': digest(destination)})
    assert len(cells) == 32 and len(observations) == 960
    assert counts == {'cold': 720, 'actual_null': 180, 'actual_patch': 60}
    binaries = {}
    for arm, name in [('baseline', 'baseline-artifacts.json'), ('candidate', label + '-artifacts.json')]:
        manifest = output.parent / name
        data = json.loads(manifest.read_text())
        verified = {}
        for name, entry in data['binaries'].items():
            source = Path(entry['path'])
            assert digest(source) == entry['sha256']
            verified[name] = {'sha256': entry['sha256'], 'bytes': source.stat().st_size}
        binaries[arm] = {'manifest': manifest.name, 'manifest_sha256': digest(manifest),
                         'source_commit': data['source_commit'], 'binaries': verified}
    save(output / (label + '-counter-audit.json'), {'observations': observations, 'route_counts': counts, 'all_unmultiplexed': True})
    save(output / (label + '-functional-route-audit.json'), routes_audit)
    save(output / (label + '-all-five-audit.json'), binaries)
    artifacts = {path.name: {'sha256': digest(path), 'bytes': path.stat().st_size} for path in output.iterdir()
                 if path.is_file() and label in path.name and not path.name.endswith('-qualification.json')}
    save(output / (label + '-qualification.json'), {'artifacts': artifacts, 'status': 'passed' if all(row['strict_1_percent_pass'] for row in cells) else 'failed',
         'ids': ['F1302'], 'performance_cells': cells, 'observations': len(observations),
         'maximum_percent_change': max(row['percent_change'] for row in cells), 'raw_archives': raw,
         'manifests': binaries, 'functional_method_count_per_frontend': 8, 'prior_regressions': prior,
         'inherited_symbol_audit_failures': inherited})
    print(label, '32 cells, 960 matched positive unmultiplexed counters; full byte identities and retained routes audited')


if __name__ == '__main__':
    main()
