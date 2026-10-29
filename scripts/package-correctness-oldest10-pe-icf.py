#!/usr/bin/env python3
"""Archive and audit six fixed all-u32 ICF dependency controls."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shipping', type=int, required=True)
    args = parser.parse_args()
    campaign = Path(__file__).resolve().parent / 'results/correctness-oldest10-2026-10-29'
    output = campaign / 'pe-icf' / ('shipping' + str(args.shipping))
    assert not output.exists(), 'preserve previous evidence'
    output.mkdir()
    plan = json.loads((output.parent / 'performance-plan.json').read_text())
    observations, cells, reports, manifests = [], [], [], None
    archive = output / 'raw.tar.gz'
    with tarfile.open(archive, 'w:gz') as raw:
        for frontend in ['native', 'universal']:
            source = Path(f'/tmp/bald-oldest10-pe-icf-shipping{args.shipping}-{frontend}-performance')
            data = json.loads((source / 'report.json').read_text())
            assert data['harness_sha256'] == plan['harness_sha256'] == sha(Path(__file__).with_name('bench-correctness-oldest10-pe-icf.py'))
            assert data['cpu'] == 24 and data['workers'] == 1 and data['pairs'] == 15 and data['counter'] == 'instructions:u'
            assert len(data['preflights']) == 9 and len(data['rows']) == 3
            if manifests is None:
                manifests = data['manifests']
            else:
                assert manifests == data['manifests']
            for preflight in data['preflights']:
                count = int(preflight['case'].split('-')[-1])
                facts = preflight['facts']
                assert preflight['status'] == 0 and facts['wine_exit'] == 42
                assert facts['verified_absolute_values'] == count and facts['verified_movabs_bodies'] == count * 2
                assert facts['distinct_f_representatives'] == count
                assert facts['folded_equal_pairs'] == (0 if preflight['arm'] == 'reference' else count)
            for row in data['rows']:
                orders = row['pair_orders']
                assert len(orders) == 15 and sum(order == ['baseline', 'candidate'] for order in orders) == 8
                assert sum(order == ['candidate', 'baseline'] for order in orders) == 7
                medians = {arm: sorted(row['samples'][arm])[7] for arm in ['baseline', 'candidate']}
                passed = 100 * medians['candidate'] < 101 * medians['baseline']
                cells.append({'frontend': frontend, 'case': row['case'], 'medians': medians,
                              'strict_1_percent_pass': passed, 'percent_change': 100 * (medians['candidate'] / medians['baseline'] - 1)})
                for arm in ['baseline', 'candidate']:
                    assert len(row['samples'][arm]) == 15
                    for pair, expected in enumerate(row['samples'][arm]):
                        path = source / row['case'] / f'{pair}-{arm}.perf'
                        lines = [line for line in path.read_text().splitlines() if line and not line.startswith('#')]
                        assert len(lines) == 1
                        fields = lines[0].split(',')
                        assert int(fields[0]) == expected > 0 and fields[2] == 'instructions:u' and fields[4] == '100.00'
                        stderr = (source / row['case'] / f'{pair}-{arm}.stderr').read_text()
                        assert 'bald: null-link:' not in stderr and 'bald: patch-link:' not in stderr
                        observations.append({'frontend': frontend, 'case': row['case'], 'arm': arm, 'pair': pair,
                                             'count': expected, 'running_percent': fields[4], 'sha256': sha(path),
                                             'raw_member': source.name + '/' + str(path.relative_to(source))})
            shutil.copyfile(source / 'report.json', output / (frontend + '-report.json'))
            reports.append({'path': str((output / (frontend + '-report.json')).resolve()),
                            'raw_archive': str(archive.resolve()), 'raw_prefix': source.name})
            raw.add(source, arcname=source.name)
            smoke = Path(f'/tmp/bald-oldest10-pe-icf-shipping{args.shipping}-smoke-{frontend}')
            if smoke.exists():
                raw.add(smoke, arcname=smoke.name)
    assert len(cells) == 6 and len(observations) == 180
    write(output / 'counter-observations.json', observations)
    write(output / 'raw-leaves.json', {'reports': reports})
    write(output / 'summary.json', {'status': 'passed' if all(cell['strict_1_percent_pass'] for cell in cells) else 'failed',
          'source_commit': manifests['candidate']['data']['source_commit'], 'ids': ['F1302'],
          'unchanged_original_pe_cells': 32, 'supplemental_cells': 6, 'cells': cells,
          'counter': 'instructions:u', 'cpu': 24, 'workers': 1, 'pairs': 15,
          'observations': len(observations), 'all_unmultiplexed': True,
          'pair_order_counts_per_cell': {'baseline_first': 8, 'candidate_first': 7},
          'maximum_percent_change': max(cell['percent_change'] for cell in cells),
          'manifests': manifests, 'harness_sha256': plan['harness_sha256'],
          'archives': {'raw.tar.gz': {'sha256': sha(archive), 'bytes': archive.stat().st_size}},
          'raw_leaves': {'path': 'raw-leaves.json', 'sha256': sha(output / 'raw-leaves.json')},
          'counter_observations': {'path': 'counter-observations.json', 'sha256': sha(output / 'counter-observations.json')}})
    print(args.shipping, len(cells), 'cells', len(observations), 'positive unmultiplexed balanced-pair counters')


if __name__ == '__main__':
    main()
