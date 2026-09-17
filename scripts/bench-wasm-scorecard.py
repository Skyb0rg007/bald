#!/usr/bin/env python3
"""Repeatable Wasm scorecard over generated and captured manifests (Linux).

Preparation is separate. Every requested cell stays in the coverage report,
including failed/unsupported arms. Confidence intervals resample paired rounds;
independent confirmation must support a win before it is called confirmed.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import subprocess
import statistics
import sys

import bench_stats
import wasm_benchmark_suite as suite
from wasm_measure import regressions


def merge_manifests(paths):
    merged = {'scope': 'Combined explicitly supplied Wasm benchmark manifests',
              'arms': {}, 'environment': {}, 'input_sha256': {}, 'cases': []}
    names = set()
    for path in paths:
        manifest = json.loads(path.read_text())
        for field in ('arms', 'environment', 'input_sha256'):
            for key, value in manifest.get(field, {}).items():
                if key in merged[field] and merged[field][key] != value:
                    raise ValueError(f'conflicting {field} entry: {key}')
                merged[field][key] = value
        for case in manifest['cases']:
            if case['name'] in names:
                raise ValueError(f'duplicate workload: {case["name"]}')
            names.add(case['name'])
            merged['cases'].append(case)
        merged['input_sha256'][str(path.resolve())] = hashlib.sha256(path.read_bytes()).hexdigest()
    merged['source_scopes'] = [json.loads(p.read_text())['scope'] for p in paths]
    return merged



def validate_grid(manifest, threads, report):
    expected = {(case['name'], n) for case in manifest['cases'] for n in threads}
    actual = [(case['name'], case['threads']) for case in report['cases']]
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError('measurement coverage does not match the requested case/thread matrix')


def summarize(reports, reference, arms, baseline=None, bootstraps=4000):
    result = {'passes': {}, 'confirmed_comparisons': [], 'failures': []}
    expected = None
    identities, output_hashes = {}, {}
    instruction_events = set()
    for stage, report in reports.items():
        if report.get('status') != 'completed':
            raise ValueError(f'{stage}: incomplete measurement report')
        for path, digest in report.get('fingerprints', {}).items():
            if identities.setdefault(path, digest) != digest:
                raise ValueError(f'input or tool changed between passes: {path}')
        cells, comparisons, coverage, strata = set(), {}, [], {}
        for row in report['cases']:
            key = (row['name'], row['threads'])
            if key in cells:
                raise ValueError(f'duplicate result cell: {key}')
            cells.add(key)
            states = {arm: row['preflight'].get(arm, {}).get('status', 'not-configured') for arm in arms}
            coverage.append({'case': key[0], 'threads': key[1], 'arms': states,
                             'metadata': row.get('metadata', {})})
            if states[reference] != 'passed':
                result['failures'].append(f'{stage}: {key}: reference {states[reference]}')
            for arm, preflight in row['preflight'].items():
                if preflight['status'] == 'passed':
                    digest = preflight.get('output_sha256')
                    if output_hashes.setdefault((*key, arm), digest) != digest:
                        raise ValueError(f'{key}: {arm}: output changed between passes')
            values = row['results']
            instruction_events.update('instructions' if 'total_instructions' in value else 'instructions:u'
                                      for value in values.values())
            if len(instruction_events) > 1:
                raise ValueError('instruction events differ across arms/passes')
            if baseline:
                if not {reference, baseline} <= values.keys():
                    result['failures'].append(f'{stage}: {key}: missing baseline measurement')
                else:
                    result['failures'].extend(f'{stage}: {key}: {failure}' for failure in
                                              regressions({'cell': values[baseline]}, {'cell': values[reference]}))
                    if values[baseline]['output_sha256'] != values[reference]['output_sha256']:
                        result['failures'].append(f'{stage}: {key}: baseline output bytes differ')
            if reference not in values:
                continue
            for arm in arms:
                if arm == reference or arm not in values:
                    continue
                old, new = values[arm], values[reference]
                for item in (old, new):
                    inclusive = any(k in item for k in ('total_instructions', 'median_total_instructions', 'total_counter_running_percent'))
                    if inclusive and not all(k in item for k in ('total_instructions', 'median_total_instructions', 'total_counter_running_percent')):
                        raise ValueError(f'{stage}: {key}: incomplete total instruction records')
                    for metric in ('elapsed_seconds', 'instructions', *(('total_instructions',) if inclusive else ())):
                        if len(item[metric]) != report['samples_per_metric'] or any(
                                not math.isfinite(x) or x <= 0 for x in item[metric]):
                            raise ValueError(f'{stage}: {key}: invalid samples')
                        if statistics.median(item[metric]) != item['median_'+metric]:
                            raise ValueError(f'{stage}: {key}: recorded median differs from samples')
                    if item['output_bytes'] <= 0:
                        raise ValueError(f'{stage}: {key}: invalid output size')
                    if len(item['counter_running_percent']) != report['samples_per_metric'] or any(
                            not math.isfinite(x) or x < 99 for x in item['counter_running_percent']):
                        raise ValueError(f'{stage}: {key}: incomplete counters')
                    if inclusive and (len(item['total_counter_running_percent']) != report['samples_per_metric'] or any(
                            not math.isfinite(x) or x < 99 for x in item['total_counter_running_percent'])):
                        raise ValueError(f'{stage}: {key}: incomplete total counters')
                inclusive = 'median_total_instructions' in new
                if inclusive != ('median_total_instructions' in old):
                    raise ValueError(f'{stage}: {key}: instruction event sets differ')
                point, low, high = bench_stats.paired_ratio(old['elapsed_seconds'], new['elapsed_seconds'],
                                                           f'{stage}:{key}:{arm}', bootstraps)
                comparison = {'case': key[0], 'threads': key[1], 'competitor': arm,
                              'reference_over_competitor': point, 'ci95': [low, high],
                              'classification': 'win' if high < 1 else 'loss' if low > 1 else 'inconclusive',
                              'reference_ms': new['median_elapsed_seconds'] * 1000,
                              'competitor_ms': old['median_elapsed_seconds'] * 1000,
                              'instruction_ratio': new['median_instructions'] / old['median_instructions'],
                              'output_size_ratio': new['output_bytes'] / old['output_bytes']}
                comparison['instruction_guard_event'] = 'instructions' if inclusive else 'instructions:u'
                if inclusive:
                    comparison['total_instruction_ratio'] = new['median_total_instructions'] / old['median_total_instructions']
                comparisons[(key[0], key[1], arm)] = comparison
                metadata = row.get('metadata', {})
                for dimension in ('all', 'family', 'language', 'width', 'mode', 'population'):
                    value = 'all' if dimension == 'all' else str(metadata.get(dimension, 'unclassified'))
                    strata.setdefault((arm, key[1], dimension, value), []).append(
                        (old['elapsed_seconds'], new['elapsed_seconds']))
        if expected is not None and cells != expected:
            raise ValueError('confirmation case/thread coverage differs from primary')
        expected = cells
        aggregate = []
        for (arm, threads, dimension, value), pairs in sorted(strata.items()):
            point, low, high = bench_stats.aggregate_paired_ratio(pairs, f'{stage}:{arm}:{threads}:{dimension}:{value}',
                                                                 bootstraps=bootstraps)
            aggregate.append({'competitor': arm, 'threads': threads, 'dimension': dimension, 'stratum': value,
                              'comparable_cells': len(pairs), 'reference_over_competitor': point,
                              'ci95': [low, high]})
        result['passes'][stage] = {'coverage': coverage, 'comparisons': list(comparisons.values()),
                                   'aggregates': aggregate}
    if 'confirmation' in result['passes']:
        def index(stage):
            return {(x['case'], x['threads'], x['competitor']): x for x in result['passes'][stage]['comparisons']}
        primary, confirmation = index('primary'), index('confirmation')
        requested = {(row['case'], row['threads'], arm)
                     for row in result['passes']['primary']['coverage'] for arm in arms if arm != reference}
        for key in sorted(requested):
            a, b = primary.get(key), confirmation.get(key)
            classification = ('unavailable' if a is None or b is None else
                              a['classification'] if a['classification'] == b['classification'] else 'inconclusive')
            result['confirmed_comparisons'].append({'case': key[0], 'threads': key[1], 'competitor': key[2],
                                                     'classification': classification})
    result['status'] = 'failed' if result['failures'] else 'completed'
    return result


def write_markdown(summary, path):
    lines = ['# WebAssembly scorecard', '',
             'Campaign scope: **'+summary.get('campaign_scope', 'unclassified')+'**.', '',
             *(['Preflight only: no timing measurements were taken.', ''] if summary.get('preflight_only') else []),
             'Ratios are reference / competitor; lower is better. Wins require a 95% paired bootstrap interval below 1 in both passes. Missing and failed arms are excluded from speed ratios and retained in coverage.', '',
             'Intervals describe noise on this fixed corpus, not performance on unseen applications.', '',
             '| Pass | Competitor | Threads | Comparable cells | Ratio | 95% interval |',
             '| --- | --- | ---: | ---: | ---: | --- |']
    for stage, data in summary['passes'].items():
        for row in data['aggregates']:
            if row['dimension'] == 'all':
                lines.append(f"| {stage} | {row['competitor']} | {row['threads'] or 'auto'} | {row['comparable_cells']} | {row['reference_over_competitor']:.3f} | {row['ci95'][0]:.3f}–{row['ci95'][1]:.3f} |")
    lines += ['', '## Independent confirmation', '', '| Competitor | Wins | Losses | Inconclusive | Unavailable |',
              '| --- | ---: | ---: | ---: | ---: |']
    for arm in sorted({x['competitor'] for x in summary['confirmed_comparisons']}):
        rows = [x for x in summary['confirmed_comparisons'] if x['competitor'] == arm]
        counts = [sum(x['classification'] == k for x in rows) for k in ('win', 'loss', 'inconclusive', 'unavailable')]
        lines.append('| '+arm+' | '+' | '.join(map(str, counts))+' |')
    lines += ['', '## Coverage exceptions', '']
    for stage, data in summary['passes'].items():
        for row in data['coverage']:
            for arm, status in row['arms'].items():
                if status != 'passed':
                    lines.append(f"- {stage}: {row['case']} / {row['threads'] or 'auto'} / {arm}: {status}")
    lines += ['', 'See summary.json for per-case intervals, strata, exact coverage and baseline guard failures. Raw samples, argv, fingerprints, host controls and traces are in each pass directory.', '']
    path.write_text('\n'.join(lines))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, action='append', required=True)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--readobj', type=Path, required=True)
    p.add_argument('--reference', default='bald')
    p.add_argument('--baseline', help='same-output prior Bald arm; enable 3%% instruction and size guards')
    p.add_argument('--threads', type=int, nargs='+', default=[1, 8, 16, 0])
    p.add_argument('--samples', type=int, default=12)
    p.add_argument('--confirmation-samples', type=int, default=24)
    p.add_argument('--rss-samples', type=int, default=3)
    p.add_argument('--bootstraps', type=int, default=4000)
    p.add_argument('--seed', default='wasm-scorecard-v1')
    p.add_argument('--preflight-only', action='store_true', help='validate coverage/runtime without perf or timing')
    p.add_argument('--smoke', action='store_true', help='fixed six-case CI preflight at 1 and 2 threads; never a performance scorecard')
    p.add_argument('--case', action='append')
    a = p.parse_args()
    if a.smoke:
        if a.case:
            p.error('--smoke owns its fixed case selection')
        a.case, a.threads, a.preflight_only = list(suite.SMOKE), [1, 2], True
    if min(a.samples, a.confirmation_samples, a.bootstraps) < 2 or a.rss_samples < 0:
        p.error('at least two samples/bootstrap draws are required; RSS count must be nonnegative')
    if not a.threads or min(a.threads) < 0 or len(set(a.threads)) != len(a.threads):
        p.error('invalid or duplicate thread counts')
    affinity = sorted(os.sched_getaffinity(0))
    if max(a.threads) > len(affinity):
        p.error('requested workers exceed available CPUs; select an appropriate taskset mask or smaller --threads')
    manifest = merge_manifests(a.manifest)
    manifest['input_sha256'][str(Path(__file__).resolve())] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    policy = Path(suite.__file__).resolve()
    manifest['input_sha256'][str(policy)] = hashlib.sha256(policy.read_bytes()).hexdigest()
    arms = list(manifest['arms'])
    if a.reference not in arms or len(arms) < 2 or (a.baseline and (a.baseline not in arms or a.baseline == a.reference)):
        p.error('select a reference and at least one distinct comparator; baseline must be a distinct configured arm')
    if a.case:
        manifest['cases'] = [c for c in manifest['cases'] if c['name'] in a.case]
        if {c['name'] for c in manifest['cases']} != set(a.case):
            p.error('unknown selected workload')
    if not manifest['cases']:
        p.error('empty corpus')
    if not a.case and not {'bald', 'lld', 'wild', 'reld'} <= set(arms):
        p.error('standard scorecard requires bald, lld, wild and reld arms; use --case for a labelled diagnostic')
    try:
        scope = suite.campaign_scope(manifest['cases'], a.threads, a.samples, a.confirmation_samples,
                                     a.rss_samples, a.bootstraps, selected=bool(a.case), smoke=a.smoke,
                                     preflight=a.preflight_only)
    except ValueError as error:
        p.error(str(error)+'; use prepare-wasm-scorecard.py for the complete suite or --case for a labelled diagnostic')
    a.directory = a.directory.resolve()
    a.directory.mkdir()  # Never reuse a campaign directory.
    (a.directory/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    reports = {}
    for stage, samples in [('primary', a.samples), ('confirmation', a.confirmation_samples)]:
        current = dict(manifest)
        current['cases'] = list(manifest['cases'])
        rng = random.Random(a.seed+stage)
        rng.shuffle(current['cases'])
        path = a.directory/(stage+'-manifest.json')
        path.write_text(json.dumps(current, indent=2)+'\n')
        command = [sys.executable, str(Path(__file__).with_name('bench-wasm-linkers.py')),
                   '--manifest', str(path), '--directory', str(a.directory/stage), '--readobj', str(a.readobj.resolve()),
                   '--threads', *map(str, a.threads), '--samples', str(samples), '--rss-samples', str(a.rss_samples),
                   '--scorecard', '--trace-inputs', '--order-key', a.seed+':'+stage]
        if a.preflight_only:
            command.append('--preflight-only')
        with (a.directory/(stage+'.log')).open('w') as log:
            subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT)
        reports[stage] = json.loads((a.directory/stage/'results.json').read_text())
        validate_grid(manifest, a.threads, reports[stage])
        print(stage, 'completed', flush=True)
        if a.preflight_only:
            break
    summary = summarize(reports, a.reference, arms, None if a.preflight_only else a.baseline, a.bootstraps)
    summary['preflight_only'] = a.preflight_only
    summary['campaign_scope'] = scope
    summary['source_scopes'] = manifest['source_scopes']
    summary['reference'] = a.reference
    summary['seed'] = a.seed
    summary['bootstrap_resamples'] = a.bootstraps
    summary['requested_threads'] = a.threads
    summary['baseline'] = a.baseline
    summary['command'] = [sys.executable, *sys.argv]
    (a.directory/'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    write_markdown(summary, a.directory/'summary.md')
    return int(summary['status'] != 'completed')


if __name__ == '__main__':
    sys.exit(main())
