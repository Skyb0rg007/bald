#!/usr/bin/env python3
"""Complete Wasm or RISC-V scaling, reusing the maintained backend scorecards.

Physical-core widths share one affinity mask; SMT and automatic policy use
all allowed logical CPUs. No workload or width selectors: a publication must
cover the whole corpus and topology-derived grid. Preparation is untimed.
"""
from __future__ import annotations

import argparse
import collections
import csv
import importlib.util
import json
import math
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys

import bench_manifest
import bench_stats
import wasm_benchmark_suite

SCRIPTS = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def topology(cpus=None, sysfs=Path('/sys/devices/system/cpu')):
    rows = []
    for cpu in sorted(os.sched_getaffinity(0) if cpus is None else cpus):
        root = sysfs / f'cpu{cpu}' / 'topology'
        rows.append(dict(cpu=cpu, core=int((root / 'core_id').read_text()),
                         socket=int((root / 'physical_package_id').read_text())))
    return rows


def configurations(rows):
    cores = {}
    for row in sorted(rows, key=lambda r: r['cpu']):
        cores.setdefault((row['socket'], row['core']), row['cpu'])
    physical = sorted(cores.values())
    logical = sorted(row['cpu'] for row in rows)
    if not physical or len(logical) != len(set(logical)):
        raise ValueError('empty or duplicate CPU topology')
    widths = sorted({n for n in (1, 4, 8, 16, 32, len(physical)) if n <= len(physical)})
    result = [dict(name=f't{n}', threads=n, policy='matched-physical', affinity=physical) for n in widths]
    if len(logical) > len(physical):
        result.append(dict(name=f't{len(logical)}-smt', threads=len(logical), policy='matched-smt', affinity=logical))
    result.append(dict(name='auto', threads=0, policy='automatic', affinity=logical))
    return result


def validate_commands(backend, manifest, arms):
    for arm, config in arms.items():
        command = config['command'] if backend == 'wasm' else config
        if arm == 'reld' and '--engine=reld' not in command:
            raise ValueError('Reld must explicitly use --engine=reld')
        for case in manifest['cases']:
            if backend == 'wasm' and arm not in case['arguments']:
                raise ValueError(f"{case['name']}: comparator {arm} has no command")
            arguments = command + (case['arguments'][arm] if backend == 'wasm' else case['arguments'])
            switches = [arg for arg in arguments if arg.startswith(('--threads=', '--thread-count='))]
            if len(switches) != 1 or switches[0] not in ('--threads={threads}', '--thread-count={threads}'):
                raise ValueError(f"{case['name']}/{arm}: exactly one thread placeholder is required")
        if backend == 'wasm' and any(k in config.get('environment', {}) for k in ('RAYON_NUM_THREADS', 'BALD_THREADS')):
            raise ValueError('arm environment overrides worker policy')
    if any(k in manifest.get('environment', {}) for k in ('RAYON_NUM_THREADS', 'BALD_THREADS')):
        raise ValueError('manifest environment overrides worker policy')


def validate_cells(rows, names, threads):
    actual = [(row.get('name', row.get('case')), row['threads']) for row in rows]
    expected = {(name, threads) for name in names}
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError('incomplete or duplicate many-core coverage')


def validate_samples(value, samples):
    inclusive = any(key in value for key in ('total_instructions', 'median_total_instructions', 'total_counter_running_percent'))
    if inclusive and not all(key in value for key in ('total_instructions', 'median_total_instructions', 'total_counter_running_percent')):
        raise ValueError('incomplete total instruction records')
    for field in ('elapsed_seconds', 'instructions', *(('total_instructions',) if inclusive else ())):
        observations = value[field]
        if len(observations) != samples or any(not math.isfinite(x) or x <= 0 for x in observations):
            raise ValueError('invalid or incomplete timing/counter samples')
        if statistics.median(observations) != value['median_' + field]:
            raise ValueError('sample median mismatch')
    counters = value['counter_running_percent']
    if len(counters) != samples or any(not math.isfinite(x) or x < 99 for x in counters):
        raise ValueError('incomplete hardware counters')
    if inclusive:
        counters = value['total_counter_running_percent']
        if len(counters) != samples or any(not math.isfinite(x) or x < 99 for x in counters):
            raise ValueError('incomplete total hardware counters')
    if len(value['max_rss_kib']) != 3 or any(not math.isfinite(x) or x <= 0 for x in value['max_rss_kib']):
        raise ValueError('incomplete RSS samples')


def scorecard_failures(report):
    """Only completed measurements may carry failed qualification guards."""
    status, failures = report.get('status'), report.get('failures', [])
    if status not in ('completed', 'failed') or (status == 'failed') != bool(failures):
        raise ValueError('incomplete or inconsistent scorecard status')
    return failures


def inspect_reports(directory, backend, manifest, configs, samples, confirmation_samples):
    """Require every cell and reconcile provenance and output hashes globally."""
    wasm = load('bench-wasm-scorecard')
    riscv = load('bench-riscv')
    names = [case['name'] for case in manifest['cases']]
    metadata = {case['name']: case.get('metadata', {}) for case in manifest['cases']}
    identities, output_hashes, comparisons, aggregates = {}, {}, [], []
    instruction_events = set()
    failures = []
    for config in configs:
        root = directory / config['name']
        if backend == 'wasm':
            reports = {stage: json.loads((root / stage / 'results.json').read_text())
                       for stage in ('primary', 'confirmation')}
            arms = list(manifest['arms'])
            checked = wasm.summarize(reports, 'bald', arms,
                                     baseline='before' if 'before' in arms else None,
                                     bootstraps=4000)
            failures.extend(f'{config["name"]}: {failure}' for failure in scorecard_failures(checked))
            confirmed = checked['confirmed_comparisons']
            indexes = {stage: {(r['case'], r['threads'], r['competitor']): r
                               for r in checked['passes'][stage]['comparisons']}
                       for stage in ('primary', 'confirmation')}
            confirmed = [dict(row, **{stage: index.get((row['case'], row['threads'], row['competitor']))
                                      for stage, index in indexes.items()}) for row in confirmed]
            for stage, report in reports.items():
                report['cells'] = report['cases']
        else:
            report = json.loads((root / 'report.json').read_text())
            failures.extend(f'{config["name"]}: {failure}' for failure in scorecard_failures(report))
            reports = report['passes']
            arms = list(report['arms'])
            confirmed = riscv.summarize(reports, arms)
            for stage_report in reports.values():
                stage_report['fingerprints'] = {p: v['sha256'] for p, v in report['identities'].items()}
                stage_report['affinity'] = report['affinity']
        if set(reports) != {'primary', 'confirmation'}:
            raise ValueError('incomplete measurement passes')
        for stage, report in reports.items():
            validate_cells(report['cells'], names, config['threads'])
            if report['affinity'] != config['affinity']:
                raise ValueError('measured CPU affinity differs from campaign plan')
            for path, digest in report['fingerprints'].items():
                if identities.setdefault(path, digest) != digest:
                    raise ValueError(f'input/tool changed across configurations: {path}')
            count = samples if stage == 'primary' else confirmation_samples
            pairs = collections.defaultdict(list)
            for row in report['cells']:
                name = row.get('name', row.get('case'))
                values = row['results']
                if 'bald' not in values:
                    raise ValueError(f'{config["name"]}/{name}: Bald unavailable')
                for arm, value in values.items():
                    validate_samples(value, count)
                    instruction_events.add('instructions' if 'total_instructions' in value else 'instructions:u')
                    if len(instruction_events) != 1:
                        raise ValueError('instruction events differ across widths/passes')
                digest = values['bald']['output_sha256']
                if output_hashes.setdefault(name, digest) != digest:
                    raise ValueError(f'Bald output differs across widths/passes: {name}')
                # Never mix full LTO, ThinLTO and ordinary native-object links.
                mode = metadata[name].get('mode', 'non-lto')
                population = mode if 'lto' in mode and mode != 'non-lto' else 'non-lto'
                for arm in arms:
                    if arm != 'bald' and arm in values:
                        pairs[(arm, population)].append((values[arm]['elapsed_seconds'], values['bald']['elapsed_seconds']))
            for (arm, population), observations in pairs.items():
                point, low, high = bench_stats.aggregate_paired_ratio(
                    observations, f'{config["name"]}:{stage}:{arm}:{population}', bootstraps=4000)
                aggregates.append(dict(configuration=config['name'], policy=config['policy'], stage=stage,
                                       competitor=arm, population=population, cells=len(observations),
                                       bald_over_competitor=point, ci95=[low, high]))
        comparisons.extend(dict(row, configuration=config['name'], policy=config['policy']) for row in confirmed)
    changed = [path for path, digest in identities.items()
               if not Path(path).is_file() or bench_manifest.sha256(Path(path), fresh=True) != digest]
    if changed:
        raise ValueError(f'inputs/tools changed during campaign: {changed}')
    return dict(schema='bald.many-core.v1', status='failed' if failures else 'completed', failures=failures, backend=backend, configurations=configs, workloads=len(names),
                cells_per_pass=len(names)*len(configs), samples=samples, confirmation_samples=confirmation_samples,
                comparisons=comparisons, aggregates=aggregates, verified_input_files=len(identities),
                bald_output_sha256=output_hashes)


def markdown(summary):
    lines = [f'# {summary["backend"]} many-core scorecard', '',
             f'{summary["workloads"]} workloads; {summary["cells_per_pass"]} cells in each independent pass. '
             f'{summary["samples"]}/{summary["confirmation_samples"]} paired samples; 3 RSS samples; 4,000 bootstrap resamples.', '',
             'Wins require a 95% interval below parity in both passes. Unsupported arms stay unavailable. '
             'Automatic policy and SMT are separate from matched physical-core scaling. '
             'Every Bald output is identical across widths and passes. LTO populations remain separate.', '',
             '| Configuration | Competitor | Wins | Losses | Inconclusive | Unavailable |',
             '|---|---|---:|---:|---:|---:|']
    for config in summary['configurations']:
        rows = [r for r in summary['comparisons'] if r['configuration'] == config['name']]
        for arm in sorted({r['competitor'] for r in rows}):
            counts = collections.Counter(r['classification'] for r in rows if r['competitor'] == arm)
            lines.append(f'| {config["name"]} | {arm} | '+ ' | '.join(str(counts[k]) for k in ('win','loss','inconclusive','unavailable'))+' |')
    lines += ['', 'Confirmation geometric mean speedups, separated by compilation mode:', '',
              '| Configuration | Competitor | Population | Comparable cells | Competitor/Bald [95% CI] |',
              '|---|---|---|---:|---:|']
    for row in summary['aggregates']:
        if row['stage'] == 'confirmation':
            low, high = row['ci95']
            lines.append(f'| {row["configuration"]} | {row["competitor"]} | {row["population"]} | {row["cells"]} | '
                         f'{1/row["bald_over_competitor"]:.3f}× [{1/high:.3f}, {1/low:.3f}] |')
    if summary.get('failures'):
        lines += ['', 'Qualification failed; measured comparisons above do not clear these guards:', '']
        lines.extend(f'- {failure}' for failure in summary['failures'])
    return '\n'.join(lines)+'\n'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--backend', choices=('wasm', 'riscv'), required=True)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--arms', type=Path, help='RISC-V commands; Wasm commands are in the manifest')
    p.add_argument('--readobj', type=Path, help='Wasm llvm-readobj')
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--samples', type=int, default=12)
    p.add_argument('--confirmation-samples', type=int, default=24)
    p.add_argument('--preflight-only', action='store_true')
    p.add_argument('--summarize', action='store_true', help='audit and publish an existing complete campaign without timing')
    a = p.parse_args()
    if a.samples < 12 or a.confirmation_samples < 24:
        p.error('at least 12/24 samples are required')
    manifest = json.loads(a.manifest.read_text())
    if a.backend == 'wasm':
        wasm_benchmark_suite.require_cases(manifest['cases'], exact=True)
        if not a.readobj:
            p.error('Wasm requires --readobj')
    else:
        load('bench-riscv').require_cases(manifest['cases'])
        if not a.arms:
            p.error('RISC-V requires --arms')
    arms = manifest['arms'] if a.backend == 'wasm' else json.loads(a.arms.read_text())
    validate_commands(a.backend, manifest, arms)
    rows = topology()
    configs = configurations(rows)
    directory = a.directory.resolve()
    if a.summarize:
        plan = json.loads((directory/'plan.json').read_text())
        if plan['backend'] != a.backend or plan['configurations'] != configs:
            p.error('backend/topology differs from the saved campaign')
        if plan['samples'] != a.samples or plan['confirmation_samples'] != a.confirmation_samples:
            p.error('sample counts differ from the saved campaign')
        if bench_manifest.changed_file_identities(plan['identities']):
            p.error('campaign inputs or harness changed')
    else:
        directory.mkdir(parents=True, exist_ok=False)
        plan = dict(backend=a.backend, topology=rows, configurations=configs, samples=a.samples,
                    confirmation_samples=a.confirmation_samples, command=sys.argv,
                    host_before=bench_manifest.linux_host_controls(),
                    identities=bench_manifest.file_identities([a.manifest, *([a.arms] if a.arms else []),
                                                              *SCRIPTS.glob('*.py')]))
        write_json(directory/'plan.json', plan)
        governors = {}
        try:
            if not a.preflight_only:
                for row in rows:
                    path = Path(f'/sys/devices/system/cpu/cpu{row["cpu"]}/cpufreq/scaling_governor')
                    governors[str(path)] = path.read_text().strip()
                write_json(directory/'original-governors.json', governors)
                for path in governors:
                    Path(path).write_text('performance')
            for config in configs:
                if bench_manifest.changed_file_identities(plan['identities']):
                    raise ValueError('campaign inputs or harness changed')
                print('starting', a.backend, config['name'], flush=True)
                command = [sys.executable, str(SCRIPTS/f'bench-{a.backend if a.backend == "riscv" else "wasm-scorecard"}.py'),
                           '--manifest', str(a.manifest.resolve()), '--directory', str(directory/config['name']),
                           '--threads', str(config['threads']), '--samples', str(a.samples),
                           '--confirmation-samples', str(a.confirmation_samples)]
                command += ['--readobj', str(a.readobj.resolve())] if a.backend == 'wasm' else ['--arms', str(a.arms.resolve())]
                if a.backend == 'wasm' and 'before' in arms:
                    command += ['--baseline', 'before']
                if a.preflight_only:
                    command.append('--preflight-only')
                with (directory/(config['name']+'.log')).open('w') as log:
                    completed = subprocess.run(['taskset', '-c', ','.join(map(str, config['affinity'])), *command],
                                               stdout=log, stderr=subprocess.STDOUT)
                if completed.returncode:
                    result_path = directory/config['name']/('summary.json' if a.backend == 'wasm' else 'report.json')
                    if a.preflight_only or not result_path.is_file():
                        completed.check_returncode()
                    result = json.loads(result_path.read_text())
                    if not scorecard_failures(result):
                        completed.check_returncode()
                    # Retain failed guards while collecting every planned width.
                    # inspect_reports still rejects missing/invalid measurements.
                    print('qualification guards failed', a.backend, config['name'], flush=True)
        finally:
            for path, original in governors.items():
                Path(path).write_text(original)
            write_json(directory/'restored-governors.json', {path: Path(path).read_text().strip() for path in governors})
            write_json(directory/'host-after.json', bench_manifest.linux_host_controls())
        if a.preflight_only:
            write_json(directory/'preflight.json', dict(status='preflight-completed', configurations=configs))
            return
    summary = inspect_reports(directory, a.backend, manifest, configs, a.samples, a.confirmation_samples)
    if bench_manifest.changed_file_identities(plan['identities']):
        raise ValueError('campaign inputs or harness changed')
    write_json(directory/'summary.json', summary)
    (directory/'summary.md').write_text(markdown(summary))
    with (directory/'comparisons.csv').open('w') as stream:
        writer = csv.writer(stream)
        writer.writerow(['configuration', 'policy', 'case', 'competitor', 'classification', 'stage',
                         'bald_ms', 'competitor_ms', 'bald_over_competitor', 'ci95_low', 'ci95_high'])
        for row in summary['comparisons']:
            for stage in ('primary', 'confirmation'):
                observation = row.get(stage) or {}
                writer.writerow([row[k] for k in ('configuration', 'policy', 'case', 'competitor', 'classification')] +
                                [stage, observation.get('reference_ms', observation.get('bald_ms', '')),
                                 observation.get('competitor_ms', ''),
                                 observation.get('reference_over_competitor', observation.get('ratio', '')),
                                 *observation.get('ci95', ['', ''])])
    print(summary['status'], a.backend, summary['cells_per_pass'], 'cells per pass', flush=True)
    return int(summary['status'] != 'completed')


if __name__ == '__main__':
    def terminated(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, terminated)
    signal.signal(signal.SIGHUP, terminated)
    raise SystemExit(main())
