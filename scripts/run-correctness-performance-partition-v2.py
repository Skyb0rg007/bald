#!/usr/bin/env python3
"""Versioned partition driver; measurements require a separate explicit GO."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from correctness_perf_protocol_v2 import FROZEN_MEASURER, FROZEN_PARTITION, WRAPPER, apply_policy, digest, policy_record


def main():
    spec = importlib.util.spec_from_file_location('frozen_partition_v1', FROZEN_PARTITION)
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--owner', choices=original.PARTITIONS, required=True)
    parser.add_argument('--images-root', type=Path)
    parser.add_argument('--baseline-manifest', type=Path, default=Path('/workspace/all-open-evidence/upstream-baseline-manifest.json'))
    parser.add_argument('--candidate-manifest', type=Path, required=True)
    parser.add_argument('--output-root', type=Path, required=True)
    parser.add_argument('--stage', choices=['all', 'primary', 'extra'], default='all')
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    controls = original.PARTITIONS[args.owner]
    inherited = apply_policy(os.environ)
    metadata = policy_record(inherited)
    print(json.dumps(dict(owner=args.owner, controls=controls, cells=len(controls) * 12,
                          measurement_protocol=metadata, execute=args.execute)), flush=True)
    if not args.execute:
        return
    assert args.images_root is not None
    baseline = json.loads(args.baseline_manifest.read_text())
    candidate = json.loads(args.candidate_manifest.read_text())
    assert baseline['source'] == original.BASE_SOURCE
    records = dict(owner=args.owner, controls=controls, baseline_manifest=baseline,
                   candidate_manifest=candidate, helper_sha256=digest(FROZEN_MEASURER),
                   provider_sha256=digest(FROZEN_MEASURER.with_name('correctness_parser_controls.py')),
                   driver_v2_sha256=digest(Path(__file__)), measurement_protocol=metadata, runs=[])
    for name in ['bald', 'bald-elf']:
        for tag, manifest in [('base', baseline), ('cand', candidate)]:
            record = manifest['binaries'][name]
            image = args.images_root / name / tag / 'ld.lld'
            assert digest(Path(record['path'])) == digest(image) == record['sha256']
            assert image.with_name('ld').resolve() == image.resolve()
    destination = args.output_root / args.owner
    destination.mkdir(parents=True, exist_ok=True)
    for index, seed in enumerate(original.SEEDS):
        if args.stage == 'primary' and index or args.stage == 'extra' and not index:
            continue
        for name in ['bald', 'bald-elf']:
            output = destination / name / seed
            output.parent.mkdir(parents=True, exist_ok=True)
            command = [sys.executable, str(WRAPPER), '--baseline', baseline['binaries'][name]['path'],
                       '--candidate', candidate['binaries'][name]['path'], '--out', str(output),
                       '--baseline-source', baseline['source'], '--candidate-source', candidate['source'],
                       '--rng-seed', seed, '--suite', 'all-open', '--controls', ','.join(controls),
                       '--symbols', '1,10000' if not index else '10000', '--pairs', '3',
                       '--compress-profiles', '--immutable-binary-root', str(args.images_root / name),
                       '--comparison-scope', 'Forced-purge-work V2; identical purge_delay0 both arms; integrated upstream b6 versus final source. No general default-latency claim.']
            if index:
                command.append('--fresh-only')
            start = time.time()
            print(json.dumps(dict(starting=name, seed=seed)), flush=True)
            with output.with_suffix('.log').open('w') as stream:
                result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT)
            report_path = output / 'report.json'
            report = json.loads(report_path.read_text()) if report_path.exists() else {'cases': []}
            expected = len(controls) * (4 if not index else 1)
            records['runs'].append(dict(binary=name, seed=seed, status=result.returncode,
                                        expected_cells=expected, actual_cells=len(report['cases']),
                                        seconds=time.time() - start, command=command, report=str(report_path),
                                        failures=[row for row in report['cases'] if not row['passes_instruction_budget'] or not row['passes_stability_budget']]))
            temporary = destination / 'qualification.tmp'
            temporary.write_text(json.dumps(records, indent=2) + '\n')
            temporary.replace(destination / 'qualification.json')
            print(json.dumps(dict(completed=name, seed=seed, status=result.returncode,
                                  cells=len(report['cases']), failed_cells=len(records['runs'][-1]['failures']))), flush=True)
    assert all(run['status'] == 0 and run['expected_cells'] == run['actual_cells'] and not run['failures'] for run in records['runs']), 'V2 failures retained; see qualification.json and raw reports'


if __name__ == '__main__':
    main()
