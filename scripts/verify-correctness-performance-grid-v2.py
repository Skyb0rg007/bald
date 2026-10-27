#!/usr/bin/env python3
"""Strict v2 policy envelope plus every unchanged v1 grid/artifact/budget check."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

from correctness_perf_protocol_v2 import PROTOCOL, WRAPPER, digest, policy_record, validate_policy

V1_PATH = Path(__file__).with_name('verify-correctness-performance-grid.py')
SPEC = importlib.util.spec_from_file_location('strict_grid_v1', V1_PATH)
V1 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V1)
DRIVER = Path(__file__).with_name('run-correctness-performance-partition-v2.py')
COMMON = Path(__file__).with_name('correctness_perf_protocol_v2.py')
VERSIONED_PATHS = {'wrapper': WRAPPER, 'driver': DRIVER, 'common': COMMON,
                   'verifier': Path(__file__)}


def make_plan():
    return {'schema': 2, 'protocol': PROTOCOL, 'measurement_protocol': policy_record({}),
            'v1_plan': V1.make_plan(),
            'versioned_dependencies': {name: digest(path) for name, path in VERSIONED_PATHS.items()},
            'dependency_preparation_paths': {name: str(path) for name, path in VERSIONED_PATHS.items()},
            'original_grid': 'Default allocator-policy source658 grid remains FAILED and separate; no original thresholds or observations are replaced.',
            'interpretation': 'Identical forced eligible purge work; instruction-work comparison under this explicit setup, no general default-production latency claim.'}


def validate_report_policy(report, expected):
    validate_policy(report.get('measurement_protocol'), expected)


def policy_errors(root, plan):
    errors = []
    for owner in V1.PARTITIONS:
        qualification = root / owner / 'qualification.json'
        try:
            document = json.loads(qualification.read_text())
            validate_report_policy(document, plan['measurement_protocol'])
            if document.get('driver_v2_sha256') != plan['versioned_dependencies']['driver']:
                raise ValueError('V2 driver hash differs or is absent')
        except (OSError, ValueError, TypeError, KeyError) as error:
            errors.append(str(qualification) + ': ' + str(error))
        for binary in V1.BINARY_NAMES:
            for seed in V1.SEEDS:
                path = root / owner / binary / seed / 'report.json'
                try:
                    validate_report_policy(json.loads(path.read_text()), plan['measurement_protocol'])
                except (OSError, ValueError, TypeError, KeyError) as error:
                    errors.append(str(path) + ': ' + str(error))
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true')
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--reports-root', type=Path)
    parser.add_argument('--baseline-manifest', type=Path)
    parser.add_argument('--candidate-manifest', type=Path)
    parser.add_argument('--candidate-source')
    parser.add_argument('--images-root', type=Path)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if args.prepare:
        V1.require(not args.plan.exists(), 'refusing to overwrite prepared v2 plan')
        args.plan.parent.mkdir(parents=True, exist_ok=True)
        args.plan.write_text(json.dumps(make_plan(), indent=2) + '\n')
        print(json.dumps(dict(prepared=str(args.plan), protocol=PROTOCOL, cells=348, measurements_run=False)))
        return 0
    V1.require(all([args.reports_root, args.baseline_manifest, args.candidate_manifest,
                    args.candidate_source, args.images_root, args.out]), 'explicit roots/manifests/source/output required')
    plan = json.loads(args.plan.read_text())
    try:
        V1.require(plan['schema'] == 2 and plan['protocol'] == PROTOCOL, 'v2 plan protocol differs')
        V1.require(set(plan['versioned_dependencies']) == set(VERSIONED_PATHS), 'versioned dependency set differs')
        for name, expected in plan['versioned_dependencies'].items():
            V1.require(digest(VERSIONED_PATHS[name]) == expected, 'versioned dependency changed: ' + name)
        validate_policy(plan['measurement_protocol'], policy_record({}))
        errors = policy_errors(args.reports_root, plan)
        if errors:
            report = dict(passes=False, expected_cells=348, validated_cells=0,
                          per_binary={}, cells=[], errors=errors)
        else:
            report = V1.verify(args, plan['v1_plan'])
        report['measurement_protocol'] = plan['measurement_protocol']
        report['versioned_plan'] = plan
    except (OSError, ValueError, TypeError, KeyError) as error:
        report = dict(passes=False, expected_cells=348, validated_cells=0,
                      per_binary={}, cells=[], errors=[str(error)])
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'aggregate.json').write_text(json.dumps(report, indent=2) + '\n')
    description = V1.markdown(report)
    description += '\nProtocol: forced-purge-work-v2; MIMALLOC_PURGE_DELAY=0 in both arms. Standalone ELF has no embedded mimalloc, so the option is neutral there. Original default-environment failures remain separate; no general production-default latency guarantee.\n'
    (args.out / 'aggregate.md').write_text(description)
    print(json.dumps(dict(passes=report['passes'], validated_cells=report['validated_cells'], errors=len(report['errors']))))
    return int(not report['passes'])


if __name__ == '__main__':
    sys.exit(main())
