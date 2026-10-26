#!/usr/bin/env python3
"""Read-only verification of the frozen 348-cell correctness performance grid."""
import argparse
import ast
import gzip
import hashlib
import json
import math
from pathlib import Path
from fractions import Fraction
import statistics
import sys
import zlib

PARTITIONS = {
    'root': ['ordinary'],
    'A': ['gnu-phdr', 'lld-phdr', 'gnu-phdr-combined', 'lld-phdr-combined'],
    'B': ['gnu-memory', 'lld-memory', 'gnu-memory-dense128', 'lld-memory-dense128',
          'gnu-memory-alias-repeated128', 'lld-memory-alias-repeated128',
          'gnu-memory-alias-distinct128', 'lld-memory-alias-distinct128'],
    'C': ['gnu-output-targets', 'lld-output-targets', 'gnu-script-vocabulary', 'lld-script-vocabulary'],
    'D': ['gnu-version-ascii'],
    'E': ['gnu-sort-name', 'lld-sort-name', 'gnu-sort-align', 'lld-sort-align',
          'gnu-sort-nested', 'lld-sort-nested', 'gnu-file-class', 'lld-file-class'],
    'F': ['gnu-overlay-assignments', 'gnu-nocrossrefs-alias', 'lld-nocrossrefs-alias'],
}
SEEDS = ['6a09e667f3bcc909', 'bb67ae8584caa73b', '3c6ef372fe94f82b']
BASE_SOURCE = 'b6befdf47b1c4b60dd137351bd1eb197f4535295'
ARMS = ['baseline', 'candidate']
BINARY_NAMES = ['bald', 'bald-elf']
BUDGET = Fraction(1, 10)  # Percent, exactly 0.1; no floating point tolerance.
MEASURER = Path('/workspace/all-open-measurement/scripts/measure-correctness-parser-controls.py')
PARTITION_HELPER = Path('/workspace/all-open-evidence/run-final-performance-partition.py')
DEPENDENCIES = [MEASURER, PARTITION_HELPER,
                MEASURER.with_name('correctness_parser_controls.py'),
                MEASURER.with_name('prepare-memory-performance-shapes.py'),
                MEASURER.parent / 'fixtures/measurement-getrandom.c']


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def literal_assignments(path):
    found = {}
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                found[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass
    return found


def expected_keys():
    return {(binary, seed, count, control, retained)
            for binary in BINARY_NAMES
            for seed in SEEDS
            for controls in PARTITIONS.values()
            for control in controls
            for count in ([1, 10000] if seed == SEEDS[0] else [10000])
            for retained in ([False, True] if seed == SEEDS[0] else [False])}


def make_plan():
    frozen = literal_assignments(PARTITION_HELPER)
    require(frozen['PARTITIONS'] == PARTITIONS, 'partition helper differs from agreed 29 controls')
    require(frozen['SEEDS'] == SEEDS and frozen['BASE_SOURCE'] == BASE_SOURCE, 'partition seeds/source differ')
    names = [name for controls in PARTITIONS.values() for name in controls]
    require(len(names) == len(set(names)) == 29, 'expected 29 distinct controls')
    keys = expected_keys()
    require(len(keys) == 348, 'internal grid count differs')
    return {
        'schema': 1, 'baseline_source': BASE_SOURCE, 'partitions': PARTITIONS,
        'seeds': SEEDS, 'pairs': 3, 'instruction_budget_percent': 0.1,
        'within_arm_budget_percent': 0.1, 'expected_cells': 348,
        'expected_per_binary': {'primary': 116, 'extra': 58, 'all': 174},
        'expected_compressed_profiles': 2320,
        'expected_retained_cells': 116, 'expected_null_checks_both_arms': 696,
        'dependencies': {str(path): digest(path) for path in DEPENDENCIES},
        'verifier_sha256': digest(Path(__file__)),
        'coverage': [list(key) for key in sorted(keys)],
        'protocol': 'Three balanced instruction pairs per arm. Primary seed: both sizes, fresh/retained. Two extra seeds: large fresh only. No timing gate.',
        'evidence_scope': 'Read-only verification of frozen recorded native23 and three actual-null assertions, output bytes and raw profiles; does not execute links or rerun timings.',
    }


def recompute(row):
    require(type(row['symbols']) is int and row['symbols'] in [1, 10000], 'invalid object symbol count')
    require(type(row['native_exit']) is int and row['native_exit'] == 23, 'native result is not 23')
    require(type(row['retained']) is bool, 'retained flag is not boolean')
    instructions = row['instructions']
    require(set(instructions) == set(ARMS), 'instruction arms differ')
    medians, ranges = {}, {}
    for arm in ARMS:
        values = instructions[arm]
        require(len(values) == 3 and all(type(value) is int and value > 0 for value in values), 'expected three positive integer instruction counts per arm')
        medians[arm] = statistics.median(values)
        ranges[arm] = Fraction(100 * (max(values) - min(values)), medians[arm])
        require(len(row['diagnostic_milliseconds'][arm]) == 5, 'expected five diagnostic process timings')
        require(all(math.isfinite(value) and value > 0 for value in row['diagnostic_milliseconds'][arm]), 'invalid diagnostic timing')
        require(type(row['null_links'][arm]) is int and row['null_links'][arm] == (3 if row['retained'] else 0), 'retained arm lacks three recorded actual null links')
        require(math.isclose(float(ranges[arm]), row['instruction_within_arm_range_percent'][arm], rel_tol=0, abs_tol=1e-10), 'reported range differs from raw counts')
    change = Fraction(100 * (medians['candidate'] - medians['baseline']), medians['baseline'])
    require(math.isclose(float(change), row['instruction_change_percent'], rel_tol=0, abs_tol=1e-10), 'reported increase differs from raw counts')
    require(row['passes_instruction_budget'] is (change <= BUDGET), 'reported increase gate differs')
    require(row['passes_stability_budget'] is all(value <= BUDGET for value in ranges.values()), 'reported stability gate differs')
    return change, ranges, medians


def profile(path, expected_command, expected_count=None):
    require(path.suffix == '.gz' and path.is_file(), 'missing compressed profile: ' + str(path))
    uncompressed = hashlib.sha256()
    fields = {}
    with gzip.open(path, 'rb') as stream:
        while True:
            line = stream.readline()
            require(bool(line), 'profile lacks summary: ' + str(path))
            uncompressed.update(line)
            if line.startswith((b'cmd:', b'events:', b'summary:')):
                key, value = line.decode().strip().split(':', 1)
                fields[key] = value.strip()
            if line.startswith(b'summary:'):
                break
        # Consume the entire gzip stream: validates trailer/CRC, not just its header.
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            uncompressed.update(chunk)
    require(fields.get('events') == 'Ir', 'unexpected profile events: ' + str(path))
    require(fields.get('cmd') == ' '.join(expected_command), 'profile command differs: ' + str(path))
    count = int(fields['summary'])
    require(count > 0 and (expected_count is None or count == expected_count), 'profile summary differs from instruction counts: ' + str(path))
    return {'path': str(path), 'compressed_sha256': digest(path),
            'uncompressed_sha256': uncompressed.hexdigest(), 'instructions': count}


def verify(args, plan):
    errors, cells, profiles, seen = [], [], [], set()
    file_hashes = {}

    def checked_hash(path, expected):
        path = Path(path)
        key = str(path.resolve())
        if key not in file_hashes:
            file_hashes[key] = digest(path)
        require(file_hashes[key] == expected, 'file hash differs: ' + str(path))

    require(plan['schema'] == 1 and plan['coverage'] == [list(key) for key in sorted(expected_keys())], 'plan coverage differs')
    require(plan['verifier_sha256'] == digest(Path(__file__)), 'verifier changed since prepared plan')
    require(plan['instruction_budget_percent'] == plan['within_arm_budget_percent'] == 0.1 and plan['pairs'] == 3, 'plan budget/pairs changed')
    for name, expected in plan['dependencies'].items():
        checked_hash(name, expected)
    manifests = {arm: json.loads(path.read_text()) for arm, path in [('baseline', args.baseline_manifest), ('candidate', args.candidate_manifest)]}
    require(manifests['baseline']['source'] == BASE_SOURCE, 'baseline source is not frozen upstream b6bef')
    require(manifests['candidate']['source'] == args.candidate_source, 'candidate source differs from explicit requested source')
    require(args.candidate_source != BASE_SOURCE, 'candidate equals baseline source')
    for arm in ARMS:
        require(set(manifests[arm]['binaries']) == set(BINARY_NAMES), 'manifest binary set differs')
        for binary in BINARY_NAMES:
            record = manifests[arm]['binaries'][binary]
            checked_hash(record['path'], record['sha256'])
            image = args.images_root / binary / ('base' if arm == 'baseline' else 'cand') / 'ld.lld'
            checked_hash(image, record['sha256'])
            require(image.with_name('ld').resolve() == image.resolve(), 'GNU/LLD frozen image aliases differ')
    for owner, controls in PARTITIONS.items():
        qualification = args.reports_root / owner / 'qualification.json'
        try:
            metadata = json.loads(qualification.read_text())
            require(metadata['owner'] == owner and metadata['controls'] == controls, 'partition identity differs')
            for arm in ARMS:
                require(metadata[arm + '_manifest'] == manifests[arm], 'partition manifest differs')
            require(metadata['helper_sha256'] == plan['dependencies'][str(MEASURER)], 'partition measurer hash differs')
            require(metadata['provider_sha256'] == plan['dependencies'][str(MEASURER.with_name('correctness_parser_controls.py'))], 'partition provider hash differs')
            # A staged helper invocation overwrites this index. Coverage below is
            # independently reconstructed from all six raw report locations.
            indexed = set()
            for run in metadata['runs']:
                require(run['binary'] in BINARY_NAMES and run['seed'] in SEEDS, 'unknown qualification binary/seed')
                require((run['binary'], run['seed']) not in indexed, 'duplicate qualification run')
                indexed.add((run['binary'], run['seed']))
                require(run['status'] == 0 and not run['failures'], 'partition helper reports failure')
                count = len(controls) * (4 if run['seed'] == SEEDS[0] else 1)
                require(run['expected_cells'] == run['actual_cells'] == count, 'partition run count differs')
                require(Path(run['report']).resolve() == (args.reports_root / owner / run['binary'] / run['seed'] / 'report.json').resolve(), 'qualification report path differs')
            primary_index = {(binary, SEEDS[0]) for binary in BINARY_NAMES}
            extra_index = {(binary, seed) for binary in BINARY_NAMES for seed in SEEDS[1:]}
            require(indexed in [primary_index, extra_index, primary_index | extra_index], 'qualification run coverage is not a complete helper stage')
        except (ValueError, KeyError, OSError, TypeError) as error:
            errors.append(str(qualification) + ': ' + str(error))
        for binary in BINARY_NAMES:
            for seed in SEEDS:
                location = args.reports_root / owner / binary / seed / 'report.json'
                try:
                    report = json.loads(location.read_text())
                    root = location.parent.resolve()
                    require(report['pairs'] == 3 and report['instruction_increase_budget_percent'] == 0.1, 'report pairs/budget differ')
                    require(report['compressed_profiles'] is True, 'raw profiles are not declared compressed')
                    require(report['production_source'] == {arm: manifests[arm]['source'] for arm in ARMS}, 'report source differs')
                    require(report['binary_sources'] == {arm: str(Path(manifests[arm]['binaries'][binary]['path']).resolve()) for arm in ARMS}, 'report source artifact paths differ')
                    require(report['binary_sha256'] == {arm: manifests[arm]['binaries'][binary]['sha256'] for arm in ARMS}, 'report binary hashes differ')
                    require(report['provider_sha256'] == plan['dependencies'][str(MEASURER.with_name('correctness_parser_controls.py'))], 'report provider hash differs')
                    require(Path(report['immutable_binary_root']).resolve() == (args.images_root / binary).resolve(), 'immutable image root differs')
                    selection = report['selection']
                    require(selection == dict(symbols='1,10000' if seed == SEEDS[0] else '10000', controls=','.join(controls), fresh_only=seed != SEEDS[0], probe=False, suite='all-open', preflight_only=False), 'selection differs')
                    rng = report['rng_fixture']
                    source = MEASURER.parent / 'fixtures/measurement-getrandom.c'
                    library = root / 'measurement-getrandom.so'
                    require(rng['seed'] == seed and rng['source_sha256'] == plan['dependencies'][str(source)], 'RNG seed/source differs')
                    require(rng['compile_command'] == ['cc', '-shared', '-fPIC', '-O2', str(source), '-o', str(library)], 'RNG compile command differs')
                    checked_hash(library, rng['library_sha256'])
                    counts = [1, 10000] if seed == SEEDS[0] else [10000]
                    require(set(report['fixture_objects']) == {str(count) for count in counts}, 'saved object sizes differ')
                    for fixture in report['fixture_objects'].values():
                        checked_hash(fixture['source'], fixture['assembly_sha256'])
                        checked_hash(fixture['object'], fixture['object_sha256'])
                    require(type(report['cases']) is list and all(type(row) is dict for row in report['cases']), 'raw cases schema differs')
                    require(len(report['cases']) == len(controls) * (4 if seed == SEEDS[0] else 1), 'raw report cell count differs')
                except (ValueError, KeyError, OSError, TypeError) as error:
                    errors.append(str(location) + ': ' + str(error))
                    continue
                for row in report['cases']:
                    key = (binary, seed, row.get('symbols'), row.get('control'), row.get('retained'))
                    try:
                        require(key in expected_keys() and row['control'] in controls, 'unexpected cell key')
                        require(key not in seen, 'duplicate cell key')
                        seen.add(key)
                        change, ranges, medians = recompute(row)
                        cell = root / f"{row['symbols']}-{row['control']}-{int(row['retained'])}"
                        require(set(row['commands']) == set(ARMS), 'command arms differ')
                        require(set(row['output_sha256']) == set(ARMS) and len(set(row['output_sha256'].values())) == 1, 'output hashes differ between arms')
                        require(bool(row['fixture_sha256']), 'fixture hashes absent')
                        fixture_evidence = []
                        for name, expected in row['fixture_sha256'].items():
                            original = Path(name)
                            # The frozen measurer overwrites root/input.o when it
                            # advances sizes. Its saved per-size copy is authoritative.
                            path = Path(report['fixture_objects'][str(row['symbols'])]['object']) if original == root / 'input.o' else original
                            checked_hash(path, expected)
                            fixture_evidence.append(dict(recorded=name, verified=str(path), sha256=expected))
                        expected_profiles = set()
                        for arm in ARMS:
                            command = row['commands'][arm]
                            tag = 'base' if arm == 'baseline' else 'cand'
                            mode = 'ld' if row['control'].startswith('gnu-') else 'ld.lld'
                            image = args.images_root / binary / tag / mode
                            require(Path(command[0]).absolute() == image.absolute(), 'command executable/driver alias differs')
                            require(command[1:3] == ['--no-fork', '--threads=1'], 'process bounds differ')
                            require(('--incremental' in command) == row['retained'], 'retained command mode differs')
                            require(command[-2:] == ['-o', str(cell / tag)], 'output command differs')
                            require(command[1:-1] == row['commands']['baseline'][1:-1], 'arms use different arguments')
                            checked_hash(cell / tag, row['output_sha256'][arm])
                            for pair, count in enumerate(row['instructions'][arm]):
                                path = cell / f'{arm}-{pair}.callgrind.gz'
                                expected_profiles.add(path.name)
                                profiles.append(profile(path, command, count))
                            if row['retained']:
                                require((cell / (tag + '.cache')).is_file(), 'retained cache not published')
                                path = cell / f'{arm}-warm.callgrind.gz'
                                expected_profiles.add(path.name)
                                profiles.append(profile(path, command))
                        require({path.name for path in cell.glob('*.callgrind*')} == expected_profiles, 'extra/missing raw profile files')
                        record = dict(binary=binary, seed=seed, symbols=row['symbols'], control=row['control'], retained=row['retained'],
                                      instruction_change_percent=float(change), instruction_within_arm_range_percent={arm: float(value) for arm, value in ranges.items()},
                                      median_instructions=medians, instruction_counts=row['instructions'], null_links=row['null_links'],
                                      output_sha256=row['output_sha256'], fixture_evidence=fixture_evidence,
                                      report=str(location), passes_instruction_budget=change <= BUDGET,
                                      passes_stability_budget=all(value <= BUDGET for value in ranges.values()))
                        cells.append(record)
                        require(change <= BUDGET, 'instruction increase exceeds 0.1%: ' + str(float(change)))
                        require(all(value <= BUDGET for value in ranges.values()), 'within-arm range exceeds 0.1%')
                    except (ValueError, KeyError, OSError, EOFError, TypeError, zlib.error) as error:
                        errors.append(str(key) + ': ' + str(error))
    expected_reports = {(args.reports_root / owner / binary / seed / 'report.json').resolve()
                        for owner in PARTITIONS for binary in BINARY_NAMES for seed in SEEDS}
    extra_reports = {path.resolve() for path in args.reports_root.glob('*/*/*/report.json')} - expected_reports
    errors += ['unexpected report: ' + str(path) for path in sorted(extra_reports)]
    missing = expected_keys() - seen
    errors += ['missing cell: ' + str(key) for key in sorted(missing)]
    if len(cells) != 348:
        errors.append('fully validated cell count differs: ' + str(len(cells)))
    if len(profiles) != 2320:
        errors.append('validated compressed profile count differs: ' + str(len(profiles)))
    by_binary = {}
    for binary in BINARY_NAMES:
        rows = [row for row in cells if row['binary'] == binary]
        worst = max(rows, key=lambda row: row['instruction_change_percent'], default=None)
        by_binary[binary] = dict(cells=len(rows), primary=sum(row['seed'] == SEEDS[0] for row in rows),
                                 extra=sum(row['seed'] != SEEDS[0] for row in rows),
                                 raw_positive_cells=sum(row['instruction_change_percent'] > 0 for row in rows),
                                 worst_cell=worst,
                                 worst_stable_cell=max((row for row in rows if row['passes_stability_budget']), key=lambda row: row['instruction_change_percent'], default=None),
                                 maximum_within_arm_range_percent=max((max(row['instruction_within_arm_range_percent'].values()) for row in rows), default=None))
        if (by_binary[binary]['primary'], by_binary[binary]['extra']) != (116, 58):
            errors.append(binary + ': primary/extra counts differ from 116/58')
    return dict(passes=not errors, expected_cells=348, validated_cells=len(cells),
                baseline_manifest=manifests['baseline'], candidate_manifest=manifests['candidate'],
                plan=plan, per_binary=by_binary, worst_cell=max(cells, key=lambda row: row['instruction_change_percent'], default=None),
                worst_stable_cell=max((row for row in cells if row['passes_stability_budget']), key=lambda row: row['instruction_change_percent'], default=None),
                errors=errors, cells=cells, compressed_profiles=profiles,
                evidence_limit='Native23 and null counts are frozen-measurer assertion records; this verifier does not rerun binaries. Timings remain diagnostic. Integrated comparison does not attribute changes exclusively to one repair.')


def markdown(report):
    text = ['# Frozen correctness performance grid', '',
            f"Result: {'PASS' if report['passes'] else 'FAIL'}; validated {report['validated_cells']}/348 cells.", '',
            '| Binary | Primary | Extra | Positive deltas | Worst increase | Maximum within-arm range |',
            '|---|---:|---:|---:|---:|---:|']
    for binary, data in report['per_binary'].items():
        worst = data['worst_cell']
        change = f"{worst['instruction_change_percent']:+.8f}%" if worst else 'missing'
        spread = data['maximum_within_arm_range_percent']
        text.append(f"| {binary} | {data['primary']}/116 | {data['extra']}/58 | {data['raw_positive_cells']} | {change} | {spread if spread is not None else 'missing'}% |")
    text += ['', 'Both instruction increase and each within-arm range must be <=0.1%. Three pairs per arm; native23, matching bytes and retained three-null records are strict checks. Timings are diagnostic.', '',
             '| Binary | Seed | Symbols | Control | Retained | Increase % | Baseline range % | Candidate range % |',
             '|---|---|---:|---|---|---:|---:|---:|']
    for row in report['cells']:
        ranges = row['instruction_within_arm_range_percent']
        text.append(f"| {row['binary']} | {row['seed']} | {row['symbols']} | {row['control']} | {row['retained']} | {row['instruction_change_percent']:+.8f} | {ranges['baseline']:.8f} | {ranges['candidate']:.8f} |")
    if report['errors']:
        text += ['', 'Failures:', ''] + ['- ' + error for error in report['errors']]
    return '\n'.join(text) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', action='store_true', help='Write the frozen verification plan only; no measurements')
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--reports-root', type=Path)
    parser.add_argument('--baseline-manifest', type=Path)
    parser.add_argument('--candidate-manifest', type=Path)
    parser.add_argument('--candidate-source')
    parser.add_argument('--images-root', type=Path)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if args.prepare:
        require(not args.plan.exists(), 'refusing to overwrite a prepared plan')
        args.plan.parent.mkdir(parents=True, exist_ok=True)
        args.plan.write_text(json.dumps(make_plan(), indent=2) + '\n')
        print(json.dumps(dict(prepared=str(args.plan), cells=348, profiles=2320, measurements_run=False)))
        return 0
    require(all([args.reports_root, args.baseline_manifest, args.candidate_manifest, args.candidate_source, args.images_root, args.out]), 'verification requires explicit roots, both manifests, candidate source and output')
    plan = json.loads(args.plan.read_text())
    try:
        report = verify(args, plan)
    except (ValueError, KeyError, OSError, TypeError) as error:
        report = dict(passes=False, expected_cells=348, validated_cells=0, per_binary={}, cells=[], errors=[str(error)])
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'aggregate.json').write_text(json.dumps(report, indent=2) + '\n')
    (args.out / 'aggregate.md').write_text(markdown(report))
    print(json.dumps(dict(passes=report['passes'], validated_cells=report['validated_cells'], errors=len(report['errors']))))
    return int(not report['passes'])


if __name__ == '__main__':
    sys.exit(main())
