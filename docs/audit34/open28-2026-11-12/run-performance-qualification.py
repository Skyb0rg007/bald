#!/usr/bin/env python3
"""Run the unchanged 43 controls after both full functional gates and a fresh cache proof."""
from pathlib import Path
from canonical_suites import verify_canonical
import argparse
import ast
import datetime
import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import traceback

parser = argparse.ArgumentParser()
parser.add_argument('--tag', required=True)
parser.add_argument('--debug-gate', required=True)
parser.add_argument('--optimized-gate', required=True)
parser.add_argument('--cache-gate', required=True)
parser.add_argument('--run', action='store_true', help='Root declares the functional gate complete; absent this only prints the queue.')
args = parser.parse_args()
assert args.tag and all(c.isalnum() or c in '-_.' for c in args.tag)
records = Path(__file__).resolve().parent
root = Path('/dev/shm') / ('open28-performance-' + args.tag)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
plan = json.loads((records / 'performance-plan.json').read_text())
expected_selected = len(plan['selected_findings'])
expected_selected_methods = plan['required_selected_method_cases']
expected_preservation = len(json.loads((records / 'preservation-plan.json').read_text())['methods'])
expected_total = len(json.loads((records / 'functional-plan.json').read_text())['methods'])
assert plan['workload_count'] == len(plan['workloads']) == 43
names = [entry['name'] for entry in plan['workloads']]
assert len(set(names)) == 43
assert plan['measurement_policy']['strict_instruction_budget_percent'] == 1.0
assert plan['measurement_policy']['pairs'] == 3 and plan['measurement_policy']['order'] == ['AB', 'BA', 'AB']
assert all(entry['strict_byte_equality'] for entry in plan['workloads'])
commands = [
    ('main38', ['python3', records / 'measure.py', 'BASE', 'CAND',
                '/tmp/recent100-performance-controls-expanded', '--output=' + str(root / 'main38')]),
    ('longname', ['python3', records / 'run-extra-archive.py',
                  '/tmp/open53-longname-archive-diagnostic', root / 'longname']),
    ('cpp', ['python3', records / 'run-extra-archive.py',
             '/tmp/open53-cpp-archive-diagnostic', root / 'cpp']),
    ('lto512', ['python3', records / 'run-extra-archive.py',
                '/tmp/open53-lto512-diagnostic', root / 'lto512']),
    ('loong', ['python3', records / 'run-loong-got.py',
               '/tmp/open53-loong-near-got-diagnostic', root / 'loong']),
]
if not args.run:
    print(json.dumps(dict(status='prepared only; no commands run', fresh_output=str(root),
                          commands=[dict(label=label, argv=list(map(str, command))) for label, command in commands],
                          functional_gates=[args.debug_gate, args.optimized_gate], cache_gate=args.cache_gate), indent=2))
    raise SystemExit(0)

assert plan['frozen'] is True and plan['status'] == 'frozen; root functional/source/input gates passed; counters authorized'
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
assert receipt['candidate_build_status'] == 'ready' and baseline['baseline_ready']
binaries = {'baseline': Path(baseline['baseline_binary']), 'candidate': Path(receipt['candidate_binary'])}
expected = {'baseline': baseline['baseline_binary_sha256'], 'candidate': receipt['candidate_binary_sha256']}
assert all(sha(path) == expected[label] for label, path in binaries.items())
assert baseline['baseline_source'] == receipt['baseline_source'] == plan['baseline_source']
assert plan['baseline_binary_sha256'] == expected['baseline']
for profile, file in [('debug', args.debug_gate), ('optimized', args.optimized_gate)]:
    gate = json.loads(Path(file).read_text())
    assert gate['status'] == 'passed' and gate['profile'] == profile
    assert sha(file) == plan['functional_gate_sha256'][profile]['sha256']
    assert Path(file).resolve() == Path(plan['functional_gate_sha256'][profile]['path']).resolve()
    assert gate['selected_findings_passed'] == expected_selected
    assert gate['selected_method_case_count'] == expected_selected_methods
    assert set(gate['selected_findings']) == set(plan['selected_findings'])
    assert gate['qualified_source_commit'] == receipt['qualified_source_commit']
    assert gate['preservation_status'] == 'passed'
    assert gate['preservation_passed'] == gate['preservation_expected'] == expected_preservation
    assert gate['exact_method_case_count'] == expected_total
    assert gate['canonical_original_source_bytes_preserved_and_verified']
    assert gate['canonical_product_assertions_fixtures_flags_unchanged']
    assert gate['canonical_all_original_suite_source_bytes_unchanged'] is False
    assert gate['canonical_byte_identical_suite_count']==58 and gate['canonical_reference_oracle_correction_count']==1
    canonical_manifest,canonical_proof=verify_canonical(records,artifacts=json.loads((records/'canonical-harness-source-manifest.json').read_text())['harnesses'])
    assert gate['canonical_reference_oracle_exception']==canonical_proof['reference_oracle_exception']
    assert gate['canonical_harness_source_manifest_sha256'] == sha(records / 'canonical-harness-source-manifest.json')
    assert gate['no_skips'] and gate['binary_sha256_before_after_identical']
    assert sha(gate['binary']) == gate['binary_sha256']
    if profile == 'optimized':
        assert gate['binary_sha256'] == expected['candidate']
        assert Path(gate['binary']).resolve() == binaries['candidate'].resolve()

def validate_cache(cache):
    assert cache['status'] == 'passed'
    assert cache['qualified_source_commit'] == receipt['qualified_source_commit']
    assert cache['candidate_binary_sha256'] == expected['candidate']
    assert cache['baseline_binary_sha256'] == expected['baseline']
    assert cache['proof_name'] == 'native-zero-size-marker-cross-version-cache-compatibility'
    assert cache['proof_name'] == plan['cache_upgrade_proof']['proof_name']
    for fact in ['baseline_correct_cold_seed_null_verified', 'candidate_correct_cold_and_upgrade_verified', 'baseline_cache_unforced_rebuild_verified',
                 'candidate_null_reuse_verified', 'source_guards_verified_at_start_and_end',
                 'all_retained_cache_snapshot_sizes_and_hashes_verified_at_end']:
        assert cache[fact] is True, fact

cache_gate = json.loads(Path(args.cache_gate).read_text())
validate_cache(cache_gate)
assert sha(args.cache_gate) == plan['cache_upgrade_proof']['report_sha256']

nodes = [node for node in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(node, ast.FunctionDef) and node.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
scope = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), '<actual full source guard>', 'exec'), scope)
def guard():
    scope['verify_snapshot']()
    assert all(sha(path) == expected[label] for label, path in binaries.items())
    assert all(sha(records / name) == digest for name, digest in plan['helper_sha256'].items())
guard()
assert not root.exists(), 'Every attempt requires a fresh namespace; previous attempts are retained.'
root.mkdir()
for name in ['candidate-build-receipt.json', 'baseline-build-receipt.json', 'performance-plan.json']:
    shutil.copy2(records / name, root / name)
shutil.copy2(args.debug_gate, root / 'debug-qualification.json')
shutil.copy2(args.optimized_gate, root / 'optimized-qualification.json')
cache_source = Path(args.cache_gate).resolve().parent
cache_links = {}
for item in sorted(cache_source.rglob('*')):
    relative = item.relative_to(cache_source)
    if item.is_symlink():
        cache_links[str(relative)] = os.readlink(item)
    elif item.is_file():
        copy = root / 'cache-upgrade' / relative
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, copy)
        assert sha(copy) == sha(item)
shutil.copy2(args.cache_gate, root / 'cache-upgrade' / 'report.json')
(root / 'cache-upgrade' / 'driver-symlink-provenance.json').write_text(json.dumps(cache_links, indent=2) + '\n')
(root / 'helper-snapshots').mkdir()
for name, digest in plan['helper_sha256'].items():
    snapshot = root / 'helper-snapshots' / name
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(records / name, snapshot)
    assert sha(snapshot) == digest
pipeline = dict(status='running', qualified_source_commit=receipt['qualified_source_commit'],
                baseline_source=baseline['baseline_source'], binary_sha256=expected,
                functional_gates=dict(debug=args.debug_gate, optimized=args.optimized_gate),
                jobs=[], counter_attempts=1, no_source_or_helper_mutation=True,
                started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
def save():
    (root / 'pipeline.json').write_text(json.dumps(pipeline, indent=2) + '\n')
def run(label, command, seconds):
    command = [str(binaries['baseline']) if item == 'BASE' else str(binaries['candidate']) if item == 'CAND'
               else str(item) for item in command]
    bounded = ['python3', str(records / 'bounded-run.py'), 'timeout', '--signal=TERM', '--kill-after=10s',
               str(seconds) + 's', *command]
    print('Starting', label, flush=True)
    log = root / (label + '.log')
    with log.open('wb') as stream:
        process = subprocess.Popen(bounded, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for line in process.stdout:
            stream.write(line)
            stream.flush()
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
        code = process.wait()
    entry = dict(label=label, command=bounded, returncode=code, log_sha256=sha(log))
    pipeline['jobs'].append(entry)
    save()
    assert code == 0, (label, code, str(log))
    assert b'Task still has live adopted workers' not in log.read_bytes(), (label, 'live adopted worker')
    guard()
def snapshot_warm_caches():
    # This is unmeasured evidence, after main38 finishes, without changing its cwd/argv.
    fixture = Path('/tmp/recent100-performance-controls-expanded')
    folder = root / 'warm-cache-snapshots'
    for arm in ['baseline', 'candidate']:
        for path in sorted((fixture / arm).glob('reuse-cache-*')):
            assert not path.is_symlink()
            items = path.rglob('*') if path.is_dir() else [path]
            for item in items:
                assert not item.is_symlink()
                if item.is_file():
                    copy = folder / arm / item.relative_to(fixture / arm)
                    copy.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, copy)
                    assert sha(copy) == sha(item)
def validate_counts(row):
    counts = row['instructions']
    assert set(counts) == {'baseline', 'candidate'}
    assert all(len(values) == 3 and all(isinstance(value, int) and value > 0 for value in values)
               for values in counts.values())
    delta = statistics.median(c / b - 1 for b, c in zip(counts['baseline'], counts['candidate'])) * 100
    assert math.isfinite(delta) and abs(delta - row['paired_median_percent']) < 1e-10
    assert delta < 1.0 and row['outputs_equal']
    hashes = row['output_sha256']
    assert set(hashes) == {'baseline', 'candidate'} and all(len(values) == 3 for values in hashes.values())
    assert len(set(hashes['baseline'] + hashes['candidate'])) == 1
    return delta

def aggregate():
    results = []
    main = json.loads((root / 'main38/report.json').read_text())
    assert main['status'] == 'accepted' and not main['diagnostic_selection']
    assert main['control_order'] == main['full_control_order'] == names[:38]
    assert len(main['cases']) == 38 and main['binary_sha256'] == expected
    for name, row in main['cases'].items():
        assert row['pass']
        validate_counts(row)
        if row.get('correctness_oracle'):
            assert row['candidate_reference_checks'] == [True, True, True]
        if name == 'elf-icf-proof-reuse':
            for arm in ['baseline', 'candidate']:
                evidence = row['unmeasured_cache_evidence'][arm]
                assert evidence['force_relink'] and not evidence['null_link_reported']
                assert evidence['reported_reused_candidates_total'] == 0
                assert all(value == 0 for value in evidence['reported_reused_candidate_groups'])
                proofs = row['fresh_icf_folding_proofs'][arm]
                assert len(proofs) == 3
                for proof in [evidence['fresh_icf_projection'], *proofs]:
                    symbols, table = proof['canonical_functions'], proof['table']
                    assert set(symbols) == {f'f{index}' for index in range(16)}
                    assert all(symbol['section'] == '.text' and symbol['type'] == 2 and symbol['bind'] == 1
                               and symbol['size'] > 0 and symbol['value'] > 0 for symbol in symbols.values())
                    assert len({symbol['value'] for symbol in symbols.values()}) == 16
                    assert table['entry_count'] == len(table['values']) == 512 and table['word_size'] in {4, 8}
                    assert table['byte_count'] == 512 * table['word_size'] and table['offset_in_file_data'] >= 0
                    assert table['offset_in_file_data'] + table['byte_count'] <= table['file_data_bytes']
                    assert all(value == symbols[f'f{index % 16}']['value'] for index, value in enumerate(table['values']))
        results.append(dict(name=name, **row, record='main38/report.json'))
    for label, name in [('longname', 'longname-archive4096'), ('cpp', 'cpp-archive4096'), ('lto512', 'lto512')]:
        row = json.loads((root / label / 'report.json').read_text())
        assert row['status'] == 'diagnostic-passed' and row['pairs'] == 3
        assert row['order'] == ['AB', 'BA', 'AB'] and row['strict_instruction_budget_percent'] == 1.0
        assert row['full_source_set_and_digests_verified_at_start_and_end'] and row['binary_sha256'] == expected
        validate_counts(row)
        if label == 'lto512':
            for arm in ['baseline', 'candidate']:
                assert len(row['oracle_proofs'][arm]) == 3
                for proof in row['oracle_proofs'][arm]:
                    assert proof['exported_FUNCTION_count'] == proof['runtime']['called_exported_functions'] == 512
                    assert proof['runtime']['TLS_read_after_write'] == 22
        results.append(dict(name=name, **row, record=label + '/report.json', pass_result=True))
    loong = json.loads((root / 'loong/report.json').read_text())
    assert loong['status'] == 'diagnostic-passed' and loong['pairs'] == 3
    assert loong['order'] == ['AB', 'BA', 'AB'] and loong['strict_instruction_budget_percent'] == 1.0
    assert loong['binary_sha256'] == expected and loong['full_source_set_and_digests_verified_at_start_and_end']
    assert set(loong['cases']) == {'same-input-section', 'cross-input-section'}
    for shape, row in loong['cases'].items():
        assert row['pass'] and row['oracle_correct']
        validate_counts(row)
        for arm in ['baseline', 'candidate']:
            assert len(row['oracle_proofs'][arm]) == 3
            for proof in row['oracle_proofs'][arm]:
                assert proof['pairs'] == 1024 and proof['targets_exact'] and proof['target_payloads_exact']
                assert proof['got_size'] == row['predeclared_oracle_requirements']['required_' + arm + '_got_size']
        results.append(dict(name='loong-got-' + shape, **row, record='loong/report.json'))
    assert len(results) == 43 and {entry['name'] for entry in results} == set(names)
    cache = json.loads((root / 'cache-upgrade/report.json').read_text())
    validate_cache(cache)
    assert sha(root / 'cache-upgrade/report.json') == plan['cache_upgrade_proof']['report_sha256']
    assert sum(1 for path in root.rglob('*.cg')) == 258
    guard()
    full = dict(baseline['baseline_production_file_sha256'])
    for name, digest in receipt['production_file_sha256'].items():
        if digest is None:
            full.pop(name, None)
        else:
            full[name] = digest
    (root / 'final-source-guard.json').write_text(json.dumps(dict(
        status='passed', qualified_source_commit=receipt['qualified_source_commit'],
        full_baseline_production_paths=len(baseline['baseline_production_file_sha256']),
        production_delta_paths=len(receipt['production_file_sha256']), full_candidate_production_paths=len(full),
        binary_sha256=expected, helper_sha256=plan['helper_sha256']), indent=2) + '\n')
    return dict(status='accepted', qualified_source_commit=receipt['qualified_source_commit'],
                qualified_git_tree=receipt['qualified_git_tree'], baseline_source=baseline['baseline_source'],
                binary_sha256=expected, candidate_binary=str(binaries['candidate']), workload_count=43,
                all_workloads_passed=True, all_correctness_oracles_passed=True, byte_identical_workloads=43,
                three_pairs_per_workload=True, pair_order=['AB', 'BA', 'AB'], strict_budget_percent=1.0,
                maximum_increase=max(results, key=lambda row: row['paired_median_percent']),
                minimum_delta=min(results, key=lambda row: row['paired_median_percent']),
                controls=results, cache_upgrade_proof=dict(status='passed', record='cache-upgrade/report.json'),
                full_baseline_production_path_count=len(baseline['baseline_production_file_sha256']),
                full_candidate_production_path_count=len(full), production_delta_path_count=len(receipt['production_file_sha256']),
                helper_sha256=plan['helper_sha256'], no_rejected_counter_attempts_in_this_pipeline=True,
                instrumentation_boundary=plan['instrumentation_boundary'])

save()
try:
    for label, command in commands:
        run(label, command, 1800 if label == 'main38' else 900)
        if label == 'main38':
            snapshot_warm_caches()
    report = aggregate()
    (root / 'performance-results.json').write_text(json.dumps(report, indent=2) + '\n')
    pipeline.update(status='accepted', controls_passed=43,
                    maximum_increase_percent=report['maximum_increase']['paired_median_percent'])
    save()
except BaseException as error:
    pipeline.update(status='rejected-or-interrupted', error=repr(error), traceback=traceback.format_exc())
    save()
    raise
finally:
    label = ('accepted-' if pipeline['status'] == 'accepted' else 'rejected-') + args.tag
    command = ['python3', str(records / 'bounded-run.py'), 'python3', str(records / 'archive-performance-attempt.py'), str(root), label]
    result = subprocess.run(command)
    assert result.returncode == 0, ('raw archive failed; all originals retained', str(root))
if pipeline['status'] == 'accepted':
    destination = records / 'performance-results.json'
    assert not destination.exists(), 'Preserve an earlier accepted result before replacing its publication record.'
    shutil.copy2(root / 'performance-results.json', destination)
    print('Accepted all43controls; worst instruction delta', pipeline['maximum_increase_percent'], flush=True)
