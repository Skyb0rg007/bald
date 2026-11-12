#!/usr/bin/env python3
"""Root-only transition from preparation to a frozen, fully gated43-control plan."""
import argparse
import ast
import datetime
import hashlib
import json
from pathlib import Path
from canonical_suites import verify_canonical
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--optimized-gate', required=True)
parser.add_argument('--cache-gate', required=True)
parser.add_argument('--affected-report', required=True)
args = parser.parse_args()
records = Path(__file__).resolve().parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
plan_path = records / 'performance-plan.json'
plan = json.loads(plan_path.read_text())
expected_selected = len(plan['selected_findings'])
expected_selected_methods = plan['required_selected_method_cases']
expected_preservation = len(json.loads((records / 'preservation-plan.json').read_text())['methods'])
expected_total = len(json.loads((records / 'functional-plan.json').read_text())['methods'])
assert plan['frozen'] is False, 'Retain any frozen attempt before preparing another.'
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
affected = json.loads(Path(args.affected_report).read_text())
assert affected['status']=='passed' and affected['source']==receipt['qualified_source_commit']
assert affected['binary_sha256']==receipt['candidate_binary_sha256'] and len(affected['results'])==12
assert affected['source_and_binary_guards_verified_before_after'] and all(row['returncode']==0 for row in affected['results'])
scope = json.loads((records / 'scope.json').read_text())
identities = {finding['id'] for finding in scope['findings']}
assert len(identities) == scope['count'] == expected_selected and identities == set(plan['selected_findings'])
required_methods = scope['required_primary_method_count'] + len(scope['duplicate_witnesses'])
assert required_methods == expected_selected_methods
assert baseline['baseline_ready'] and receipt['candidate_build_status'] == 'ready'
assert baseline['baseline_source'] == receipt['baseline_source']
assert baseline['baseline_source'] == scope['fixed_baseline_source'] == '122028b7de7abb9bb09ce0222cadffd3afc1dafb', 'Never roll the task-start baseline.'
for arm, build in [('baseline', baseline), ('candidate', receipt)]:
    assert sha(build[arm + '_binary']) == build[arm + '_binary_sha256']
functional = {}
for profile, path in [('optimized', args.optimized_gate)]:
    gate = json.loads(Path(path).read_text())
    assert gate['status'] == 'passed' and gate['profile'] == profile
    assert gate['qualified_source_commit'] == receipt['qualified_source_commit']
    assert gate['selected_findings_passed'] == expected_selected and set(gate['selected_findings']) == identities
    assert gate['selected_method_case_count'] == required_methods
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
        assert gate['binary_sha256'] == receipt['candidate_binary_sha256']
        assert Path(gate['binary']).resolve() == Path(receipt['candidate_binary']).resolve()
    functional[profile] = dict(path=str(Path(path).resolve()), sha256=sha(path))
cache = json.loads(Path(args.cache_gate).read_text())
assert cache['status'] == 'passed' and cache['proof_name'] == 'native-zero-size-marker-cross-version-cache-compatibility'
assert cache['qualified_source_commit'] == receipt['qualified_source_commit']
assert cache['baseline_binary_sha256'] == baseline['baseline_binary_sha256']
assert cache['candidate_binary_sha256'] == receipt['candidate_binary_sha256']
for fact in ['baseline_correct_cold_seed_null_verified', 'candidate_correct_cold_and_upgrade_verified', 'baseline_cache_unforced_rebuild_verified',
             'candidate_null_reuse_verified', 'source_guards_verified_at_start_and_end',
             'all_retained_cache_snapshot_sizes_and_hashes_verified_at_end']:
    assert cache[fact] is True, fact
wasm = json.loads((records / 'wasm-performance-plan.json').read_text())
assert wasm['baseline_source'] == baseline['baseline_source'] and wasm['baseline_binary_sha256'] == baseline['baseline_binary_sha256']
assert wasm['pairs'] == 3 and wasm['order'] == ['AB', 'BA', 'AB'] and wasm['strict_instruction_budget_percent'] == 1.0
assert wasm['strict_byte_equality'] is True and wasm['metric'] == 'Ir' and wasm['trace_children'] is False
assert all(sha(records / name) == digest for name, digest in wasm['helper_sha256'].items())
assert all(sha(records / name) == digest for name, digest in wasm['fixture_sha256'].items())
wasm_candidate = json.loads((records / 'wasm-candidate-preflight.json').read_text())
assert wasm_candidate['status'] == 'passed' and wasm_candidate['counter_measurement'] is False
assert wasm_candidate['qualified_source_commit'] == receipt['qualified_source_commit'] and wasm_candidate['plan_sha256'] == sha(records / 'wasm-performance-plan.json')
assert wasm_candidate['binary_sha256'] == {'baseline': baseline['baseline_binary_sha256'], 'candidate': receipt['candidate_binary_sha256']}
assert wasm_candidate['control_count'] == 2 and wasm_candidate['all_correctness_oracles_passed'] and wasm_candidate['outputs_byte_identical']
assert wasm_candidate['source_and_binary_guards_verified_before_after_every_arm']
main = json.loads((records / 'baseline38-preflight.json').read_text())
supplement = json.loads((records / 'supplemental-baseline-preflight.json').read_text())
assert len(main['cases']) == 38 and main['input_sha256'] == plan['main38_input_sha256']
assert main['binary_sha256']['baseline'] == baseline['baseline_binary_sha256']
assert all(case['baseline_links'] and case['baseline_matches_gnu_reference'] in [None, True]
           and case['baseline_matches_declared_reference'] in [None, True] for case in main['cases'].values())
assert len(supplement['cases']) == 5
assert supplement['baseline_binary_sha256'] == baseline['baseline_binary_sha256']
assert supplement['baseline_source'] == baseline['baseline_source']
warm = json.loads((records / '43-matched-warm-context-preflight.json').read_text())
assert warm['status'] == 'profiled warm context validated; zero collected instructions'
assert warm['warm_control_count'] == 3 and warm['arms_per_control'] == 2
assert warm['collected_instructions'] == 0 and warm['source_and_binary_guards_verified']
assert warm['measured_client_argv_unchanged']
assert warm['harness_sha256'] == sha(records / 'measure.py')
assert warm['input_sha256'] == plan['main38_input_sha256']
assert warm['binary_sha256'] == {
    'baseline': baseline['baseline_binary_sha256'], 'candidate': receipt['candidate_binary_sha256']}
assert warm['candidate_receipt']['qualified_source_commit'] == receipt['qualified_source_commit']
assert set(warm['cases']) == {'elf-null-relink', 'elf-icf-proof-reuse', 'elf-unique2048-cached'}
for name, arms in warm['cases'].items():
    assert set(arms) == {'baseline', 'candidate'}
    for evidence in arms.values():
        profiles = [*evidence['zero_collection_warmups'], evidence['unchanged_client_argv_probe']]
        assert len(profiles) == 6
        for profile in profiles:
            assert profile['summary_ir'] == 0 and sha(profile['path']) == profile['sha256']
        if name == 'elf-null-relink':
            assert evidence['null_link_reported'] and evidence['null_path_witness']['actual_null_path']
incremental = json.loads((records / 'incremental-baseline-preflight.json').read_text())
assert incremental['status'] == 'passed matched warm replacement preflight'
assert incremental['source_commit'] == receipt['qualified_source_commit']
assert incremental['binary_sha256'] == {'baseline': baseline['baseline_binary_sha256'], 'candidate': receipt['candidate_binary_sha256']}
assert incremental['all_instruction_collection_disabled'] and incremental['all_both_arm_oracles_passed']
assert incremental['outputs_byte_identical'] and len(incremental['arms']) == 2
for arm in incremental['arms']:
    assert arm['replacement_summary_ir'] == 0 and arm['replacement_collection_disabled']
    assert sha(arm['replacement_trace']) == arm['replacement_trace_sha256']
    assert arm['proof']['actual_replace_link'] and arm['proof']['all_untouched_function_bytes_equal']
common = json.loads((records / 'common-archive-candidate-preflight.json').read_text())
assert common['status'] == 'passed' and common['qualified_source_commit'] == receipt['qualified_source_commit']
assert common['candidate_sha256'] == receipt['candidate_binary_sha256']
assert common['baseline_binary_sha256'] == baseline['baseline_binary_sha256'] and common['byte_equal_to_baseline']
assert common['source_guards_verified_before_after']

for path in [*records.glob('open53-*-input-receipt.json'), records / 'loong-input-receipt.json']:
    item = json.loads(path.read_text())
    item.update(head=receipt['qualified_source_commit'], production_file_sha256=receipt['production_file_sha256'],
                baseline=baseline['baseline_binary'], baseline_source=baseline['baseline_source'],
                baseline_sha256=baseline['baseline_binary_sha256'])
    path.write_text(json.dumps(item, indent=2) + '\n')
assert plan['workload_count'] == len(plan['workloads']) == 43
assert all(workload['strict_byte_equality'] for workload in plan['workloads'])
assert plan['measurement_policy']['pairs'] == 3
assert plan['measurement_policy']['order'] == ['AB', 'BA', 'AB']
assert plan['measurement_policy']['strict_instruction_budget_percent'] == 1.0
helpers = sorted(set(plan['helper_sha256']) | {'freeze-performance-plan.py'})
plan.update(baseline_source=baseline['baseline_source'], actual_baseline_build_source=baseline['baseline_source'],
            baseline_binary_sha256=baseline['baseline_binary_sha256'],
            qualified_source_commit=receipt['qualified_source_commit'],
            functional_gate_sha256=functional,
            cache_upgrade_proof=dict(status='passed correct-to-correct cache compatibility proof; no selected-bug reproduction claim', proof_name=cache['proof_name'],
                                     report=str(Path(args.cache_gate).resolve()), report_sha256=sha(args.cache_gate)),
            helper_sha256={name: sha(records / name) for name in helpers})
metadata = ['helper-maintenance/source-adapters.json','helper-maintenance/optional_imports.original.rs','helper-maintenance/optional_imports.adapted.rs', 'canonical-reference-oracle/declaration.json','canonical-reference-oracle/original-audit44-coffharness.rs','canonical-reference-oracle/corrected-audit44-coffharness.rs','canonical-reference-oracle/reference-matrix.json', 'wasm-performance-plan.json', 'wasm-candidate-preflight.json', 'common-archive-candidate-preflight.json', 'baseline-source-manifest.json', 'canonical-harness-source-manifest.json', 'functional-plan.json', 'preservation-plan.json', 'prerequisite-evidence.json', 'functional-case-environment.json', 'scope.json', 'coff-input-timestamps.json', 'loong-input-receipt.json',
            'open53-longname-archive-diagnostic-input-receipt.json',
            'open53-cpp-archive-diagnostic-input-receipt.json', 'open53-lto512-diagnostic-input-receipt.json',
            'baseline38-preflight.json', 'supplemental-baseline-preflight.json',
            '43-matched-warm-context-preflight.json']
if (records / 'cache-upgrade-fixture.json').exists():
    metadata.append('cache-upgrade-fixture.json')
for name in ['incremental-performance-plan.json', 'incremental-baseline-preflight.json',
             'common-archive-performance-plan.json', 'common-archive-baseline-preflight.json']:
    if (records / name).exists():
        metadata.append(name)
for name in ['baseline-rejections.json', 'rejected-baseline-cache-contamination/rejection.json']:
    if (records / name).exists():
        metadata.append(name)
plan['metadata_sha256'] = {name: sha(records / name) for name in metadata}
# Bind the complete helpers/metadata first, but retain the closed counter gate
# until the actual measurement guard verifies both complete source trees.
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
nodes = [node for node in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(node, ast.FunctionDef)
         and node.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), '<actual full source guard>', 'exec'), namespace)
namespace['verify_snapshot']()
plan.update(frozen=True, status='frozen; root functional/source/input gates passed; counters authorized',
            frozen_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            postmerge_validation_scope=dict(current_profiles=['optimized'],current_optimized_regression_methods=205,affected_test_report=dict(path=str(Path(args.affected_report).resolve()),sha256=sha(args.affected_report)),prior_qualified_source='0f849cf890231356580a4bc9b6498f0ac047dca6',prior_debug_and_full1293_are_historical=True))
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
print('Frozen43 after current optimized205 and affected-target gates; prior debug/full1293 remain scoped to Q0F. No counters run.')
