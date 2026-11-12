#!/usr/bin/env python3
"""Root-only assemble43 completed control reports; never runs counters or archives."""
from pathlib import Path
import argparse,ast,datetime,hashlib,json,math,statistics,subprocess
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--records',required=True,type=Path);p.add_argument('--root',required=True,type=Path);a=p.parse_args()
records=a.records.resolve(strict=True);root=a.root.resolve(strict=True);sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest();read=lambda p:json.loads(Path(p).read_text())
assert not (root/'performance-results.json').exists(),'Retain every earlier assembly'
plan=read(records/'performance-plan.json');receipt=read(records/'candidate-build-receipt.json');baseline=read(records/'baseline-build-receipt.json');names=[x['name'] for x in plan['workloads']]
assert plan['frozen'] is True and plan['status']=='frozen; root functional/source/input gates passed; counters authorized'
assert len(names)==len(set(names))==plan['workload_count']==43
assert receipt['candidate_build_status']=='ready' and receipt['qualified_source_commit']==plan['qualified_source_commit'] and receipt['baseline_source']==baseline['baseline_source']==plan['baseline_source']=='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
assert plan['measurement_policy']['pairs']==3 and plan['measurement_policy']['order']==['AB','BA','AB'] and plan['measurement_policy']['strict_instruction_budget_percent']==1.0
assert all(x['strict_byte_equality'] for x in plan['workloads'])
binaries={'baseline':Path(baseline['baseline_binary']),'candidate':Path(receipt['candidate_binary'])};expected={'baseline':baseline['baseline_binary_sha256'],'candidate':receipt['candidate_binary_sha256']}
nodes=[n for n in ast.walk(ast.parse((records/'measure.py').read_text())) if isinstance(n,ast.FunctionDef) and n.name in {'production_path','changed_production_paths','verify_snapshot'}];assert len(nodes)==3
scope=dict(Path=Path,subprocess=subprocess,hashlib=hashlib,json=json,receipt=receipt,digest=sha);exec(compile(ast.Module(body=nodes,type_ignores=[]),'<actual full source guard>','exec'),scope)
def guard():
 scope['verify_snapshot']()
 assert all(sha(path)==expected[arm] and path.stat().st_nlink==1 for arm,path in binaries.items())
 assert all(sha(records/name)==digest for name,digest in plan['helper_sha256'].items())
 assert all(sha(records/name)==digest for name,digest in plan['metadata_sha256'].items())
guard()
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
report=aggregate()
(root/'performance-results.json').write_text(json.dumps(report,indent=2)+'\n')
(root/'assembly-receipt.json').write_text(json.dumps(dict(status='assembled actual43 completed control reports; scoped functional qualification remains separate',assembler=str(Path(__file__).resolve()),assembler_sha256=sha(__file__),qualified_source_commit=receipt['qualified_source_commit'],reports={name:dict(path=str(root/name/'report.json'),sha256=sha(root/name/'report.json')) for name in ['main38','longname','cpp','lto512','loong','cache-upgrade']},automatic_archive=False,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat()),indent=2)+'\n')
print(json.dumps(dict(status='assembled accepted43',report=str(root/'performance-results.json'),maximum_increase_percent=report['maximum_increase']['paired_median_percent'])))
