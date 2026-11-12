#!/usr/bin/env python3
"""Root-only final import: validate real completed gates, counters and archives.

No builds, tests, links, counters, Git writes or publication are performed.
No success record is written unless every supplied actual gate verifies.
"""
import argparse
import ast
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import tarfile
import tomllib
from open31_focused_maintenance import APPROVED, verify_maintenance

BASE = '994a7c0c317fd0544a233468e21514c27c2b27c8'
QUALIFIED = '28d38d8f293f5acab434b02239ec381c2983bab4'
ORDER = ['AB', 'BA', 'AB']
parser = argparse.ArgumentParser(description=__doc__)
for name in ['main43', 'incremental', 'common', 'debug-gate', 'optimized-gate', 'focused-report', 'focused-plan', 'out']:
    parser.add_argument('--' + name, type=Path, required=True)
parser.add_argument('--records', type=Path, default=Path('/workspace/bald/docs/audit34/open31-integration-2026-11-12'))
parser.add_argument('--archive', type=Path, action='append', required=True, help='raw-archive.json for each accepted counter root; repeat for main43,44,45.')
parser.add_argument('--retained-attempt', type=Path, action='append', required=True, help='Every earlier failed/rejected attempt report or raw archive directory; root supplies complete list.')
args = parser.parse_args()
read = lambda p: json.loads(Path(p).read_text())
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
ref = lambda p: dict(path=str(Path(p).resolve(strict=True)), sha256=sha(p))
records = args.records.resolve(strict=True)
assert not args.out.exists(), 'Retain prior final imports.'
plan = read(records/'performance-plan.json')
receipt = read(records/'candidate-build-receipt.json')
baseline = read(records/'baseline-build-receipt.json')
assert plan['frozen'] is True and plan['status'] == 'frozen; root functional/source/input gates passed; counters authorized'
assert receipt['candidate_build_status'] == 'ready' and baseline['baseline_ready'] is True
assert receipt['qualified_source_commit'] == QUALIFIED == plan['qualified_source_commit']
assert baseline['baseline_source'] == receipt['baseline_source'] == plan['baseline_source'] == BASE
assert Path(receipt['report_directory']).resolve(strict=True) == records
expected_binary = dict(baseline=baseline['baseline_binary_sha256'],candidate=receipt['candidate_binary_sha256'])
assert sha(baseline['baseline_binary']) == expected_binary['baseline']
assert sha(receipt['candidate_binary']) == expected_binary['candidate']
assert plan['measurement_policy']['pairs'] == 3 and plan['measurement_policy']['order'] == ORDER
assert plan['measurement_policy']['strict_instruction_budget_percent'] == 1.0
assert plan['workload_count'] == len(plan['workloads']) == 43
assert all(w['strict_byte_equality'] is True for w in plan['workloads'])
assert all(sha(records/n)==h for n,h in plan['helper_sha256'].items())
assert all(sha(records/n)==h for n,h in plan['metadata_sha256'].items())

# Run the existing read-only complete source/binary guard, not a weaker clone.
nodes = [n for n in ast.walk(ast.parse((records/'measure.py').read_text())) if isinstance(n,ast.FunctionDef) and n.name in {'production_path','changed_production_paths','verify_snapshot'}]
assert len(nodes)==3
namespace = dict(Path=Path,subprocess=subprocess,hashlib=hashlib,json=json,receipt=receipt,digest=sha)
exec(compile(ast.Module(body=nodes,type_ignores=[]),'<qualified complete source guard>','exec'),namespace)
namespace['verify_snapshot']()

functional = {}
required_logs = {}
for profile,path in [('debug',args.debug_gate),('optimized',args.optimized_gate)]:
    gate=read(path)
    assert gate['status']=='passed' and gate['profile']==profile and gate['qualified_source_commit']==QUALIFIED
    assert gate['selected_findings_passed']==gate['selected_primary_method_count']==gate['selected_method_case_count']==31
    assert gate['preservation_passed']==gate['preservation_expected']==142 and gate['exact_method_case_count']==173
    assert set(gate['selected_findings'])==set(plan['selected_findings'])
    assert gate['no_skips'] is True and gate['binary_sha256_before_after_identical'] is True
    assert gate['canonical_original_suite_source_bytes_verified'] is True
    assert gate['canonical_harness_source_manifest_sha256']==sha(records/'canonical-harness-source-manifest.json')
    assert sha(gate['binary'])==gate['binary_sha256']
    if profile=='optimized':assert gate['binary_sha256']==expected_binary['candidate']
    assert sha(path)==plan['functional_gate_sha256'][profile]['sha256']
    for item in gate['inputs'].values():assert sha(item['path'])==item['sha256']
    # Importer already proved exact argv/source/env; retain and recheck all173 actual logs.
    for row in read(gate['inputs']['results']['path']):
        assert row['status']=='passed' and row['rc']==0 and not row['explicit_skip_notices']
        assert sha(row['log'])==row['log_sha256']
        required_logs[Path(row['log']).resolve(strict=True)]=row['log_sha256']
        assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored',Path(row['log']).read_text())==[('ok','1','0','0')]
    functional[profile]=ref(path)

# The original new-name/cache-version proof remains part of the frozen gate.
cache=read(plan['cache_upgrade_proof']['report'])
assert sha(plan['cache_upgrade_proof']['report'])==plan['cache_upgrade_proof']['report_sha256']
assert cache['status']=='passed' and cache['qualified_source_commit']==QUALIFIED
assert cache['baseline_binary_sha256']==expected_binary['baseline'] and cache['candidate_binary_sha256']==expected_binary['candidate']
for field in ['baseline_finding_reproduced','candidate_finding_fixed','stale_cache_rejected','corrected_null_reuse_verified','source_guards_verified_at_start_and_end','all_retained_cache_snapshot_sizes_and_hashes_verified_at_end']:assert cache[field] is True

measured = {}
controls = []
def trace(path, count):
    path=Path(path).resolve(strict=True)
    assert path not in measured,('Counter reused for two arms',str(path))
    text=path.read_text()
    assert re.findall(r'^events:\s*(.+)$',text,re.M)==['Ir']
    summaries=re.findall(r'^summary:\s*(\d+)\s*$',text,re.M)
    assert len(summaries)==1 and int(summaries[0])==count and count>0
    measured[path]=dict(**ref(path),bytes=path.stat().st_size,instructions=count)

def counts(row):
    c=row['instructions'];h=row['output_sha256']
    assert set(c)==set(h)=={'baseline','candidate'}
    assert all(len(c[a])==len(h[a])==3 for a in c)
    assert all(type(v) is int and v>0 for a in c for v in c[a])
    assert all(re.fullmatch('[0-9a-f]{64}',v) for a in h for v in h[a])
    delta=statistics.median(v/u-1 for u,v in zip(c['baseline'],c['candidate']))*100
    assert math.isfinite(delta) and abs(delta-row['paired_median_percent'])<1e-10 and delta<1.0
    assert len(set(h['baseline']+h['candidate']))==1
    assert row.get('outputs_equal',row.get('outputs_byte_identical')) is True
    return delta

main=read(args.main43);main_root=args.main43.resolve(strict=True).parent
assert main['status']=='accepted' and main['qualified_source_commit']==QUALIFIED and main['baseline_source']==BASE
assert main['binary_sha256']==expected_binary and main['workload_count']==len(main['controls'])==43
assert main['all_workloads_passed'] is True and main['all_correctness_oracles_passed'] is True
assert main['byte_identical_workloads']==43 and main['three_pairs_per_workload'] is True
assert main['pair_order']==ORDER and main['strict_budget_percent']==1.0
assert main['helper_sha256']==plan['helper_sha256']
assert main['qualified_git_tree']==receipt['qualified_git_tree']
main_guard=read(main_root/'final-source-guard.json')
assert main_guard['status']=='passed' and main_guard['qualified_source_commit']==QUALIFIED
assert main_guard['binary_sha256']==expected_binary and main_guard['helper_sha256']==plan['helper_sha256']
assert {r['name'] for r in main['controls']}=={w['name'] for w in plan['workloads']}
raw_main=read(main_root/'main38/report.json')
assert raw_main['status']=='accepted' and raw_main['pairs']==3 and raw_main['strict_instruction_budget_percent']==1.0
assert not raw_main['diagnostic_selection']
assert raw_main['control_order']==raw_main['full_control_order']==[w['name'] for w in plan['workloads'][:38]]
assert raw_main['binary_sha256']==expected_binary
assert raw_main['harness_sha256']==plan['helper_sha256']['measure.py']
assert raw_main['input_sha256']==plan['main38_input_sha256']
for row in main['controls']:
    name=row['name'];delta=counts(row);raw=read(main_root/row['record'])
    if row['record']=='main38/report.json':
        actual=raw['cases'][name]
        assert row==dict(name=name,**actual,record=row['record']) and row['pass'] is True
        if row.get('correctness_oracle'):assert row['candidate_reference_checks']==[True]*3
        if name=='elf-null-relink':
            assert all(row['unmeasured_cache_evidence'][a]['null_link_reported'] is True for a in ['baseline','candidate'])
        if name=='elf-icf-proof-reuse':
            for arm in ['baseline','candidate']:
                evidence=row['unmeasured_cache_evidence'][arm]
                assert evidence['force_relink'] is True and evidence['null_link_reported'] is False
                assert evidence['reported_reused_candidates_total']==0
                assert all(v==0 for v in evidence['reported_reused_candidate_groups'])
                proofs=row['fresh_icf_folding_proofs'][arm];assert len(proofs)==3
                for proof in [evidence['fresh_icf_projection'],*proofs]:
                    symbols,table=proof['canonical_functions'],proof['table']
                    assert set(symbols)=={f'f{i}' for i in range(16)}
                    assert all(v['section']=='.text' and v['type']==2 and v['bind']==1 and v['size']>0 and v['value']>0 for v in symbols.values())
                    assert len({v['value'] for v in symbols.values()})==16
                    assert table['entry_count']==len(table['values'])==512 and table['word_size'] in {4,8}
                    assert table['byte_count']==512*table['word_size'] and table['offset_in_file_data']>=0
                    assert table['offset_in_file_data']+table['byte_count']<=table['file_data_bytes']
                    assert all(v==symbols[f'f{i%16}']['value'] for i,v in enumerate(table['values']))
        pattern=lambda pair,arm:f'{name}-{pair}-{arm}.cg'
    elif row['record']=='loong/report.json':
        shape=name.removeprefix('loong-got-');actual=raw['cases'][shape]
        assert row==dict(name=name,**actual,record=row['record'])
        assert raw['status']=='diagnostic-passed' and raw['pairs']==3 and raw['order']==ORDER and raw['strict_instruction_budget_percent']==1.0
        assert raw['binary_sha256']==expected_binary and raw['full_source_set_and_digests_verified_at_start_and_end'] is True
        assert raw['script_sha256']==plan['helper_sha256']['run-loong-got.py']
        assert row['pass'] is True and row['oracle_correct'] is True
        for arm in ['baseline','candidate']:
            assert len(row['oracle_proofs'][arm])==3
            for proof in row['oracle_proofs'][arm]:
                assert proof['pairs']==1024 and proof['targets_exact'] is True and proof['target_payloads_exact'] is True
                assert proof['got_size']==row['predeclared_oracle_requirements']['required_'+arm+'_got_size']
        pattern=lambda pair,arm:f'{shape}-pair{pair}-{arm}.cg'
    else:
        assert row==dict(name=name,**raw,record=row['record'],pass_result=True)
        assert raw['status']=='diagnostic-passed' and raw['pairs']==3 and raw['order']==ORDER and raw['strict_instruction_budget_percent']==1.0
        assert raw['binary_sha256']==expected_binary and raw['full_source_set_and_digests_verified_at_start_and_end'] is True
        assert raw['script_sha256']==plan['helper_sha256']['run-extra-archive.py']
        if name=='lto512':
            for arm in ['baseline','candidate']:
                assert len(raw['oracle_proofs'][arm])==3
                for proof in raw['oracle_proofs'][arm]:
                    assert proof['exported_FUNCTION_count']==proof['runtime']['called_exported_functions']==512
                    assert proof['runtime']['TLS_read_after_write']==22
        pattern=lambda pair,arm:f'pair{pair}-{arm}.cg'
    for pair in range(3):
        for arm in ['baseline','candidate']:trace((main_root/row['record']).parent/pattern(pair,arm),row['instructions'][arm][pair])
    controls.append(dict(name=name,instructions=row['instructions'],output_sha256=row['output_sha256'],paired_median_percent=delta,byte_identical=True,oracles_passed=True,evidence=ref(main_root/row['record'])))
assert len(measured)==258

for label,path,plan_name in [('incremental44',args.incremental,'incremental-performance-plan.json'),('common45',args.common,'common-archive-performance-plan.json')]:
    item=read(path);p=read(records/plan_name)
    assert item['status']=='accepted' and item['qualified_source_commit']==QUALIFIED and item['baseline_source']==BASE
    assert item['binary_sha256']==expected_binary
    assert item['pairs']==3 and item['pair_order']==ORDER and item['strict_instruction_budget_percent']==1.0
    assert item['metric']=='Ir' and item['trace_children'] is False
    assert item['frozen43_plan_sha256']==sha(records/'performance-plan.json')
    assert item['candidate_receipt_sha256']==sha(records/'candidate-build-receipt.json')
    assert item['helper_sha256']==p['helper_sha256']
    key='incremental_plan_sha256' if label=='incremental44' else 'common_plan_sha256'
    assert item[key]==sha(records/plan_name) and item['input_sha256']==p['fixture_sha256']
    for field in ['all_six_oracles_passed','source_guards_verified_before_after_every_arm','immutable_binaries_verified_before_after_every_arm','raw_traces_and_outputs_retained']:assert item[field] is True
    delta=counts(item)
    assert [(r['pair'],r['arm']) for r in item['runs']]==[(pair,'baseline' if letter=='A' else 'candidate') for pair,order in enumerate(ORDER) for letter in order]
    for run in item['runs']:
        assert run['instructions']==item['instructions'][run['arm']][run['pair']]
        assert sha(run['raw_callgrind'])==run['raw_callgrind_sha256']
        assert Path(run['raw_callgrind']).stat().st_size==run['raw_callgrind_bytes']
        trace(run['raw_callgrind'],run['instructions'])
        assert sha(run['oracle_proof'])==run['oracle_proof_sha256']
        proof=read(run['oracle_proof']);assert proof['status']=='passed'
        if label=='incremental44':
            assert run['returncode']==0 and '--trace-children=no' in run['command']
            assert proof['actual_replace_link'] is True and proof['all_untouched_function_bytes_equal'] is True
        else:
            assert proof['all_64_values_match_gnu'] is True and proof['metadata_matches_gnu'] is True
            text=Path(run['raw_callgrind']).read_text()
            assert int(re.search(r'^pid:\s*(\d+)\s*$',text,re.M)[1])==run['link_receipt']['linker_parent_pid']
    controls.append(dict(name=item['control'],instructions=item['instructions'],output_sha256=item['output_sha256'],paired_median_percent=delta,byte_identical=True,oracles_passed=True,evidence=ref(path)))
assert len(controls)==45 and len(measured)==270

# Complete actual focused target coverage; empty harnesses are disclosed.
focus=read(args.focused_report);focus_plan=read(args.focused_plan)
focus_count=focus_plan['test_target_count']
normalization=focus['normalization_provenance']
assert normalization['status']=='verified focused classifier corrections; raw classification retained'
assert normalization['source_commit']==QUALIFIED and normalization['raw_status']=='failed'
assert normalization['all_planned_targets_argv_logs_compile_artifacts_and_protected_guards_verified'] is True
assert normalization['no_tests_builds_counters_or_git_mutations'] is True and normalization['raw_evidence_not_modified'] is True
assert normalization['unresolved_failures']==[], 'Genuine focused failures remain unresolved; final gate stays closed.'
for key in ['raw_report','plan','importer']:
    item=normalization[key]
    assert sha(item['path'])==item['sha256'] and Path(item['path']).stat().st_size==item['bytes']
assert Path(normalization['plan']['path']).resolve(strict=True)==args.focused_plan.resolve(strict=True)
raw_focus=read(normalization['raw_report']['path'])
assert raw_focus['format']=='open31-focused-results-v1' and raw_focus['status']=='failed' and raw_focus['totals']['failed']==2
assert raw_focus['totals']==normalization['raw_totals'] and len(raw_focus['results'])==focus_count
unchanged=lambda value:{k:v for k,v in value.items() if k not in {'format','status','results','totals','normalization_provenance'}}
assert unchanged(raw_focus)==unchanged(focus)
required_logs[Path(normalization['raw_report']['path']).resolve(strict=True)]=normalization['raw_report']['sha256']
assert len(normalization['normalized_rows'])==1
nested_proofs={p['row_index']:p for p in normalization['normalized_rows']}
assert len(normalization['custom_program_rows'])==1
custom_proofs={p['row_index']:p for p in normalization['custom_program_rows']}

adapters=focus.get('test_source_adapters') or {}
assert set(adapters)==set(APPROVED)
canonical_paths=set(read(records/'canonical-harness-source-manifest.json')['file_sha256'])
assert all(not namespace['production_path'](name) for name in adapters)
maintenance_proof=verify_maintenance(adapters,focus['producer'],canonical_paths)
assert maintenance_proof==normalization['maintenance_proof']
assert any(Path(path).name=='open31-integration-focused-source-adapters.json' and read(path)==adapters for path in focus['input_sha256'])
assert focus['format']=='open31-focused-normalized-v1' and focus['status']=='passed'
assert focus['source']==focus_plan['source']==QUALIFIED and focus_plan['baseline']==BASE
assert focus['expected_targets']==focus_count
assert len(focus['results'])==focus['totals']['targets']==focus_count and focus['totals']['failed']==0
assert focus['totals']['passed']+focus['totals']['empty']+focus['totals']['custom']==focus_count
assert focus['totals']['custom']==1 and focus['totals']['custom_records_verified']==28
assert {'bald-lto/lto','bald-wasm/lto'}<=set(focus_plan['features'])
for path,digest in focus['input_sha256'].items():assert sha(path)==digest
compile=focus['compile']
assert compile['returncode']==0 and compile['timed_out'] is False and compile['compiler_errors']==[]
assert compile['build_finished']==[True] and compile['emitted_test_artifacts']==focus_count and compile['missing_targets']==[]
for stream in ['stdout','stderr']:
    assert sha(compile[stream])==compile[stream+'_sha256']
    required_logs[Path(compile[stream]).resolve(strict=True)]=compile[stream+'_sha256']
assert [r['target'] for r in focus['results']]==focus_plan['targets']
abi=[]
for row_index,run in enumerate(focus['results']):
    original=raw_focus['results'][row_index]
    untouched=lambda value:{k:v for k,v in value.items() if k not in {'status','summaries','raw_classifier_status','raw_summaries','outer_summary','nested_summaries','summary_interpretation','custom_program_proof'}}
    assert untouched(original)==untouched(run)
    assert run['raw_classifier_status']==original['status'] and run['raw_summaries']==original['summaries']
    assert run['status'] in {'passed','passed-empty','passed-custom'} and run['returncode']==0 and run['timed_out'] is False
    for stream in ['stdout','stderr']:
        assert sha(run[stream])==run[stream+'_sha256']
        required_logs[Path(run[stream]).resolve(strict=True)]=run[stream+'_sha256']
    if run['status']=='passed-custom':
        assert row_index in custom_proofs and row_index not in nested_proofs
        proof=custom_proofs[row_index]
        assert run['custom_program_proof']==proof and original['status']=='failed'
        assert run['summaries']==original['summaries']==run['nested_summaries']==[] and run['outer_summary'] is None
        assert proof['kind']=='harness_false_asserted_json_program' and proof['source_commit']==QUALIFIED and proof['harness'] is False and proof['returncode']==0
        name='crates/bald-pe-incr-model/tests/key_allocations.rs';manifest='crates/bald-pe-incr-model/Cargo.toml';reference='crates/bald-pe-incr-model/tests/reference/mod.rs'
        assert run['target']['source_relative']==name and proof['manifest_path']==manifest
        source_bytes={path:subprocess.check_output(['git','show',QUALIFIED+':'+path],cwd='/workspace/bald') for path in [name,manifest,reference]}
        assert {path:hashlib.sha256(body).hexdigest() for path,body in source_bytes.items()}==proof['source_sha256']
        declarations=tomllib.loads(source_bytes[manifest].decode())['test']
        assert [d for d in declarations if d['name']=='key_allocations']==[dict(name='key_allocations',harness=False)]
        source=source_bytes[name]
        snippets=[b'for count in [0, 1, 16, 4096]',b'for shape in ["plain", "leaders", "star", "chain", "forward", "self", "cycle"]',b'let (expected, ba, br, bb) = counted(|| reference::section_keys(&object, &roles));',b'let (actual, aa, ar, ab) = counted(|| section_keys(&object, &roles));',b'assert_eq!(actual, expected, "{shape}-{count}");',b'assert_eq!(actual.capacity(), expected.capacity());',b'assert!(actual.iter().zip(&expected).all(|(a, b)| a.capacity() == b.capacity()), "{shape}-{count}");',b'assert!(aa <= ba && ar <= br && ab <= bb, "{shape}-{count}: ({ba},{br},{bb}) -> ({aa},{ar},{ab})");',b'if count >= 16 && shape != "leaders"',b'assert!(aa < ba, "{shape}-{count}");',b'println!(']
        positions=[source.index(item) for item in snippets];assert positions==sorted(positions) and b'catch_unwind' not in source
        actual_records=[json.loads(line) for line in Path(run['stdout']).read_text().splitlines() if line.strip()]
        cases=[f'{shape}-{count}' for count in [0,1,16,4096] for shape in ['plain','leaders','star','chain','forward','self','cycle']]
        assert actual_records==proof['records'] and len(actual_records)==proof['expected_case_count']==28
        assert [r['case'] for r in actual_records]==proof['expected_cases']==cases
        fields={'case','before_alloc','after_alloc','before_realloc','after_realloc','before_requested','after_requested'}
        for record in actual_records:
            assert set(record)==fields and all(type(record[k]) is int and record[k]>=0 for k in fields-{'case'})
            assert all(record['after_'+key]<=record['before_'+key] for key in ['alloc','realloc','requested'])
            shape,count=record['case'].rsplit('-',1)
            if int(count)>=16 and shape!='leaders':assert record['after_alloc']<record['before_alloc']
        for stream in ['stdout','stderr']:assert proof[stream]['sha256']==run[stream+'_sha256'] and Path(proof[stream]['path']).resolve(strict=True)==Path(run[stream]).resolve(strict=True)
    else:
        assert row_index not in custom_proofs
        summaries=run['summaries'];assert len(summaries)==1
        s=summaries[0];assert s['status']=='ok' and s['failed']==s['filtered']==0
        assert run['outer_summary']==s==original['summaries'][-1] and run['nested_summaries']==original['summaries'][:-1]
        assert run['status']==('passed' if s['passed'] else 'passed-empty')
        text=Path(run['stdout']).read_text(errors='replace')
        observed=[dict(status=m[0],passed=int(m[1]),failed=int(m[2]),ignored=int(m[3]),measured=int(m[4]),filtered=int(m[5])) for m in re.findall(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',text,re.M)]
        assert observed==original['summaries'] and all(x['status']=='ok' and x['failed']==x['filtered']==0 for x in observed)
        if run['nested_summaries']:
            assert row_index in nested_proofs and len(observed)==2 and original['status']=='failed'
            proof=nested_proofs[row_index]
            locale='crates/bald-elf-lib/tests/locale.rs';method='embedded_calls_refresh_locale_on_the_same_host_thread'
            assert run['target']['source_relative']==proof['source_path']==locale and proof['source_commit']==QUALIFIED
            source=subprocess.check_output(['git','show',QUALIFIED+':'+locale],cwd='/workspace/bald')
            assert hashlib.sha256(source).hexdigest()==proof['source_sha256']
            assert b'Command::new(std::env::current_exe().unwrap())' in source and b'assert!(status.success());' in source
            assert b'if std::env::var_os(CHILD).is_none()' in source and b'.env(CHILD, "1")' in source
            assert proof['child_exit_status_asserted'] is True and proof['child_method']==method
            assert proof['child_self_exec_argv']==['--exact',method,'--test-threads=1']
            assert proof['observed_summaries']==observed and proof['outer_summary']==s and proof['nested_summaries']==run['nested_summaries']
            assert all(x==dict(status='ok',passed=1,failed=0,ignored=0,measured=0,filtered=0) for x in observed)
            assert text.count('running 1 test')==2 and text.count('test '+method+' ... ')==2
            for stream in ['stdout','stderr']:assert proof[stream]['sha256']==run[stream+'_sha256'] and Path(proof[stream]['path']).resolve(strict=True)==Path(run[stream]).resolve(strict=True)
        else:
            assert row_index not in nested_proofs and original['status']==run['status']
        if run['target']['expected_test_name']:
            assert run['target']['expected_test_name']=='independent_plugin_abi_descriptors_and_failure_cleanup'
            assert s['passed']==1 and s['ignored']==0 and 'test independent_plugin_abi_descriptors_and_failure_cleanup ... ok' in text
            abi.append(run)
    disposal=run.get('disposal_receipt')
    if disposal:
        assert disposal['pending'] is False and disposal['action']=='unlink'
        assert disposal['exact_emitted_target'] is True and disposal['unprotected'] is True and disposal['not_active'] is True
        assert disposal['sha256']==run['artifact']['sha256'] and disposal['stat_before']==run['artifact']['stat']
    else:assert sha(run['artifact']['executable'])==run['artifact']['sha256']
assert len(abi)==1
assert focus['totals']['assertions_passed']==sum(r['outer_summary']['passed'] for r in focus['results'] if r['outer_summary'] is not None)
assert focus['totals']['ignored']==sum(r['outer_summary']['ignored'] for r in focus['results'] if r['outer_summary'] is not None)
assert focus['totals']['nested_harness_summaries']==sum(len(r['nested_summaries']) for r in focus['results'])==1
assert focus['totals']['nested_assertions_passed']==sum(x['passed'] for r in focus['results'] for x in r['nested_summaries'])==1
for path,old in focus['protected'].items():assert sha(path)==old['sha256']

# Lossless archives must cover each accepted measured counter by source path.
archived={};archives=[]
for report_path in args.archive:
    report=read(report_path);folder=report_path.resolve(strict=True).parent;manifest=read(folder/'raw-manifest.json')
    assert report['status']=='passed' and report['every_member_decompressed_sha256_and_size_verified'] is True and report['originals_rechecked_and_retained'] is True
    entries=manifest['files'];seen=set()
    for part in report['archives']:
        archive_path=folder/part['archive'];assert sha(archive_path)==part['sha256'] and archive_path.stat().st_size==part['bytes']
        members=[]
        with tarfile.open(archive_path,'r:gz') as tar:
            for member in tar:
                name=member.name;assert name in entries and name not in seen
                entry=entries[name]
                if entry['kind']=='symlink':
                    assert member.issym() and member.linkname==entry['target']
                    body=os.fsencode(member.linkname)
                    assert len(body)==entry['size'] and hashlib.sha256(body).hexdigest()==entry['sha256']
                else:
                    assert member.isfile() and member.size==entry['size']
                    assert hashlib.file_digest(tar.extractfile(member),'sha256').hexdigest()==entry['sha256']
                seen.add(name);members.append(name)
        assert set(members)==set(part['members'])
    assert seen==set(entries) and len(seen)==report['member_count']
    source_root=Path(manifest['source_root']).resolve(strict=True)
    for name,entry in entries.items():
        if name.startswith('attempt/') and entry['kind']=='file':
            original=source_root/name.removeprefix('attempt/')
            assert sha(original)==entry['sha256'] and original.stat().st_size==entry['size']
            archived[original.resolve()]=entry['sha256']
    archives.append(dict(report=ref(report_path),manifest=ref(folder/'raw-manifest.json'),member_count=report['member_count']))
assert all(archived.get(path)==item['sha256'] for path,item in measured.items()),'Some accepted raw counter is not losslessly archived.'
assert all(archived.get(path)==digest for path,digest in required_logs.items()),'Some functional/focused raw log is not losslessly archived.'
retained=[]
for path in args.retained_attempt:
    path=path.resolve(strict=True)
    files=[path] if path.is_file() else sorted(p for p in path.rglob('*') if p.is_file() and not p.is_symlink())
    assert files,'Retained attempt has no evidence'
    retained.append(dict(path=str(path),files=[ref(p) for p in files],boundary='Root-supplied complete prior-attempt inventory; no previous failure counts as coverage or performance acceptance.'))
namespace['verify_snapshot']()
assert sha(baseline['baseline_binary'])==expected_binary['baseline'] and sha(receipt['candidate_binary'])==expected_binary['candidate']
summary=dict(status='accepted',qualified_source_commit=QUALIFIED,fixed_task_baseline=BASE,binary_sha256=expected_binary,
    workload_count=45,all_workloads_passed=True,byte_identical_workloads=45,all_correctness_oracles_passed=True,
    pairs_per_control=3,pair_order=ORDER,strict_instruction_budget_percent=1.0,
    metric='parent-process Callgrind Ir; compiler/plugin child workers and elapsed time outside claim',
    maximum_increase=max(controls,key=lambda r:r['paired_median_percent']),controls=controls,collected_traces=270,
    actual_raw_counter_receipts=list(measured.values()),archived_functional_and_focused_logs=len(required_logs),accepted_raw_archives=archives,retained_attempts=retained,
    functional_gates=functional,focused_coverage=dict(report=ref(args.focused_report),raw_report=normalization['raw_report'],normalization_importer=normalization['importer'],nested_success_proofs=normalization['normalized_rows'],custom_program_proofs=normalization['custom_program_rows'],plan=ref(args.focused_plan),totals=focus['totals'],enabled_independent_plugin_abi_passed=1,test_source_adapters=adapters,maintenance_reference_proof=maintenance_proof,adapter_boundary='Six exact helper-test API/fixture/oracle maintenance patches backed by genuine LLD23/baseline/reference evidence; canonical173 suites and production files remain exactly qualified28d.'),
    source_and_binary_guards_verified_before_after_import=True,
    boundary='Qualifies exactly28d38d8f293f5acab434b02239ec381c2983bab4 against fixed994. Six explicit helper-test API/fixture/oracle patches and reference evidence are separately verified; no later-main production equivalence, child-worker instruction, elapsed-time, or publication claim.',
    recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
evidence=dict(importer=ref(Path(__file__).resolve()),status='all actual qualification gates verified; publication still pending',qualified_source_commit=QUALIFIED,
    performance_sources={name:ref(path) for name,path in [('main43',args.main43),('incremental44',args.incremental),('common45',args.common)]},
    functional_gates=functional,cache_upgrade_proof=ref(plan['cache_upgrade_proof']['report']),
    frozen_plan=ref(records/'performance-plan.json'),candidate_build=ref(records/'candidate-build-receipt.json'),baseline_build=ref(records/'baseline-build-receipt.json'),
    focused_coverage=summary['focused_coverage'],archives=archives,retained_attempts=retained,
    publication_boundary='Commit/push is root-owned. After publication of documentation plus the six verified helper-test API/fixture/oracle maintenance paths, run verify-publication.py; it must prove identical full production Git blobs and file hashes. Any production merge invalidates equivalence and needs separately scoped qualification.',
    ci_dispatched=False,recorded_utc=summary['recorded_utc'])
args.out.mkdir(parents=True,exist_ok=False)
(args.out/'performance45-results.json').write_text(json.dumps(summary,indent=2)+'\n')
(args.out/'final-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
print(json.dumps(dict(status='verified actual45+functional+focused+ABI+archives; publication pending',out=str(args.out),maximum_increase_percent=summary['maximum_increase']['paired_median_percent'])))
