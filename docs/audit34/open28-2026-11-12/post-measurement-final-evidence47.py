#!/usr/bin/env python3
"""Root-only final import: validate real completed gates, counters and archives.

No builds, tests, links, counters, Git writes or publication are performed.
No success record is written unless every supplied actual gate verifies.
"""
import argparse
import importlib.util
import struct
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
from canonical_suites import verify_canonical
from helper_oracle_recheck import verify_recheck
from build_source_provenance import verify_build_source
from wasm_runtime_environment import compiler_runtime,guard_environment,environment_record
from elf_oracles import elf,metadata_projection,symbol_attrs,tls_projection
from macho_oracles import macho as macho_projection
from loong_got_oracle import check as loong_check

BASE = '122028b7de7abb9bb09ce0222cadffd3afc1dafb'
QUALIFIED = None
ORDER = ['AB', 'BA', 'AB']
parser = argparse.ArgumentParser(description=__doc__)
for name in ['main43', 'incremental', 'common', 'wasm', 'debug-gate', 'optimized-gate', 'focused-report', 'focused-plan', 'out']:
    parser.add_argument('--' + name, type=Path, required=True)
parser.add_argument('--records', type=Path, default=Path('/workspace/bald/docs/audit34/open28-2026-11-12'))
parser.add_argument('--qualified', help='Optional explicit source check; default uses actual candidate-build receipt')
parser.add_argument('--macho-patch-receipt', type=Path)
parser.add_argument('--strength-variants', type=Path)
parser.add_argument('--helper-oracle-recheck', type=Path)
parser.add_argument('--upstream-order-variants', type=Path)
parser.add_argument('--archive', type=Path, action='append', required=True, help='raw-archive.json for each accepted counter root; repeat for main43,44,45,WASM46/47,functional/focused and other required logs.')
parser.add_argument('--retained-attempt', type=Path, action='append', required=True, help='Every earlier failed/rejected attempt report or raw archive directory; root supplies complete list.')
args = parser.parse_args()
QUALIFIED=args.qualified
read = lambda p: json.loads(Path(p).read_text())
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
ref = lambda p: dict(path=str(Path(p).resolve(strict=True)), sha256=sha(p))
records = args.records.resolve(strict=True)
assert not args.out.exists(), 'Retain prior final imports.'
plan = read(records/'performance-plan.json')
receipt = read(records/'candidate-build-receipt.json')
QUALIFIED=QUALIFIED or receipt['qualified_source_commit'];assert re.fullmatch('[0-9a-f]{40}',QUALIFIED)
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
canonical,canonical_proof=verify_canonical(records)
def fixture_module(name):
    spec=importlib.util.spec_from_file_location('final_'+name.replace('-','_'),records/(name+'.py'));module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
inc_fixture=fixture_module('incremental-fixture');common_fixture=fixture_module('common-archive-fixture')
layout_node=next(n for n in ast.parse((records/'measure.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='normalized_layout');layout_namespace=dict(Path=Path,struct=struct);exec(compile(ast.Module(body=[layout_node],type_ignores=[]),'<pure retained ELF geometry parser>','exec'),layout_namespace)
private_stats={str(Path(path).resolve()):(Path(path).stat().st_dev,Path(path).stat().st_ino,Path(path).stat().st_nlink,Path(path).stat().st_size) for path in [baseline['baseline_binary'],receipt['candidate_binary']]}
assert all(v[2]==1 for v in private_stats.values())

functional = {}
functional_build_sources = {}
required_logs = {}
for profile,path in [('debug',args.debug_gate),('optimized',args.optimized_gate)]:
    gate=read(path)
    assert gate['status']=='passed' and gate['profile']==profile and gate['qualified_source_commit']==QUALIFIED
    assert gate['selected_findings_passed']==gate['selected_method_case_count']==28
    assert gate['preservation_passed']==gate['preservation_expected']==177 and gate['exact_method_case_count']==205
    assert set(gate['selected_findings'])==set(plan['selected_findings'])
    assert gate['no_skips'] is True and gate['binary_sha256_before_after_identical'] is True
    assert gate['canonical_original_source_bytes_preserved_and_verified'] and gate['canonical_product_assertions_fixtures_flags_unchanged']
    assert gate['canonical_all_original_suite_source_bytes_unchanged'] is False
    assert gate['canonical_byte_identical_suite_count']==58 and gate['canonical_reference_oracle_correction_count']==1
    assert gate['canonical_reference_oracle_exception']==canonical_proof['reference_oracle_exception']
    assert gate['canonical_harness_source_manifest_sha256']==sha(records/'canonical-harness-source-manifest.json')
    assert sha(gate['binary'])==gate['binary_sha256']
    if profile=='optimized':assert gate['binary_sha256']==expected_binary['candidate']
    assert sha(path)==plan['functional_gate_sha256'][profile]['sha256']
    for item in gate['input_receipts']:assert sha(item['path'])==item['sha256']
    builds=[(item['path'],read(item['path'])) for item in gate['input_receipts'] if item['path'].endswith('.json')]
    builds=[(path,build) for path,build in builds if isinstance(build,dict) and build.get('candidate_binary_sha256')==gate['binary_sha256'] and build.get('qualified_source_commit')==QUALIFIED and build.get('profile') in ({'debug','dev'} if profile=='debug' else {'ci-test','optimized','release'})]
    assert len(builds)==1, 'Actual functional build receipt is missing or ambiguous'
    provenance=verify_build_source(records,builds[0][0],QUALIFIED,gate['binary_sha256'])
    if 'build_source_provenance' in gate:assert gate['build_source_provenance']==provenance
    functional_build_sources[profile]=provenance
    for field in ['actual_build_receipt','production_equivalence','original_build_jsonl','original_build_log']:
        if field in provenance:required_logs[Path(provenance[field]['path']).resolve()]=provenance[field]['sha256']

    assert sha(gate['raw_results']['path'])==gate['raw_results']['sha256'] and sha(gate['raw_summary']['path'])==gate['raw_summary']['sha256']
    # Importer already proved exact argv/source/env; retain and recheck all205 actual logs.
    actual=read(gate['raw_results']['path']);assert actual==read(gate['raw_summary']['path'])['cases'] and len(actual)==205
    assert {(r['suite'],r['method']) for r in actual}=={(r['suite'],r['method']) for r in read(records/'functional-plan.json')['methods']}
    for row in actual:
        assert row['status']=='passed' and row['rc']==0 and not row['explicit_skip_notices']
        assert sha(row['log'])==row['log_sha256']
        required_logs[Path(row['log']).resolve(strict=True)]=row['log_sha256']
        assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored',Path(row['log']).read_text())==[('ok','1','0','0')]
    functional[profile]=ref(path)

# The untimed correct-to-correct cache compatibility proof remains part of the frozen gate.
cache=read(plan['cache_upgrade_proof']['report'])
assert sha(plan['cache_upgrade_proof']['report'])==plan['cache_upgrade_proof']['report_sha256']
assert cache['status']=='passed' and cache['qualified_source_commit']==QUALIFIED
assert cache['baseline_binary_sha256']==expected_binary['baseline'] and cache['candidate_binary_sha256']==expected_binary['candidate']
for field in ['baseline_correct_cold_seed_null_verified','candidate_correct_cold_and_upgrade_verified','baseline_cache_unforced_rebuild_verified','candidate_null_reuse_verified','source_guards_verified_at_start_and_end','all_retained_cache_snapshot_sizes_and_hashes_verified_at_end']:assert cache[field] is True

measured = {}
controls = []
def trace(path, count):
    path=Path(path).resolve(strict=True)
    assert path not in measured,('Counter reused for two arms',str(path))
    text=path.read_text()
    assert re.findall(r'^events:\s*(.+)$',text,re.M)==['Ir']
    summaries=re.findall(r'^summary:\s*(\d+)\s*$',text,re.M)
    assert len(summaries)==1 and int(summaries[0])==count and count>0
    command=re.findall(r'^cmd:\s*(.+)$',text,re.M);assert len(command)==1 and '--threads=1' in command[0] and ('--no-fork' in command[0] or '--wasm' in command[0])
    measured[path]=dict(**ref(path),bytes=path.stat().st_size,instructions=count,command=command[0],mtime_ns=path.stat().st_mtime_ns)

def ordered(paths):
    timestamps=[Path(path).stat().st_mtime_ns for path in paths]
    assert len(paths)==6 and all(a<=b for a,b in zip(timestamps,timestamps[1:])), 'Counter-file chronology contradicts prescribedAB/BA/AB'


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
    directory=(main_root/row['record']).parent
    ordered([directory/pattern(pair,'baseline' if letter=='A' else 'candidate') for pair,order in enumerate(ORDER) for letter in order])
    for pair in range(3):
        for arm in ['baseline','candidate']:trace(directory/pattern(pair,arm),row['instructions'][arm][pair])
    for arm in ['baseline','candidate']:
        image=directory/(arm+'-images')/name if row['record']=='main38/report.json' else (directory/'measured-images'/(name.removeprefix('loong-got-')+'-'+arm) if row['record']=='loong/report.json' else directory/'outputs'/arm)
        assert sha(image)==row['output_sha256'][arm][-1]
        if row['record']=='main38/report.json':
            oracle=row.get('correctness_oracle')
            if row.get('expected_output_change'):assert layout_namespace['normalized_layout'](image)==row['gnu_reference_layout']
            if oracle=='elf-symbol-metadata':assert symbol_attrs(image,row['allowed_symbol_attrs'])==row['reference_symbol_attrs']
            if oracle=='lld-tls-dead-got':assert tls_projection(image)==row['reference_tls_projection']
            if oracle=='macho-section-order':assert [[segment, section] for segment, section in macho_projection(image)['section_order']]==row['reference_section_order']
        elif row['record']=='loong/report.json':
            proof=loong_check(image);assert proof['pairs']==1024 and proof['targets_exact'] and proof['target_payloads_exact'] and proof['got_size']==row['predeclared_oracle_requirements']['required_'+arm+'_got_size']
        elif name=='lto512':
            symbols=[x for x in elf(image)['symbols'] if x['table']=='.dynsym'];functions=[x for x in symbols if x['name'].startswith('lto_fn')]
            assert len(functions)==512 and {x['name'] for x in functions}=={f'lto_fn{i:03d}' for i in range(512)}
            tls=[x for x in symbols if x['name']=='lto_tls'];assert len(tls)==1 and tls[0]['type']==6 and tls[0]['size']==4 and tls[0]['section']=='.tdata'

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
    ordered([run['raw_callgrind'] for run in item['runs']])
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
            assert proof['untouched_symbol_count']==len(proof['untouched_body_sha256'])==1000 and proof['new_definition_body_matches_input']
            assert proof['stdout']==proof['gnu_reference_stdout']==p['expected_after_stdout'] and proof['exit']==proof['gnu_reference_exit']==0
            directory=Path(run['cwd']);assert sha(directory/'out')==proof['output_sha256']==item['output_sha256'][run['arm']][run['pair']]
            assert sha(directory/'gnu-reference')==proof['gnu_reference_sha256']
            actual=elf(directory/'out');actual_symbols=inc_fixture.symbols(actual);original=elf(records/'incremental-fixtures/metadata.o');original_symbols=inc_fixture.symbols(original)
            for name,digest in proof['untouched_body_sha256'].items():
                body=inc_fixture.function_bytes(actual,actual_symbols[name]);assert body==inc_fixture.function_bytes(original,original_symbols[name]) and hashlib.sha256(body).hexdigest()==digest
            edited=elf(records/'incremental-fixtures/changed-after.o');new=p['new_definition'];assert inc_fixture.function_bytes(actual,actual_symbols[new])==inc_fixture.function_bytes(edited,inc_fixture.symbols(edited)[new])
            assert (directory/'runtime.stdout').read_text()==(directory/'gnu-reference-runtime.stdout').read_text()==p['expected_after_stdout']

            preparation=run['preparation'];assert preparation['warmup_collection_disabled'] and preparation['warmup_summary_ir']==0
            assert sha(preparation['warmup_trace'])==preparation['warmup_trace_sha256'] and re.findall(r'^summary:\s*(\d+)\s*$',Path(preparation['warmup_trace']).read_text(),re.M)==['0']
            for stream in ['stdout','stderr']:required_logs[Path(run['raw_'+stream]).resolve()]=sha(run['raw_'+stream])
        else:
            assert proof['all_64_values_match_gnu'] is True and proof['metadata_matches_gnu'] is True
            directory=Path(run['oracle_proof']).parent;assert sha(directory/'out')==proof['output_sha256']==item['output_sha256'][run['arm']][run['pair']]
            assert proof['stdout']==p['expected_stdout'] and proof['exit']==0
            assert common_fixture.projection(directory/'out',p)==common_fixture.projection(records/'common-archive-fixtures/gnu.out',p)==proof['projection']
            assert sha(records/'common-archive-fixtures/gnu.out')==proof['gnu_reference_sha256'] and (directory/'runtime.stdout').read_text()==p['expected_stdout']

            assert run['link_receipt']['returncode']==0 and run['link_receipt']['binary_sha256']==expected_binary[run['arm']]
            for stream in ['stdout','stderr']:required_logs[(directory/('link.'+stream)).resolve()]=sha(directory/('link.'+stream))
            text=Path(run['raw_callgrind']).read_text()
            assert int(re.search(r'^pid:\s*(\d+)\s*$',text,re.M)[1])==run['link_receipt']['linker_parent_pid']
    controls.append(dict(name=item['control'],instructions=item['instructions'],output_sha256=item['output_sha256'],paired_median_percent=delta,byte_identical=True,oracles_passed=True,evidence=ref(path)))
assert len(controls)==45 and len(measured)==270

# Two separately scoped WASM controls, in addition to the unchanged45 above.
wasm=read(args.wasm);wp=read(records/'wasm-performance-plan.json')
assert wasm['status']=='accepted' and wasm['counter_measurement'] is True and wasm['qualified_source_commit']==QUALIFIED and wasm['baseline_source']==BASE
assert wasm['binary_sha256']==expected_binary and wasm['control_count']==2 and wasm['collected_traces']==12
assert wasm['pairs']==3 and wasm['order']==ORDER and wasm['strict_instruction_budget_percent']==1.0 and wasm['metric']=='Ir' and wasm['trace_children'] is False
assert wasm['source_and_binary_guards_verified_before_after_every_arm'] and wasm['all_correctness_oracles_passed'] and wasm['outputs_byte_identical']
assert wasm['plan_sha256']==sha(records/'wasm-performance-plan.json') and plan['metadata_sha256']['wasm-performance-plan.json']==wasm['plan_sha256']
assert wasm['runtime_llvm']==wp['runtime_llvm']==compiler_runtime(wp['compiler'])
command_env=wasm['actual_runtime_environment']['command_environment'];guard_environment(command_env,wp['runtime_llvm'])
assert wasm['actual_runtime_environment']==environment_record(command_env,True)

assert all(sha(records/name)==digest for name,digest in wp['fixture_sha256'].items()) and all(sha(records/name)==digest for name,digest in wp['helper_sha256'].items())
assert sha(wp['node'])==wp['node_sha256'] and sha(wp['reference_lld'])==wp['reference_lld_sha256']
wanted=[f'w{index:04d}' for index in range(1000)]
def wasm_oracle(proof):
    assert proof['status']=='passed' and proof['called_exported_functions']==1000 and proof['sum']==8494500 and proof['actual_export_names']==wanted
for case in wp['cases']:
    name=case['name'];row=next(row for row in wasm['controls'] if row['name']==name);assert row['status']=='accepted' and row['positive_parent_ir_traces']==6
    delta=counts(row);runs=[run for run in wasm['runs'] if run['control']==name]
    assert [(run['pair'],run['arm']) for run in runs]==[(pair,'baseline' if letter=='A' else 'candidate') for pair,order in enumerate(ORDER) for letter in order]
    ordered([run['raw_callgrind'] for run in runs])
    for side in ['reference','baseline']:
        path=Path(wp['preflight_work'])/(case['mode']+'-'+side+'-oracle.stdout');wasm_oracle(json.loads(path.read_text()));required_logs[path.resolve()]=sha(path)
    for run in runs:
        arm,pair=run['arm'],run['pair'];directory=Path(run['raw_stdout']).parent
        assert run['actual_runtime_environment']==wasm['actual_runtime_environment']
        assert run['returncode']==0 and run['instructions']==row['instructions'][arm][pair] and sha(run['raw_callgrind'])==run['raw_callgrind_sha256']
        assert '--trace-children=no' in run['command'] and '--wasm' in run['command'] and '--threads=1' in run['command']
        trace(run['raw_callgrind'],run['instructions']);assert measured[Path(run['raw_callgrind']).resolve()]['command'].split()==[str(Path(baseline['baseline_binary'] if arm=='baseline' else receipt['candidate_binary']).resolve()),*case['arguments']]
        assert sha(directory/'output.wasm')==run['output_sha256']==row['output_sha256'][arm][pair]==case['baseline_output_sha256']
        assert sha(directory/'oracle.stdout')==run['oracle_stdout_sha256'] and json.loads((directory/'oracle.stdout').read_text())==run['oracle'];wasm_oracle(run['oracle'])
        for path in [Path(run['raw_stdout']),Path(run['raw_stderr']),directory/'oracle.stdout',directory/'oracle.stderr']:required_logs[path.resolve()]=sha(path)
    controls.append(dict(name=name,instructions=row['instructions'],output_sha256=row['output_sha256'],paired_median_percent=delta,byte_identical=True,oracles_passed=True,evidence=ref(args.wasm)))
assert len(controls)==len({row['name'] for row in controls})==47 and len(measured)==282

# Extra correctness receipts are optional at CLI level, mandatory if supplied.
extras={}
if args.macho_patch_receipt:
    item=read(args.macho_patch_receipt);assert item['source_commit']==QUALIFIED and item['binary_sha256']==expected_binary['candidate'] and item['returncode']==0
    assert item['method']=='chained_constructor_tables_keep_plain_body_patches' and item['method'] in item['command'] and '--exact' in item['command']
    assert sha(item['log'])==item['log_sha256'] and sha(item['private_harness'])==item['private_harness_sha256'] and Path(item['private_harness']).stat().st_nlink==item['private_harness_link_count']==1
    assert item['source_asserted_inner_patch_cases']==8 and item['architectures']==['arm64','x86_64'] and item['incremental_modes']==[False,True]
    assert item['sequential_same_shape_body_edits']==[2,3] and sha(item['build_jsonl'])==item['build_jsonl_sha256']
    assert hashlib.sha256(subprocess.check_output(['git','show',QUALIFIED+':'+item['test_source']],cwd='/workspace/bald')).hexdigest()==item['test_source_sha256']
    text=Path(item['log']).read_text();assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored',text)==[('ok','1','0','0')] and not re.search(r'\bskipp(?:ing|ed)\b|No space left on device|command not found',text,re.I)
    required_logs[Path(item['log']).resolve()]=item['log_sha256'];extras['macho_constructor_body_patch']=ref(args.macho_patch_receipt)
if args.strength_variants:
    item=read(args.strength_variants);assert item['status']=='passed' and item['binary_sha256']==expected_binary['candidate'] and sha(item['binary'])==item['binary_sha256'] and sha(item['reference'])==item['reference_sha256']
    names={'stable-weak','upgrade-full-regular','upgrade-full-thin','upgrade-state-regular','upgrade-state-thin'};assert len(item['cases'])==5 and {row['name'] for row in item['cases']}==names
    for row in item['cases']:
        assert row['status']=='passed' and len(set(row['initial'].values()))==1
        directory=Path(row['steps']).parent;steps=read(row['steps']);assert steps and all(step['returncode']==0 for step in steps)
        for step in steps:
            for stream in ['stdout','stderr']:required_logs[Path(step[stream]).resolve()]=sha(step[stream])
        assert len(row['results'])==(2 if row['mode'] in {'stable','upgrade-state'} else 1)
        for result in row['results']:
            bias=int(result['label'][4:]) if row['mode']=='stable' else 1 if row['mode']=='upgrade-state' else 0
            value=(102 if row['mode']=='stable' or result['label']=='strong-use' else 103)+bias
            expected=f'main=102 c={value}\n' if row['mode']=='stable' else f'c={value}\n'
            assert result['expected']==expected and set(result['outputs'])=={'prog','fresh','reference'} and set(result['outputs'].values())=={expected}
            if result['actual_replace_required']:assert 'bald: replace-link:' in result['stats'] and not any(x in result['stats'] for x in ['incremental re-place declined','bald: null-link:','bald: patch-link:'])
            for name,digest in result['image_sha256'].items():assert sha(directory/(result['label']+'-'+name))==digest
    extras['incremental_strength_five_variants']=ref(args.strength_variants)

if args.upstream_order_variants:
    item=read(args.upstream_order_variants)
    assert item['status']=='passed' and item['binary_sha256']==expected_binary['candidate'] and Path(item['binary']).resolve()==Path(receipt['candidate_binary']).resolve()
    assert sha(item['binary'])==expected_binary['candidate'] and all(sha(path)==digest for path,digest in item['tool_sha256'].items())
    expected_cases={(kind,flavor) for kind in ['weak-upgrade','repeated-archive'] for flavor in ['gnu','lld']}
    assert len(item['cases'])==4 and {(row['kind'],row['flavor']) for row in item['cases']}==expected_cases
    for row in item['cases']:
        assert row['status']=='passed' and row['fresh_candidate_and_genuine_reference_agree'] and row['changed_order_proof_declined']
        assert set(row['initial'])==set(row['final'])=={'prog','fresh','reference'}
        assert len(set(row['initial'].values()))==len(set(row['final'].values()))==1
        initial=row['initial']['reference'];final=row['final']['reference'];initial_lines=initial.splitlines()
        assert len(initial_lines)==3 and sorted(initial_lines[:2])==['M','P']
        assert initial_lines[2]==('main=10' if row['kind']=='weak-upgrade' else 'main=7')
        assert final==('P\nM\nmain=10\n' if row['kind']=='weak-upgrade' else 'P\nM\nmain=14\n')
        assert row['observed_initial_constructor_order']==initial_lines[:2] and row['observed_final_constructor_order']==['P','M']
        assert row['constructor_order_changed']==(initial_lines[:2]!=['P','M'])
        assert not any(marker in row['stats'] for marker in ['bald: replace-link:','bald: patch-link:','bald: null-link:'])
        assert 'incremental re-place declined' in row['stats'] or 'bald: full-link:' in row['stats']
        directory=Path(row['steps']).parent;steps=read(row['steps']);assert steps and all(step['returncode']==0 for step in steps)
        for path,digest in row['fixture_sha256'].items():assert sha(directory/path)==digest
        for step in steps:
            for stream in ['stdout','stderr']:required_logs[Path(step[stream]).resolve()]=sha(step[stream])
        for image in ['prog','fresh','reference']:
            runs=[step for step in steps if step['argv']==[str(directory/image)]];assert len(runs)==2
            assert Path(runs[0]['stdout']).read_text()==row['initial'][image] and Path(runs[1]['stdout']).read_text()==row['final'][image]
            for phase in ['initial','final']:assert (directory/(phase+'-'+image)).read_bytes().startswith(b'\x7fELF')
        for side,target in [('bald',receipt['candidate_binary']),('reference','/usr/bin/ld' if row['flavor']=='gnu' else '/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld')]:
            driver=directory/('bin-'+side)/('ld' if row['flavor']=='gnu' else 'ld.lld');assert driver.resolve()==Path(target).resolve()
    extras['upstream_initializer_order_four_variants']=dict(report=ref(args.upstream_order_variants),qualified_source_commit=QUALIFIED,current_optimized_private_binary_sha256=expected_binary['candidate'],case_count=4,scenario_count=2,personalities=['gnu','lld'],fresh_and_genuine_reference_constructor_outputs_verified=True,boundary='These edits deliberately decline changed extraction-order proofs; full-link fallback is required here and is not counted as accepted fast-replacement performance.')

# Complete focused unit/integration execution, with two source-proven classifier exceptions.
focus=read(args.focused_report);focus_plan=read(args.focused_plan);normalization=focus['normalization_provenance'];count=focus_plan['test_target_count']
assert focus['status']=='passed' and focus['format']=='open28-focused-normalized-v2-phased' and focus['source']==focus_plan['source']==QUALIFIED and focus_plan['baseline']==BASE
assert len(focus['results'])==focus['totals']['targets']==count and focus['totals']['failed']==0
assert focus['totals']['passed']+focus['totals']['empty']+focus['totals']['custom']==count and focus['totals']['custom']==1 and focus['totals']['custom_records_verified']==28
assert normalization['source_commit']==QUALIFIED and normalization['unresolved_failures']==[] and normalization['all_planned_targets_argv_logs_compile_artifacts_and_protected_guards_verified']
assert normalization['no_tests_builds_counters_or_git_mutations'] and normalization['raw_evidence_not_modified']
for key in ['raw_report','plan','importer']:
    item=normalization[key];assert sha(item['path'])==item['sha256'] and Path(item['path']).stat().st_size==item['bytes']
raw_focus=read(normalization['raw_report']['path']);correction=verify_recheck(args.helper_oracle_recheck,focus_plan,raw_focus,normalization['raw_report']['path']) if args.helper_oracle_recheck else None
assert normalization.get('helper_oracle_rechecks',[])==([correction] if correction else [])
assert normalization.get('actual_current_target_invocations',count)==count+int(correction is not None)
if correction:
    for item in correction['inputs']:required_logs[Path(item['path']).resolve()]=item['sha256']
assert raw_focus['status']=='failed' and raw_focus['totals']['failed']==2+int(correction is not None) and raw_focus['totals']==normalization['raw_totals']
assert raw_focus['results'] and len(raw_focus['results'])==count and [r['target'] for r in focus['results']]==focus_plan['targets']
assert not focus.get('test_source_adapters') and normalization['maintenance_proof']['test_source_adapters']=={}, 'Final qualified source must contain committed helper compile fixes'
assert {'bald-lto/lto','bald-wasm/lto'}<=set(focus_plan['features'])
for path,digest in focus['input_sha256'].items():assert sha(path)==digest
assert focus_plan['format']=='open28-focused-plan-v2-phased' and raw_focus['format']=='open28-focused-results-v2-phased'
assert 'compile' not in focus and 'compile_command' not in focus_plan and focus['compile_phases']==raw_focus['compile_phases']
assert focus['planned_compile_phases']==focus_plan['compile_phase_count']==len(focus['compile_phases'])==3
assert [p['name'] for p in focus_plan['compile_phases']]==['libraries','integrations','binaries'] and [p['selector'] for p in focus_plan['compile_phases']]==[['--lib'],['--test','*'],['--bins']]
assert [i for p in focus_plan['compile_phases'] for i in p['target_indexes']]==list(range(count))
focus_artifacts={};focus_target_phases={}
for phase,actual_phase in zip(focus_plan['compile_phases'],focus['compile_phases']):
    assert actual_phase['name']==phase['name'] and actual_phase['selector']==phase['selector'] and actual_phase['target_indexes']==phase['target_indexes']
    assert actual_phase['status']=='compiled-ran-and-disposed' and actual_phase['all_phase_executables_absent_before_next_compile']
    assert actual_phase['expected_targets']==actual_phase['completed_targets']==actual_phase['disposed_targets']==phase['target_count']==len(phase['target_indexes'])
    command=phase['command'];assert command[:6]==['cargo','test','--locked','--profile','ci-test','--no-run'] and command[6:6+len(phase['selector'])]==phase['selector']
    tail=['--message-format=json']
    for name in focus_plan['selected_packages']:tail+=['-p',name]
    tail+=['--features',','.join(focus_plan['features'])];assert command[6+len(phase['selector']):]==tail
    compile=actual_phase['compile'];assert compile['returncode']==0 and not compile['timed_out'] and compile['compiler_errors']==[]
    assert compile['build_finished']==[True] and compile['emitted_test_artifacts']==phase['target_count'] and compile['missing_targets']==[] and compile['command']==command
    for stream in ['stdout','stderr']:assert sha(compile[stream])==compile[stream+'_sha256'];required_logs[Path(compile[stream]).resolve()]=compile[stream+'_sha256']
    target_key=lambda target:(target['target_name'],tuple(target['kind']),str((Path(focus['producer'])/target['source_relative']).resolve()))
    expected_phase={target_key(focus_plan['targets'][i]) for i in phase['target_indexes']};emitted_phase=set();finished=[];errors=[]
    for line in Path(compile['stdout']).read_text().splitlines():
        try:message=json.loads(line)
        except json.JSONDecodeError:continue
        if message.get('reason')=='build-finished':finished.append(message['success'])
        if message.get('reason')=='compiler-message' and message.get('message',{}).get('level')=='error':errors.append(message)
        if message.get('reason')=='compiler-artifact' and message.get('package_id','').startswith('path+file://'):assert message['manifest_path'].startswith(str(Path(focus['producer']))+'/')
        if message.get('reason')!='compiler-artifact' or not message.get('profile',{}).get('test') or not message.get('executable'):continue
        t=message['target'];key=t['name'],tuple(t['kind']),str(Path(t['src_path']).resolve());assert key in expected_phase and key not in emitted_phase and key not in focus_artifacts
        emitted_phase.add(key);focus_artifacts[key]=message;focus_target_phases[key]=phase['name']
    assert emitted_phase==expected_phase and finished==[True] and not errors
assert len(focus_artifacts)==count
required_logs[Path(normalization['raw_report']['path']).resolve()]=normalization['raw_report']['sha256']
nested=normalization['normalized_rows'];custom=normalization['custom_program_rows'];assert len(nested)==len(custom)==1
abi=[];custom_count=0
for index,(row,original) in enumerate(zip(focus['results'],raw_focus['results'])):
    key=target_key(row['target']);assert row['phase']==focus_target_phases[key] and row['artifact']['compiler_package_id']==focus_artifacts[key]['package_id'] and row['artifact']['executable']==focus_artifacts[key]['executable']
    assert row['target']==original['target'] and row['artifact']==original['artifact'] and row['command']==original['command'] and row['returncode']==original['returncode'] and not row['timed_out']
    corrective=correction is not None and index==correction['row_index']
    assert row['returncode']==(101 if corrective else 0)
    assert row['status'] in {'passed','passed-empty','passed-custom','passed-rechecked-helper-oracle'}
    for stream in ['stdout','stderr']:
        assert sha(row[stream])==row[stream+'_sha256']==original[stream+'_sha256'];required_logs[Path(row[stream]).resolve()]=row[stream+'_sha256']
    text=Path(row['stdout']).read_text();observed=[dict(status=m[0],passed=int(m[1]),failed=int(m[2]),ignored=int(m[3]),measured=int(m[4]),filtered=int(m[5])) for m in re.findall(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',text,re.M)]
    assert observed==row['raw_summaries']==original['summaries']
    if corrective:
        assert row['status']=='passed-rechecked-helper-oracle' and row['helper_oracle_recheck']==correction and row['effective_returncode']==0
        assert row['outer_summary']==correction['effective_summary'] and row['summaries']==[correction['effective_summary']] and not row['nested_summaries']
    elif row['status']=='passed-custom':
        proof=custom[0];assert proof['row_index']==index and row['custom_program_proof']==proof and proof['source_commit']==QUALIFIED and proof['returncode']==0 and proof['harness'] is False
        assert row['outer_summary'] is None and not observed and row['target']['source_relative']=='crates/bald-pe-incr-model/tests/key_allocations.rs'
        records28=[json.loads(line) for line in text.splitlines() if line.strip()];assert records28==proof['records'] and len(records28)==28
        assert [x['case'] for x in records28]==[f'{shape}-{number}' for number in [0,1,16,4096] for shape in ['plain','leaders','star','chain','forward','self','cycle']]
        for item in records28:
            assert all(item['after_'+k]<=item['before_'+k] for k in ['alloc','realloc','requested']);shape,number=item['case'].rsplit('-',1)
            if int(number)>=16 and shape!='leaders':assert item['after_alloc']<item['before_alloc']
        for path,digest in proof['source_sha256'].items():assert hashlib.sha256(subprocess.check_output(['git','show',QUALIFIED+':'+path],cwd='/workspace/bald')).hexdigest()==digest
        custom_count+=1
    else:
        assert row['summaries']==[row['outer_summary']] and observed[-1]==row['outer_summary'] and all(x['status']=='ok' and x['failed']==x['filtered']==0 for x in observed)
        if len(observed)>1:
            proof=nested[0];assert proof['row_index']==index and len(observed)==2 and proof['child_exit_status_asserted'] and proof['source_commit']==QUALIFIED
            assert proof['source_path']==row['target']['source_relative']=='crates/bald-elf-lib/tests/locale.rs'
            assert all(x==dict(status='ok',passed=1,failed=0,ignored=0,measured=0,filtered=0) for x in observed)
            source=subprocess.check_output(['git','show',QUALIFIED+':'+proof['source_path']],cwd='/workspace/bald');assert hashlib.sha256(source).hexdigest()==proof['source_sha256'] and b'assert!(status.success());' in source and b'Command::new(std::env::current_exe().unwrap())' in source
        else:assert row['status']==original['status']
        if row['target']['expected_test_name']:
            assert row['target']['expected_test_name']=='independent_plugin_abi_descriptors_and_failure_cleanup' and row['outer_summary']['passed']==1 and row['outer_summary']['ignored']==0 and 'test independent_plugin_abi_descriptors_and_failure_cleanup ... ok' in text;abi.append(index)
    disposal=row.get('disposal_receipt');assert disposal, 'Phased protocol requires disposal of every exact emitted executable'
    if disposal:assert not disposal['pending'] and disposal['action']=='unlink' and disposal['exact_emitted_target'] and disposal['unprotected'] and disposal['not_active'] and disposal['sha256']==row['artifact']['sha256'] 
    if Path(row['artifact']['executable']).exists():assert corrective and row['artifact']['executable']==correction['current_recheck']['compiler_artifact']['executable'] and sha(row['artifact']['executable'])==correction['current_recheck']['private_executable_sha256']
assert len(abi)==custom_count==1 and focus['totals']['assertions_passed']==sum(row['outer_summary']['passed'] for row in focus['results'] if row['outer_summary'])
assert focus['totals']['ignored']==sum(row['outer_summary']['ignored'] for row in focus['results'] if row['outer_summary'])
assert focus['totals']['nested_harness_summaries']==focus['totals']['nested_assertions_passed']==1
for path,item in focus['protected'].items():assert sha(path)==item['sha256']

reference_matrix=read(records/canonical['reference_oracle_exception']['reference_matrix'])
for command in reference_matrix['commands']:
    for stream in ['stdout','stderr']:required_logs[Path(command[stream]).resolve()]=command[stream+'_sha256']

# Lossless archives must cover each accepted measured counter by source path.
archived={};archived_hashes=set();archives=[]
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
                if entry['kind']=='file':archived_hashes.add((entry['sha256'],entry['size']))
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
assert all(archived.get(path)==digest or (digest,path.stat().st_size) in archived_hashes for path,digest in required_logs.items()),'Some required functional/focused/oracle/extra raw log is not losslessly archived.'
retained=[]
for path in args.retained_attempt:
    path=path.resolve(strict=True)
    files=[path] if path.is_file() else sorted(p for p in path.rglob('*') if p.is_file() and not p.is_symlink())
    assert files,'Retained attempt has no evidence'
    retained.append(dict(path=str(path),files=[ref(p) for p in files],boundary='Root-supplied complete prior-attempt inventory; no previous failure counts as coverage or performance acceptance.'))
namespace['verify_snapshot']()
assert sha(baseline['baseline_binary'])==expected_binary['baseline'] and sha(receipt['candidate_binary'])==expected_binary['candidate']
for path,identity in private_stats.items():assert (Path(path).stat().st_dev,Path(path).stat().st_ino,Path(path).stat().st_nlink,Path(path).stat().st_size)==identity
canonical_after,proof_after=verify_canonical(records);assert canonical_after==canonical and proof_after==canonical_proof
summary=dict(status='accepted',qualified_source_commit=QUALIFIED,fixed_task_baseline=BASE,binary_sha256=expected_binary,workload_count=47,original_control_count=45,separate_wasm_control_count=2,all_workloads_passed=True,byte_identical_workloads=47,all_correctness_oracles_passed=True,pairs_per_control=3,pair_order=ORDER,strict_instruction_budget_percent=1.0,metric='Parent-processCallgrindIr; compiler/plugin child workers and elapsed time outside claim',maximum_increase=max(controls,key=lambda x:x['paired_median_percent']),controls=controls,collected_traces=282,actual_raw_counter_receipts=list(measured.values()),archived_functional_and_focused_logs=len(required_logs),accepted_raw_archives=archives,retained_attempts=retained,functional_gates=functional,functional_build_source_provenance=functional_build_sources,canonical_source_proof=canonical_proof,focused_coverage=dict(report=ref(args.focused_report),raw_report=normalization['raw_report'],normalization_importer=normalization['importer'],plan=ref(args.focused_plan),totals=focus['totals'],actual_compile_phase_count=3,phase_compile_receipts=[dict(name=phase['name'],real_command_sha256=hashlib.sha256(json.dumps(phase['compile']['command']).encode()).hexdigest(),build_finished=phase['compile']['build_finished'],json_stream=ref(phase['compile']['stdout']),compiler_stderr=ref(phase['compile']['stderr']),executed_and_disposed_targets=phase['disposed_targets']) for phase in focus['compile_phases']],enabled_independent_plugin_abi_passed=1,custom_records_verified=28,nested_child_outer_counted_once=True,helper_oracle_rechecks=[correction] if correction else [],actual_current_target_invocations=count+int(correction is not None)),extra_evidence=extras,raw_helper_source_adapters=0,post_run_helper_oracle_corrections=int(correction is not None),source_and_binary_guards_verified_before_after_import=True,boundary='Qualifies exactly the supplied source against fixed122 for28selected fixes,205methods/profile,focusedcoverage and47controls.58canonical suite files remain original; one independently audited reference-only correction preserves allproduct assertions/fixtures/flags. No zero-open-bug, later-production, elapsed-time or child-worker parity claim.',recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
evidence=dict(status='all actual47 qualification gates verified; publication pending',importer=ref(__file__),qualified_source_commit=QUALIFIED,performance_sources={name:ref(path) for name,path in [('main43',args.main43),('incremental44',args.incremental),('common45',args.common),('wasm46and47',args.wasm)]},functional_gates=functional,functional_build_source_provenance=functional_build_sources,focused_coverage=summary['focused_coverage'],canonical_source_proof=canonical_proof,extra_evidence=extras,frozen_plan=ref(records/'performance-plan.json'),candidate_build=ref(records/'candidate-build-receipt.json'),baseline_build=ref(records/'baseline-build-receipt.json'),archives=archives,retained_attempts=retained,ci_dispatched=False,publication_boundary='Publication descendant requires identical complete productionGitblobs/files and exact58/1canonical source contract. Any additional upstream production change closes that equivalence gate and requires separate qualification.',recorded_utc=summary['recorded_utc'])
args.out.mkdir(parents=True,exist_ok=False)
(args.out/'performance47-results.json').write_text(json.dumps(summary,indent=2)+'\n')
evidence['performance47_results']=ref(args.out/'performance47-results.json')
(args.out/'final-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
print(json.dumps(dict(status='verified actual47/282positiveIr+205bothprofiles+focusedABI/custom28+58/1oracleexception+archives; publication pending',out=str(args.out),maximum_increase_percent=summary['maximum_increase']['paired_median_percent'])))
