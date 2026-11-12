#!/usr/bin/env python3
"""Root-only publication equivalence guard; no Git writes, tests, counters or push."""
import argparse,ast,datetime,hashlib,json,subprocess,re,tomllib,sys
from types import SimpleNamespace
from pathlib import Path
_bootstrap=argparse.ArgumentParser(add_help=False);_bootstrap.add_argument("--records",required=True);_known,_rest=_bootstrap.parse_known_args();sys.path.insert(0,str(Path(_known.records).resolve(strict=True)))
from canonical_suites import verify_canonical
from build_source_provenance import verify_build_source
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--records',required=True,type=Path);p.add_argument('--evidence',required=True,type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args();assert not a.out.exists(),'Preserve prior publication receipts'
r=a.records.resolve(strict=True);root=Path('/workspace/bald');read=lambda p:json.loads(Path(p).read_text());sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest();ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p))
git=lambda *args:subprocess.check_output(['git',*args],cwd=root,text=True).strip()
receipt=read(r/'candidate-build-receipt.json');baseline=read(r/'baseline-build-receipt.json');plan=read(r/'performance-plan.json');qualified=receipt['qualified_source_commit'];head=git('rev-parse','HEAD')
git('merge-base','--is-ancestor',qualified,head)
summary_path=a.evidence/'performance47-results.json';evidence_path=a.evidence/'final-evidence.json';summary=read(summary_path);evidence=read(evidence_path)
assert summary['status']=='accepted' and summary['qualified_source_commit']==evidence['qualified_source_commit']==qualified
assert evidence['status']=='all actual47 qualification gates verified; publication pending' and summary['workload_count']==47 and summary['collected_traces']==282
assert evidence['performance47_results']['sha256']==sha(summary_path) and sha(evidence['importer']['path'])==evidence['importer']['sha256']
assert summary['all_workloads_passed'] and summary['all_correctness_oracles_passed'] and summary['byte_identical_workloads']==47 and summary['strict_instruction_budget_percent']==1.0
assert summary['source_and_binary_guards_verified_before_after_import'] and summary['maximum_increase']['paired_median_percent']<1.0
assert plan['frozen'] is True and plan['qualified_source_commit']==qualified and plan['baseline_source']==baseline['baseline_source']==receipt['baseline_source']=='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
assert all(sha(r/name)==digest for name,digest in plan['helper_sha256'].items()) and all(sha(r/name)==digest for name,digest in plan['metadata_sha256'].items())
node=next(n for n in ast.parse((r/'prepare-candidate-build.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='production');ns={};exec(compile(ast.Module(body=[node],type_ignores=[]),'<full production classifier>','exec'),ns);production=ns['production']
def blobs(commit):
    result={}
    for row in subprocess.check_output(['git','ls-tree','-rz',commit],cwd=root).split(b'\0'):
        if row:
            metadata,name=row.split(b'\t',1);name=name.decode()
            if production(name):result[name]=metadata.decode()
    return result
expected=dict(baseline['baseline_production_file_sha256'])
for name,digest in receipt['production_file_sha256'].items():
    if digest is None:expected.pop(name,None)
    else:expected[name]=digest
assert blobs(qualified)==blobs(head),'Publication contains new production input/mode changes; exact qualification does not transfer'
assert set(expected)==set(blobs(head)) and all(sha(root/name)==digest for name,digest in expected.items())
changed=git('diff','--name-only','HEAD').splitlines()+git('ls-files','--others','--exclude-standard').splitlines();assert not [name for name in changed if production(name)],'Uncommitted/untracked production inputs'
canonical,canonical_proof=verify_canonical(r,trees=[root]);assert canonical_proof==summary['canonical_source_proof']==evidence['canonical_source_proof']
assert summary['raw_helper_source_adapters']==summary['post_run_helper_oracle_corrections']==0
assert 'focused_coverage' not in summary and 'focused_coverage' not in evidence
assert set(summary['functional_gates'])==set(summary['functional_build_source_provenance'])=={'optimized'}
assert summary['affected_coverage']==evidence['affected_coverage'] and summary['prior_qualification']==evidence['prior_qualification']
for item in [summary['affected_coverage']['report'],summary['prior_qualification']['evidence']]:assert sha(item['path'])==item['sha256']
records=r;QUALIFIED=qualified;BASE='122028b7de7abb9bb09ce0222cadffd3afc1dafb';expected_binary=summary['binary_sha256']
args=SimpleNamespace(optimized_gate=Path(summary['functional_gates']['optimized']['path']),affected_report=Path(summary['affected_coverage']['report']['path']),prior_evidence=Path(summary['prior_qualification']['evidence']['path']))
functional = {}
functional_build_sources = {}
required_logs = {}
for profile,path in [('optimized',args.optimized_gate)]:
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

# Scoped current-source coverage: seven libraries, two integration targets and three exact CLI cases.
affected=read(args.affected_report)
assert affected['format']=='open28-postmerge-tests-v1' and affected['status']=='passed'
assert affected['source']==QUALIFIED and Path(affected['binary']).resolve()==Path(receipt['candidate_binary']).resolve() and affected['binary_sha256']==expected_binary['candidate']
assert affected['test_environment']['CARGO_BIN_EXE_bald']==str(Path(receipt['candidate_binary']).resolve())
assert affected['source_and_binary_guards_verified_before_after'] is True
libraries={'bald-elf-archive-patch','bald-elf-replace-old','bald-input-patch-bytes','bald-got-reach','bald-layout-bin-merge-dedup','bald-output-prepare','bald-output'}
integrations={('bald-input-patch-bytes','medium_candidates'),('bald-output-prepare','sparse')}
cli_methods={'first_null_member_proofs_survive_without_activating_replacement_geometry','ordinary_nulls_preserve_member_proofs_with_and_without_output_restoration','ordinary_null_after_a_patch_does_not_revive_stale_member_proofs'}
producer=Path('/tmp/open46-debug-build');compiled={};seen=set();affected_assertions=0;affected_ignored=0;affected_empty=0
assert len(affected['build_batches'])==3 and {b['name'] for b in affected['build_batches']}=={'libraries','integrations','cli'}
for batch in affected['build_batches']:
    assert batch['returncode']==0 and batch['build_finished']==[True] and Path(batch['cwd']).resolve()==producer
    command=batch['command'];assert command[:2]==['cargo','test'] and '--locked' in command and '--no-run' in command and '--profile' in command and command[command.index('--profile')+1]=='ci-test'
    assert '--message-format=json' in command or any(command[i:i+2]==['--message-format','json'] for i in range(len(command)-1))
    packages={command[i+1] for i,v in enumerate(command[:-1]) if v in {'-p','--package'}}
    if batch['name']=='libraries':assert packages==libraries and '--lib' in command and '--tests' not in command and '--all-targets' not in command
    elif batch['name']=='integrations':assert packages==libraries
    else:assert packages=={'bald'} and any(command[i:i+2]==['--test','elf_replace'] for i in range(len(command)-1))
    for stream in ['stdout','stderr']:
        path=Path(batch[stream]).resolve(strict=True);assert sha(path)==batch[stream+'_sha256'];required_logs[path]=batch[stream+'_sha256']
    messages=[]
    for line in Path(batch['stdout']).read_text().splitlines():
        try:messages.append(json.loads(line))
        except json.JSONDecodeError:continue
    assert [m['success'] for m in messages if m.get('reason')=='build-finished']==[True]
    assert not [m for m in messages if m.get('reason')=='compiler-message' and m.get('message',{}).get('level')=='error']
    first=[m for m in messages if m.get('reason')=='compiler-artifact' and m.get('package_id','').startswith('path+file://')]
    assert first and all(m['manifest_path'].startswith(str(producer)+'/') for m in first)
    artifacts=[m for m in first if m.get('executable') and m.get('profile',{}).get('test')]
    assert artifacts==batch['artifacts']
    actual=set()
    for artifact in artifacts:
        manifest=Path(artifact['manifest_path']);package=tomllib.loads(manifest.read_text())['package']['name'];target=artifact['target'];key=(batch['name'],package,target['name'])
        assert key not in compiled;compiled[key]=artifact;actual.add((package,target['name']))
        source=Path(target['src_path']);relative=str(source.relative_to(producer));body=subprocess.check_output(['git','show',QUALIFIED+':'+relative],cwd='/workspace/bald')
        assert source.read_bytes()==body==(Path('/workspace/bald')/relative).read_bytes()
        if batch['name']=='libraries':assert target['kind']==['lib'] and target['name']==package.replace('-','_')
        else:assert target['kind']==['test']
    expected_local={(p,p.replace('-','_')) for p in libraries} if batch['name']=='libraries' else integrations if batch['name']=='integrations' else {('bald','elf_replace')}
    assert actual==expected_local
assert len(compiled)==10 and len(affected['results'])==12
for row in affected['results']:
    key=(row['batch'],row['package'],row['target_name']);artifact=compiled[key];identity=(*key,row['method']);assert identity not in seen;seen.add(identity)
    assert row['returncode']==0 and Path(row['cwd']).resolve()==Path(artifact['manifest_path']).parent
    executable=Path(row['executable']).resolve(strict=True);assert sha(executable)==row['executable_sha256'] and sha(artifact['executable'])==row['executable_sha256']
    expected_local=[str(row['executable']),'--test-threads=1'] if row['method'] is None else [str(row['executable']),row['method'],'--exact','--test-threads=1']
    assert row['command']==expected_local
    if row['batch']=='cli':assert row['method'] in cli_methods
    else:assert row['method'] is None
    for stream in ['stdout','stderr']:
        path=Path(row[stream]).resolve(strict=True);assert sha(path)==row[stream+'_sha256'];required_logs[path]=row[stream+'_sha256']
    text=Path(row['stdout']).read_text();error=Path(row['stderr']).read_text()
    assert not re.search(r'\bskipp(?:ing|ed)\b|^skip:|No space left on device|command not found|error while loading shared libraries|failed to (?:spawn|execute)',text+'\n'+error,re.I|re.M)
    summaries=[dict(status=m[0],passed=int(m[1]),failed=int(m[2]),ignored=int(m[3]),measured=int(m[4]),filtered=int(m[5])) for m in re.findall(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',text,re.M)]
    assert summaries==row['summaries'] and len(summaries)==1;test_summary=summaries[0]
    assert test_summary['status']=='ok' and test_summary['failed']==test_summary['measured']==0
    if row['method'] is None:assert test_summary['filtered']==0
    else:assert test_summary['passed']==1 and test_summary['ignored']==0 and 'test '+row['method']+' ... ok' in text
    affected_assertions+=test_summary['passed'];affected_ignored+=test_summary['ignored'];affected_empty+=test_summary['passed']==0
expected_rows={('libraries',p,p.replace('-','_'),None) for p in libraries}|{('integrations',p,t,None) for p,t in integrations}|{('cli','bald','elf_replace',m) for m in cli_methods}
assert seen==expected_rows
required_logs[args.affected_report.resolve()]=sha(args.affected_report)
affected_coverage=dict(report=ref(args.affected_report),source_commit=QUALIFIED,current_optimized_private_binary_sha256=expected_binary['candidate'],build_batches=3,unique_compiled_test_executables=10,actual_target_invocations=12,library_targets=7,integration_targets=2,exact_cli_methods=sorted(cli_methods),assertions_passed=affected_assertions,ignored_tests=affected_ignored,empty_targets=affected_empty,scope='Current optimized205 plus exactly the seven affected libraries, two integration targets and three archive-proof CLI cases. No current debug or full1293-target claim.')

# Prior Q0F qualification is historical evidence, not a production-equivalence transfer.
prior=read(args.prior_evidence);assert prior['qualified_source_commit']=='0f849cf890231356580a4bc9b6498f0ac047dca6'
prior_summary_ref=prior['performance47_results'];assert sha(prior_summary_ref['path'])==prior_summary_ref['sha256'];prior_summary=read(prior_summary_ref['path'])
assert prior_summary['status']=='accepted' and prior_summary['qualified_source_commit']==prior['qualified_source_commit']
assert prior_summary['workload_count']==47 and prior_summary['collected_traces']==282 and prior_summary['all_workloads_passed'] and prior_summary['all_correctness_oracles_passed']
assert set(prior_summary['functional_gates'])=={'debug','optimized'} and prior_summary['focused_coverage']['totals']['targets']==1293
prior_qualification=dict(evidence=ref(args.prior_evidence),results=prior_summary_ref,source_commit=prior['qualified_source_commit'],debug_and_optimized205_and_full1293_historical_only=True,production_changed_since_prior=True,boundary='No debug/full-helper qualification transfers to changed current production. Current qualification is explicitly optimized205, affected-only execution and fresh47 controls.')


assert functional==summary['functional_gates'] and functional_build_sources==summary['functional_build_source_provenance']
assert affected_coverage==summary['affected_coverage'] and prior_qualification==summary['prior_qualification']
assert summary['binary_sha256']=={'baseline':baseline['baseline_binary_sha256'],'candidate':receipt['candidate_binary_sha256']}
for name,path,digest in [('baseline',baseline['baseline_binary'],baseline['baseline_binary_sha256']),('candidate',receipt['candidate_binary'],receipt['candidate_binary_sha256'])]:assert sha(path)==digest and Path(path).stat().st_nlink==1
for gate in summary['functional_gates'].values():assert sha(gate['path'])==gate['sha256']
for profile,provenance in summary['functional_build_source_provenance'].items():
    assert verify_build_source(r,provenance['qualified_receipt']['path'],qualified,provenance['private_binary_sha256'])==provenance
archived_hashes=set()
for archive in summary['accepted_raw_archives']:
    assert sha(archive['report']['path'])==archive['report']['sha256'] and sha(archive['manifest']['path'])==archive['manifest']['sha256']
    manifest=read(archive['manifest']['path']);archived_hashes.update((x['sha256'],x['size']) for x in manifest['files'].values() if x['kind']=='file')
    for part in read(archive['report']['path'])['archives']:
        path=Path(archive['report']['path']).parent/part['archive'];assert sha(path)==part['sha256'] and path.stat().st_size==part['bytes']
assert all((digest,path.stat().st_size) in archived_hashes for path,digest in required_logs.items()),'Current affected/build/205 raw log is missing from accepted archives'
assert blobs(qualified)==blobs(head) and all(sha(root/name)==digest for name,digest in expected.items())
result=dict(status='passed',qualified_source_commit=qualified,checked_publication_head=head,observed_origin_main=git('rev-parse','origin/main'),full_production_path_count=len(expected),complete_production_Git_blobs_types_and_modes_identical=True,workspace_production_hashes_verified=True,canonical58_unchanged_1_reference_only_correction_verified=True,original59_source_hashes_preserved=True,raw_helper_source_adapters=0,post_run_helper_oracle_corrections=0,current_functional_profile="optimized",current_exact_audit_methods=205,current_affected_coverage=affected_coverage,prior_qualification=prior_qualification,candidate_private_binary_sha256=receipt['candidate_binary_sha256'],accepted47_evidence=ref(evidence_path),accepted47_results=ref(summary_path),canonical_source_proof=canonical_proof,verifier=ref(__file__),ci_dispatched=False,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),boundary='A descendant with identical complete productionGitblobs/modes/files and the exact canonical58/1 contract may publish this source qualification. Any additional upstream production or canonical change closes equivalence; it requires separately scoped qualification. Current changed production has optimized205 plus scoped affected coverage and fresh47 controls; priorQ0F debug/full1293 are historical only and do not transfer. This receipt performs no merge/push and makes no zero-open-bug or broader latest-main claim.')
a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(status='passed',qualified_source=qualified,publication_head=head,out=str(a.out))))
