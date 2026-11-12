#!/usr/bin/env python3
"""Root-only import of actual complete205 run-packet results; never runs tests/builds."""
import argparse,ast,datetime,hashlib,json,os,re,subprocess
from pathlib import Path
from canonical_suites import verify_canonical
p=argparse.ArgumentParser(description=__doc__)
for name in ['summary','build-receipt','source','profile','out']:p.add_argument('--'+name,required=True)
p.add_argument('--artifacts',default='/tmp/open28-functional/artifact-map.json');p.add_argument('--results');p.add_argument('--plan');p.add_argument('--provenance',action='append',default=[])
a=p.parse_args();assert a.profile in {'debug','optimized'} and re.fullmatch('[0-9a-f]{40}',a.source)
r=Path(__file__).resolve().parent;root=Path('/workspace/bald');producer=Path('/tmp/open46-debug-build');out=Path(a.out);assert not out.exists(),'Retain every prior result import'
read=lambda p:json.loads(Path(p).read_text());sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest();ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p))
summary_path=Path(a.summary).resolve(strict=True);results_path=Path(a.results or summary_path.with_name('results.json')).resolve(strict=True);plan_path=Path(a.plan or r/'functional-plan.json').resolve(strict=True)
summary=read(summary_path);rows=read(results_path);build=read(a.build_receipt);artifacts=read(a.artifacts);plan=read(plan_path);scope=read(r/'scope.json');canonical=read(r/'canonical-harness-source-manifest.json')
expected={(x['suite'],x['method']) for x in plan['methods']};selected={(x['suite'],m) for x in scope['findings'] for m in x['methods']};preserved={(x['suite'],x['method']) for x in read(r/'preservation-plan.json')['methods']}
assert plan['methods']==read(r/'functional-plan.json')['methods'];assert len(plan['methods'])==len(expected)==205
assert len(selected)==scope['count']==28 and len(preserved)==177 and not selected&preserved and selected|preserved==expected
assert len(rows)==205 and len({(x['suite'],x['method']) for x in rows})==205 and {(x['suite'],x['method']) for x in rows}==expected
assert rows==summary['cases'] and summary['binary_and_artifact_guards'] is True
source=build.get('qualified_source_commit',build.get('source'));assert source==a.source
binary=Path(summary['binary']).resolve(strict=True);build_binary=Path(build.get('candidate_binary',build.get('binary'))).resolve(strict=True);digest=build.get('candidate_binary_sha256',build.get('binary_sha256'))
assert binary==build_binary and sha(binary)==digest==summary['binary_sha256'];identity=(binary.stat().st_dev,binary.stat().st_ino,binary.stat().st_nlink,binary.stat().st_size);assert identity[2]==1 and binary.stat().st_mode&0o111
assert build.get('candidate_build_status',build.get('build_status','ready')) in {'ready','passed'}
assert build.get('profile') in ({'debug','dev'} if a.profile=='debug' else {'ci-test','optimized','release'})
# Verify the actual root/producer source, using the complete pinned production catalog plus every Git delta.
base=read(r/'baseline-build-receipt.json');assert base['baseline_ready'] and base['baseline_source']=='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
node=next(n for n in ast.parse((r/'prepare-candidate-build.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='production');ns={};exec(compile(ast.Module(body=[node],type_ignores=[]),'<frozen classifier>','exec'),ns);production=ns['production']
def git(*args,cwd=root):return subprocess.check_output(['git',*args],cwd=cwd,text=True).strip()
full=dict(base['baseline_production_file_sha256']);tracked={n for n in git('ls-tree','-r','--name-only',source).splitlines() if production(n)}
changed={n for n in git('diff','--name-only','--no-renames',base['baseline_source'],source).splitlines() if production(n)}
for name in changed:
 if name not in tracked:full.pop(name,None)
 else:full[name]=hashlib.sha256(subprocess.check_output(['git','show',source+':'+name],cwd=root)).hexdigest()
assert set(full)==tracked
if 'full_production_file_sha256' in build:assert build['full_production_file_sha256']==full
if 'production_file_sha256' in build:
 declared=build['production_file_sha256'];assert declared==full or (set(declared)==changed and all(full.get(n)==v for n,v in declared.items()))
for tree in [root,producer]:
 assert git('rev-parse','HEAD',cwd=tree)==source and all(sha(tree/name)==value for name,value in full.items())
 assert not [n for n in git('ls-files','--others','--exclude-standard',cwd=tree).splitlines() if production(n)]
# All59 full original suite sources and their private executable identities are mandatory.
canonical,canonical_proof=verify_canonical(r,artifacts=artifacts)
assert canonical_proof['byte_identical_suite_count']==58 and canonical_proof['reference_oracle_correction_count']==1
assert len(canonical['file_sha256'])==59 and canonical['harnesses']==artifacts
assert len(artifacts)==59 and len({x['suite'] for x in artifacts})==59
summary_artifacts={x['suite']:x for x in summary['artifacts']};assert set(summary_artifacts)=={x['suite'] for x in artifacts}
exes={}
for item in artifacts:
 suite=item['suite'];name='crates/bald/tests/'+suite+'.rs';original=canonical['file_sha256'][name]
 current=canonical['current_file_sha256'][name]
 assert sha(root/name)==current and sha(producer/name)==current
 assert hashlib.sha256(subprocess.check_output(['git','show',base['baseline_source']+':'+name],cwd=root)).hexdigest()==original
 if item.get('original_source'):assert hashlib.sha256(subprocess.check_output(['git','show',item['original_source']+':'+name],cwd=root)).hexdigest()==original
 executable=Path(item['executable']).resolve(strict=True);observed=summary_artifacts[suite]
 assert Path(observed['path']).resolve(strict=True)==executable and sha(executable)==item['sha256']==observed['sha256'];exes[suite]=executable
# Capture exactly the actual per-case genuine GCC13/install-path environment used by the completed runner.
environment=summary['case_environment'];assert environment['guard_verified_before_after'] is True and environment['override_policy']=='prepend selected PATH only' and environment['default_path']==os.defpath
assert sha(environment['path'])==environment['sha256'] and read(environment['path'])==environment['manifest']==read(r/'functional-case-environment.json')
assert set(environment['manifest'])<={suite+'::'+method for suite,method in expected}
blocked=re.compile(r'\bskipp(?:ing|ed)\b|^skip:|No space left on device|command not found|No such file or directory|Permission denied|cannot execute|error while loading shared libraries|failed to (?:spawn|execute)|Task still has live adopted workers|GNU ld 2.44 reference changed',re.I|re.M)
reference_failed=re.compile(r'\b(?:ref|reference)(?: \([^\n)]*\))?(?::|\s)+(?:refuses|failed|lld: error|ld: error)',re.I)
for row in rows:
 suite,method=row['suite'],row['method'];assert row['status']=='passed' and row['rc']==0 and not row['explicit_skip_notices'];assert sha(row['log'])==row['log_sha256']
 assert row['command']==[str(exes[suite]),method,'--exact','--show-output','--test-threads=1']
 text=Path(row['log']).read_text();assert not blocked.search(text) and not reference_failed.search(text),(suite,method,'prerequisite/ref block')
 assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored',text)==[('ok','1','0','0')]
 override=environment['manifest'].get(suite+'::'+method,{});assert row['case_environment_override']==override
 effective=os.pathsep.join([*override['path_prefix'],environment['base_path'] if environment['base_path'] is not None else os.defpath]) if override else environment['base_path'];assert row['effective_path']==effective
assert sha(binary)==digest and (binary.stat().st_dev,binary.stat().st_ino,binary.stat().st_nlink,binary.stat().st_size)==identity
inputs=[summary_path,results_path,plan_path,Path(a.artifacts),Path(a.build_receipt),r/'run-packet.py',r/'scope.json',r/'preservation-plan.json',r/'canonical-harness-source-manifest.json',r/'functional-case-environment.json']
provenance=[Path('/dev/shm/open31-integration-original-harness-build/receipt.json'),Path('/tmp/main122-count-build-receipt.json'),Path('/dev/shm/main122-count-build/source-adapters.json'),*[Path(x) for x in a.provenance]]
result=dict(status='passed',profile=a.profile,qualified_source_commit=source,baseline_source=base['baseline_source'],binary=str(binary),binary_sha256=digest,binary_sha256_before_after_identical=True,selected_findings_passed=28,selected_method_case_count=28,selected_findings=[f['id'] for f in scope['findings']],preservation_status='passed',preservation_passed=177,preservation_expected=177,exact_method_case_count=205,canonical_original_source_bytes_preserved_and_verified=True,canonical_product_assertions_fixtures_flags_unchanged=True,canonical_all_original_suite_source_bytes_unchanged=False,canonical_byte_identical_suite_count=58,canonical_reference_oracle_correction_count=1,canonical_reference_oracle_exception=canonical_proof['reference_oracle_exception'],canonical_original_suite_count=59,canonical_harness_source_manifest_sha256=sha(r/'canonical-harness-source-manifest.json'),no_skips=True,no_tool_or_reference_blocks=True,actual_completed_run_not_inferred=True,full_production_file_count=len(full),full_production_manifest_sha256=hashlib.sha256(json.dumps(full,sort_keys=True).encode()).hexdigest(),source_guards_verified_at_import=True,raw_results=ref(results_path),raw_summary=ref(summary_path),input_receipts=[ref(x) for x in inputs],provenance_receipts=[ref(x) for x in provenance],case_environment=environment,importer=ref(__file__),recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),boundary='Actual205 exact methods all passed, with58 original byte-identical suites and1 explicitly declared reference-only oracle correction against this private binary and source; selected28 plus177preservation. Historical harness compilation sources are separate from current production source. Importer performs no builds/tests/counters and changes no raw result/log/source bytes.')
out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(status='passed',profile=a.profile,source=source,exact_methods=205,selected=28,preservation=177,out=str(out))))
