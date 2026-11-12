#!/usr/bin/env python3
"""Read-only late-main evidence/publication guard; writes one new durable receipt."""
import argparse,ast,hashlib,json,math,os,re,statistics,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path('/workspace/bald');R=ROOT/'docs/audit34/open31-integration-2026-11-12'
OLD='28d38d8f293f5acab434b02239ec381c2983bab4';SOURCE='b4c10080bc8994e2cc1dd1b536575b5b09e214b4'
ALLOWED={'Cargo.lock','crates/bald-elf-replace/Cargo.toml','crates/bald-elf-replace/src/tables.rs'}
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=R/'late-main/publication-boundary.json');a=p.parse_args()
assert not a.out.exists(),'Retain previous guard receipts; use another --out.'
read=lambda x:json.loads(Path(x).read_text());sha=lambda x:hashlib.file_digest(Path(x).open('rb'),'sha256').hexdigest()
ref=lambda x:dict(path=str(Path(x).resolve(strict=True)),sha256=sha(x))
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT).decode().strip()
node=next(n for n in ast.parse((R/'prepare-candidate-build.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='production')
ns={};exec(compile(ast.Module(body=[node],type_ignores=[]),'<frozen classifier>','exec'),ns);production=ns['production']
def blobs(commit):
    rows=subprocess.check_output(['git','ls-tree','-rz',commit],cwd=ROOT);result={}
    for row in rows.split(b'\0'):
        if row:
            metadata,name=row.split(b'\t',1);name=name.decode()
            if production(name):result[name]=metadata.split()[2].decode()
    return result
head=git('rev-parse','HEAD');assert git('merge-base','--is-ancestor',SOURCE,head)==''
assert blobs(head)==blobs(SOURCE),'Published production differs from b4c.'
assert {n for n in git('diff','--name-only','--no-renames',OLD,SOURCE).splitlines() if production(n)}==ALLOWED
original=read(R/'qualified-28d-final-evidence/performance45-results.json')
assert original['status']=='accepted' and original['qualified_source_commit']==OLD and original['workload_count']==45 and original['collected_traces']==270
assert original['all_workloads_passed'] is True and original['all_correctness_oracles_passed'] is True
build=read(R/'late-main/build-receipt.json');late=read(R/'late-main/incremental44.json');manifest=read(R/'late-main/source-manifests.json')
assert build['qualified_source_commit']==build['source']==SOURCE and build['candidate_build_status']=='ready' and build['profile']=='ci-test'
assert late['status']=='accepted' and late['baseline_source']==OLD and late['candidate_source']==SOURCE
assert late['source_and_binary_guards_verified_before_after_every_arm'] is True and late['original_qualified_production_delta_preserved'] is True
assert late['pairs']==3 and late['pair_order']==['AB','BA','AB'] and late['metric']=='Ir' and late['trace_children'] is False and late['strict_instruction_budget_percent']==1.0
assert late['all_six_independent_oracles_passed'] is True and late['outputs_byte_identical'] is True and late['collected_traces']==6
assert manifest['baseline_source']==OLD and manifest['candidate_source']==SOURCE and set(manifest['late_production_paths'])==ALLOWED
files=manifest['candidate_production_file_sha256'];assert files==build['full_production_file_sha256'] and set(files)==set(blobs(SOURCE))
assert all(sha(ROOT/name)==digest for name,digest in files.items())
assert not [n for n in git('ls-files','--others','--exclude-standard').splitlines() if production(n)]
old_receipt=read(R/'candidate-build-receipt.json');preserved={n:h for n,h in old_receipt['production_file_sha256'].items() if n!='Cargo.lock'}
assert len(preserved)==49 and preserved==manifest['preserved_original_nonlock_delta']
assert all(files.get(n)==h for n,h in preserved.items())
assert sha(old_receipt['candidate_binary'])==original['binary_sha256']['candidate']==late['binary_sha256']['baseline']
assert sha(build['candidate_binary'])==build['candidate_binary_sha256']==late['binary_sha256']['candidate']
assert all(sha(path)==digest for path,digest in late['input_sha256'].items())
counts=late['instructions'];hashes=late['output_sha256'];assert set(counts)==set(hashes)=={'baseline','candidate'}
assert all(len(counts[x])==len(hashes[x])==3 and all(type(v)is int and v>0 for v in counts[x]) for x in counts)
delta=statistics.median(c/b-1 for b,c in zip(counts['baseline'],counts['candidate']))*100
assert math.isfinite(delta) and abs(delta-late['paired_median_percent'])<1e-10 and delta<1.0
assert len(set(hashes['baseline']+hashes['candidate']))==1
plan=read(R/'incremental-performance-plan.json');assert sha(R/'incremental-performance-plan.json')==late['original_frozen_incremental_plan']['sha256']
sys.path.insert(0,str(R))
from elf_oracles import elf
assert [(r['pair'],r['arm']) for r in late['runs']]==[(0,'baseline'),(0,'candidate'),(1,'candidate'),(1,'baseline'),(2,'baseline'),(2,'candidate')]
raw_refs=[]
for run in late['runs']:
    count=counts[run['arm']][run['pair']];path=Path(run['raw_callgrind']);text=path.read_text()
    assert run['returncode']==0 and run['instructions']==count and sha(path)==run['raw_callgrind_sha256']
    assert re.findall(r'^events:\s*(.+)$',text,re.M)==['Ir'] and re.findall(r'^summary:\s*(\d+)\s*$',text,re.M)==[str(count)]
    assert '--trace-children=no' in run['command'] and '--no-fork' in run['command'] and '--threads=1' in run['command']
    proof_ref=run['oracle_proof'];assert sha(proof_ref['path'])==proof_ref['sha256'];proof=read(proof_ref['path']);directory=Path(run['cwd'])
    assert proof['status']=='passed' and proof['actual_replace_link'] is True and proof['all_untouched_function_bytes_equal'] is True and proof['new_definition_body_matches_input'] is True
    assert proof['untouched_symbol_count']==plan['untouched_symbol_count']==1000 and len(proof['untouched_body_sha256'])==1000
    assert sha(directory/'out')==proof['output_sha256']==hashes[run['arm']][run['pair']]
    assert sha(directory/'gnu-reference')==proof['gnu_reference_sha256']
    assert proof['stdout']==proof['gnu_reference_stdout']==plan['expected_after_stdout'] and proof['exit']==proof['gnu_reference_exit']==0
    assert (directory/'runtime.stdout').read_text()==(directory/'gnu-reference-runtime.stdout').read_text()==plan['expected_after_stdout']
    assert (directory/'fresh-warmup-runtime.stdout').read_text()==plan['expected_before_stdout']
    prepared=run['preparation'];assert prepared['warmup_collection_disabled'] is True and prepared['warmup_summary_ir']==0 and prepared['fresh_full_link'] is True
    assert sha(prepared['warmup_trace'])==prepared['warmup_trace_sha256'] and re.findall(r'^summary:\s*(\d+)\s*$',Path(prepared['warmup_trace']).read_text(),re.M)==['0']
    for stream in ['stdout','stderr']:assert sha(run['raw_'+stream])==run['raw_'+stream+'_sha256']
    raw_refs.append(ref(path))
summary=read(R/'late-main/functional43.json');assert summary['binary_and_artifact_guards'] is True
assert Path(summary['binary']).resolve()==Path(build['candidate_binary']).resolve() and summary['binary_sha256']==build['candidate_binary_sha256']
selected={(f['suite'],method) for f in read(R/'scope.json')['findings'] for method in f['methods']}
replacements={(r['suite'],r['method']) for r in read(R/'functional-plan.json')['methods'] if r['suite'].endswith('_replace')}
expected=selected|replacements;rows=summary['cases'];assert len(selected)==31 and len(replacements)==12 and len(expected)==len(rows)==43
assert {(r['suite'],r['method']) for r in rows}==expected
artifacts={r['suite']:r for r in summary['artifacts']}
for row in rows:
    assert row['status']=='passed' and row['rc']==0 and not row['explicit_skip_notices'] and sha(row['log'])==row['log_sha256']
    artifact=artifacts[row['suite']];assert sha(artifact['path'])==artifact['sha256']
    assert row['command']==[artifact['path'],row['method'],'--exact','--show-output','--test-threads=1']
    text=Path(row['log']).read_text();assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored',text)==[('ok','1','0','0')]
    assert not re.search(r'\bskipp(?:ing|ed)\b|^skip:|No space left on device|command not found|error while loading shared libraries',text,re.I|re.M)
canonical=read(R/'canonical-harness-source-manifest.json')
for name,digest in canonical['file_sha256'].items():assert sha(ROOT/name)==digest
for name,item in read(R/'helper-fixture-maintenance-declaration.json').items():assert sha(ROOT/name)==item['adapted_sha256']
for label in ['accepted-late-main-functional43','accepted-late-main-incremental44']:
    archive=read(R/label/'raw-archive.json');assert archive['status']=='passed' and archive['every_member_decompressed_sha256_and_size_verified'] is True and archive['originals_rechecked_and_retained'] is True
    for part in archive['archives']:
        path=R/label/part['archive'];assert sha(path)==part['sha256'] and path.stat().st_size==part['bytes']
assert blobs(head)==blobs(SOURCE) and all(sha(ROOT/name)==digest for name,digest in files.items())
assert sha(build['candidate_binary'])==build['candidate_binary_sha256']
result=dict(status='passed separately scoped late-main qualification and production-equivalent publication boundary',qualified_full45_source=OLD,late_source=SOURCE,checked_head=head,observed_origin_main=git('rev-parse','origin/main'),allowed_late_production_paths=sorted(ALLOWED),original_nonlock_task_production_paths_preserved=49,full_current_production_paths=len(files),full_production_manifest_sha256=hashlib.sha256(json.dumps(files,sort_keys=True).encode()).hexdigest(),published_production_git_blobs_identical_to_late_source=True,workspace_production_hashes_match=True,canonical52_original_source_hashes_unchanged=True,six_maintained_helper_hashes_match=True,new_private_binary=build['candidate_binary'],new_private_binary_sha256=build['candidate_binary_sha256'],actual_exact_cases_passed=43,selected31_covered=True,original_replace_cases_passed=12,late_incremental44=dict(status='accepted',paired_median_percent=delta,outputs_byte_identical=True,independent_oracles=6,positive_parent_ir_traces=6,pair_order=['AB','BA','AB'],strict_instruction_budget_percent=1.0,raw_trace_receipts=raw_refs),evidence={n:ref(R/'late-main'/n) for n in ['functional43.json','incremental44.json','build-receipt.json','source-manifests.json']},original_full45=ref(R/'qualified-28d-final-evidence/performance45-results.json'),verifier=ref(Path(__file__).resolve()),boundary='The complete45/173/1126 acceptance remains at28d. Sourceb4c adds only the declared relocation-writer production delta; actual43 methods and incremental44 independently pass. Later test/docs commits are permitted only with identical full production blobs tob4c and unchanged canonical suite hashes. No new Audit45 repair claim or full45 rerun claim onb4c.',ci_dispatched=False)
a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(status='passed',checked_head=head,late_incremental_median_percent=delta,out=str(a.out))))
