#!/usr/bin/env python3
"""Root-only publication equivalence guard; no Git writes, tests, counters or push."""
import argparse,ast,datetime,hashlib,json,subprocess
from pathlib import Path
from canonical_suites import verify_canonical
from helper_oracle_recheck import verify_recheck
from build_source_provenance import verify_build_source
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--evidence',required=True,type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args();assert not a.out.exists(),'Preserve prior publication receipts'
r=Path(__file__).resolve().parent;root=Path('/workspace/bald');read=lambda p:json.loads(Path(p).read_text());sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest();ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p))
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
assert summary['raw_helper_source_adapters']==0
focus=summary['focused_coverage'];corrections=focus.get('helper_oracle_rechecks',[])
assert len(corrections)==summary['post_run_helper_oracle_corrections']<=1
if corrections:
    proof=corrections[0];focused_plan=read(focus['plan']['path']);raw=read(focus['raw_report']['path'])
    assert verify_recheck(proof['inputs'][0]['path'],focused_plan,raw,focus['raw_report']['path'],check_workspace=False)==proof
assert summary['binary_sha256']=={'baseline':baseline['baseline_binary_sha256'],'candidate':receipt['candidate_binary_sha256']}
for name,path,digest in [('baseline',baseline['baseline_binary'],baseline['baseline_binary_sha256']),('candidate',receipt['candidate_binary'],receipt['candidate_binary_sha256'])]:assert sha(path)==digest and Path(path).stat().st_nlink==1
for gate in summary['functional_gates'].values():assert sha(gate['path'])==gate['sha256']
for profile,provenance in summary['functional_build_source_provenance'].items():
    assert verify_build_source(r,provenance['qualified_receipt']['path'],qualified,provenance['private_binary_sha256'])==provenance
for archive in summary['accepted_raw_archives']:
    assert sha(archive['report']['path'])==archive['report']['sha256'] and sha(archive['manifest']['path'])==archive['manifest']['sha256']
    for part in read(archive['report']['path'])['archives']:
        path=Path(archive['report']['path']).parent/part['archive'];assert sha(path)==part['sha256'] and path.stat().st_size==part['bytes']
assert blobs(qualified)==blobs(head) and all(sha(root/name)==digest for name,digest in expected.items())
result=dict(status='passed',qualified_source_commit=qualified,checked_publication_head=head,observed_origin_main=git('rev-parse','origin/main'),full_production_path_count=len(expected),complete_production_Git_blobs_types_and_modes_identical=True,workspace_production_hashes_verified=True,canonical58_unchanged_1_reference_only_correction_verified=True,original59_source_hashes_preserved=True,raw_helper_source_adapters=0,post_run_helper_oracle_corrections=len(corrections),candidate_private_binary_sha256=receipt['candidate_binary_sha256'],accepted47_evidence=ref(evidence_path),accepted47_results=ref(summary_path),canonical_source_proof=canonical_proof,verifier=ref(__file__),ci_dispatched=False,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),boundary='A descendant with identical complete productionGitblobs/modes/files and the exact canonical58/1 contract may publish this source qualification. Any additional upstream production or canonical change closes equivalence; it requires separately scoped qualification. This receipt performs no merge/push and makes no zero-open-bug or broader latest-main claim.')
a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(status='passed',qualified_source=qualified,publication_head=head,out=str(a.out))))
