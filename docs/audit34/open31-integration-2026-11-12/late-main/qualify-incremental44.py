#!/usr/bin/env python3
"""Root-only separate incremental44 gate: qualified28d vs supplied merged CLI.

Reads the original frozen report without changing it. Uses its exact fixture,
arguments, matched zero-collection warmup and independent body/runtime/GNU
oracles. No full45/latest-main equivalence is inferred from this one control.
"""
import argparse
import ast
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import traceback
sys.dont_write_bytecode=True

OLD='28d38d8f293f5acab434b02239ec381c2983bab4'
UPSTREAM='ba0eaa9cb47ea84b49cee119b257f99c5b24b797'
RECORDS=Path('/workspace/bald/docs/audit34/open31-integration-2026-11-12')
MAIN=Path('/workspace/bald')
ALLOWED={'Cargo.lock','crates/bald-elf-replace/Cargo.toml','crates/bald-elf-replace/src/tables.rs'}
ORDER=['AB','BA','AB']
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--candidate',type=Path,required=True)
p.add_argument('--source',required=True)
p.add_argument('--candidate-build-receipt',type=Path,required=True)
p.add_argument('--candidate-worktree',type=Path,default=Path('/tmp/open46-debug-build'))
p.add_argument('--out',type=Path,required=True)
a=p.parse_args()
assert re.fullmatch('[0-9a-f]{40}',a.source) and a.source!=OLD
root=a.out.absolute();assert Path('/dev/shm') in root.parents and not root.exists()
root.mkdir(parents=True,exist_ok=False)
sha=lambda path:hashlib.file_digest(Path(path).open('rb'),'sha256').hexdigest()
read=lambda path:json.loads(Path(path).read_text())
ref=lambda path:dict(path=str(Path(path).resolve(strict=True)),sha256=sha(path))
def git(*args,cwd=MAIN):return subprocess.check_output(['git',*args],cwd=cwd).decode().strip()
report=dict(status='preparing',scope='Only incremental control44: qualified28d private CLI vs newly merged CLI',baseline_source=OLD,candidate_source=a.source,upstream_source=UPSTREAM,pairs=3,pair_order=ORDER,strict_instruction_budget_percent=1.0,metric='Ir',trace_children=False,runs=[],instructions={'baseline':[],'candidate':[]},output_sha256={'baseline':[],'candidate':[]},raw_traces_and_outputs_retained=True)
def save():(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
def fail(kind,error,tb):
    report.update(status='blocked-or-failed',failure=dict(kind=kind.__name__,message=str(error),traceback=''.join(traceback.format_exception(kind,error,tb))),recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat());save();sys.__excepthook__(kind,error,tb)
sys.excepthook=fail
save()
qualified=read(RECORDS/'qualified-28d-final-evidence/performance45-results.json')
assert qualified['status']=='accepted' and qualified['qualified_source_commit']==OLD and qualified['workload_count']==45
old_receipt=read(RECORDS/'candidate-build-receipt.json');old_baseline=read(RECORDS/'baseline-build-receipt.json')
assert old_receipt['qualified_source_commit']==OLD and old_receipt['candidate_build_status']=='ready'
assert old_receipt['candidate_binary_sha256']==qualified['binary_sha256']['candidate']
bins=dict(baseline=Path('/dev/shm/open31-integration-candidate1-optimized-bald').resolve(strict=True),candidate=a.candidate.resolve(strict=True))
assert bins['baseline']==Path(old_receipt['candidate_binary']).resolve(strict=True) and bins['baseline']!=bins['candidate']
build=read(a.candidate_build_receipt)
assert build.get('qualified_source_commit',build.get('source'))==a.source
assert Path(build.get('candidate_binary',build.get('binary'))).resolve(strict=True)==bins['candidate']
expected=dict(baseline=old_receipt['candidate_binary_sha256'],candidate=build.get('candidate_binary_sha256',build.get('binary_sha256')))
assert build['profile']=='ci-test'
assert build.get('candidate_build_status',build.get('build_status','passed')) in {'ready','passed'}
plan_path=RECORDS/'incremental-performance-plan.json';plan=read(plan_path)
frozen=read(RECORDS/'performance-plan.json')
assert frozen['frozen'] is True and frozen['qualified_source_commit']==OLD
assert frozen['metadata_sha256']['incremental-performance-plan.json']==sha(plan_path)
assert plan['pairs']==3 and plan['order']==ORDER and plan['strict_instruction_budget_percent']==1.0
assert plan['metric']=='Ir' and plan['trace_children'] is False
assert all(sha(RECORDS/name)==digest for name,digest in plan['helper_sha256'].items())
assert sha(plan['valgrind'])==plan['valgrind_sha256']
# Import frozen recipes without creating __pycache__ in the frozen report.
sys.path.insert(0,str(RECORDS))
spec=importlib.util.spec_from_file_location('frozen_incremental44',RECORDS/'incremental-fixture.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
classifier=next(n for n in ast.parse((RECORDS/'prepare-candidate-build.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='production')
ns={};exec(compile(ast.Module(body=[classifier],type_ignores=[]),'<frozen production classifier>','exec'),ns);production=ns['production']
assert git('merge-base','--is-ancestor',OLD,a.source)=='' and git('merge-base','--is-ancestor',UPSTREAM,a.source)==''
changed=git('diff','--name-only','--no-renames',OLD,a.source).splitlines()
delta={name for name in changed if production(name)}
assert delta==ALLOWED,('Late production delta exceeds declared scope',sorted(delta))
old_files=dict(old_baseline['baseline_production_file_sha256'])
for name,digest in old_receipt['production_file_sha256'].items():
    if digest is None:old_files.pop(name,None)
    else:old_files[name]=digest
files=dict(old_files)
for name in sorted(delta):files[name]=hashlib.sha256(subprocess.check_output(['git','show',a.source+':'+name],cwd=MAIN)).hexdigest()
preserved={name:digest for name,digest in old_receipt['production_file_sha256'].items() if name!='Cargo.lock'}
assert not (set(preserved)&(delta-{'Cargo.lock'}))
assert all(files.get(name)==digest for name,digest in preserved.items() if digest is not None)
tracked={name for name in git('ls-tree','-r','--name-only',a.source).splitlines() if production(name)}
assert tracked==set(files)
inputs=[plan_path,RECORDS/'performance-plan.json',RECORDS/'candidate-build-receipt.json',RECORDS/'baseline-build-receipt.json',RECORDS/'qualified-28d-final-evidence/performance45-results.json',a.candidate_build_receipt,Path(__file__).resolve(),*[RECORDS/name for name in plan['helper_sha256']]]
input_hashes={str(path.resolve(strict=True)):sha(path) for path in inputs}
stat_keys=lambda path:(Path(path).stat().st_dev,Path(path).stat().st_ino,Path(path).stat().st_nlink,Path(path).stat().st_size)
original_stats={arm:stat_keys(path) for arm,path in bins.items()}
assert all(value[2]==1 for value in original_stats.values())
work=a.candidate_worktree.resolve(strict=True)
def guard():
    assert all(sha(path)==digest for path,digest in input_hashes.items())
    fixture.check_inputs(plan)
    for arm,path in bins.items():assert sha(path)==expected[arm] and stat_keys(path)==original_stats[arm]
    for tree in {MAIN,work}:
        assert git('rev-parse','HEAD',cwd=tree)==a.source
        assert all(sha(tree/name)==digest for name,digest in files.items())
        untracked=git('ls-files','--others','--exclude-standard',cwd=tree).splitlines()
        assert not [name for name in untracked if production(name)]
guard()
(root/'source-manifests.json').write_text(json.dumps(dict(baseline_source=OLD,candidate_source=a.source,baseline_production_file_sha256=old_files,candidate_production_file_sha256=files,late_production_paths=sorted(delta),preserved_original_nonlock_delta=preserved),indent=2)+'\n')
report.update(binary_sha256=expected,binaries={arm:str(path) for arm,path in bins.items()},original_qualified45=ref(RECORDS/'qualified-28d-final-evidence/performance45-results.json'),original_frozen_incremental_plan=ref(plan_path),new_candidate_build=ref(a.candidate_build_receipt),source_manifests=ref(root/'source-manifests.json'),input_sha256=input_hashes,measurement_environment_boundary='Exactly frozen fixture environment and Valgrind wrapper; compiler workers untraced; no elapsed-time claim.',status='running')
save()
env=fixture.environment();env['VALGRIND_LIB']=plan['valgrind_lib']
frozen_argv=read(RECORDS/'incremental-fixtures/arguments.json')
for pair,order in enumerate(ORDER):
    for letter in order:
        arm='baseline' if letter=='A' else 'candidate';guard()
        directory=root/f'pair{pair}-{arm}'
        prepared=fixture.prepare(bins[arm],directory,plan)
        assert prepared['arguments']==frozen_argv and prepared['warmup_collection_disabled'] is True and prepared['warmup_summary_ir']==0
        guard();counter=directory/'instructions.cg';stdout=directory/'link.stdout';stderr=directory/'link.stderr'
        command=[plan['valgrind'],'--tool=callgrind','--trace-children=no',f'--callgrind-out-file={counter}',str(bins[arm]),*frozen_argv]
        result=subprocess.run(command,cwd=directory,env=env,capture_output=True)
        stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
        run=dict(pair=pair,arm=arm,command=command,cwd=str(directory),returncode=result.returncode,preparation=prepared,raw_callgrind=str(counter),raw_stdout=str(stdout),raw_stderr=str(stderr))
        report['runs'].append(run);save();assert result.returncode==0
        text=counter.read_text();assert re.findall(r'^events:\s*(.+)$',text,re.M)==['Ir']
        summary=re.findall(r'^summary:\s*(\d+)\s*$',text,re.M);assert len(summary)==1 and int(summary[0])>0
        run['observed_ir_before_oracle_acceptance']=int(summary[0]);save()
        proof=fixture.verify(directory,stderr,plan)
        assert proof['status']=='passed' and proof['actual_replace_link'] is True and proof['all_untouched_function_bytes_equal'] is True
        assert proof['new_definition_body_matches_input'] is True and proof['gnu_reference_exit']==proof['exit']==0
        report['instructions'][arm].append(int(summary[0]));report['output_sha256'][arm].append(proof['output_sha256'])
        run.update(instructions=int(summary[0]),raw_callgrind_sha256=sha(counter),raw_callgrind_bytes=counter.stat().st_size,oracle_proof=ref(directory/'oracle-proof.json'),raw_stdout_sha256=sha(stdout),raw_stderr_sha256=sha(stderr));guard();save()
        print(pair,arm,summary[0],'body/runtime/GNU oracles passed',flush=True)
guard();counts=report['instructions'];hashes=report['output_sha256']
assert all(len(counts[arm])==len(hashes[arm])==3 for arm in bins)
delta=statistics.median(c/b-1 for b,c in zip(counts['baseline'],counts['candidate']))*100
byte_equal=len(set(hashes['baseline']+hashes['candidate']))==1
passed=delta<1.0 and byte_equal
report.update(status='accepted' if passed else 'rejected',paired_median_percent=delta,paired_increase_percent=[(c/b-1)*100 for b,c in zip(counts['baseline'],counts['candidate'])],outputs_byte_identical=byte_equal,all_six_independent_oracles_passed=True,source_and_binary_guards_verified_before_after_every_arm=True,strict_byte_difference_policy='Any actual byte difference rejects this gate; no normalization or relaxed comparison.',original_qualified_production_delta_preserved=True,collected_traces=6,recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),boundary='Separately scoped incremental44 qualification only. The original full45/173/1126 claims remain at source28d; this report does not claim the complete45 suite was rerun on the merged source.')
save();print(json.dumps(dict(status=report['status'],paired_median_percent=delta,outputs_byte_identical=byte_equal,report=str(root/'report.json'))));sys.exit(0 if passed else 1)
