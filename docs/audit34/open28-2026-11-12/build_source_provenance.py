"""Read-only actual-build/qualified-source provenance, including explicit production equivalence."""
import ast,hashlib,json,re,subprocess
from pathlib import Path
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
read=lambda p:json.loads(Path(p).read_text())
ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p))
def verify_build_source(records,receipt_path,qualified,binary_digest):
    records=Path(records);bound=read(receipt_path);assert bound['qualified_source_commit']==qualified and bound['candidate_binary_sha256']==binary_digest
    actual=bound.get('actual_build_source_commit',bound.get('source',qualified));assert re.fullmatch('[0-9a-f]{40}',actual)
    result=dict(qualified_source_commit=qualified,actual_build_source_commit=actual,qualified_receipt=ref(receipt_path),private_binary_sha256=binary_digest,fresh_build_at_qualified_source=actual==qualified)
    if actual==qualified:
        assert bound['candidate_build_status']=='ready' and sha(bound['candidate_binary'])==binary_digest and Path(bound['candidate_binary']).stat().st_nlink==1
        for stream in ['build_jsonl','build_log']:assert sha(bound[stream])==bound[stream+'_sha256']
        rows=[json.loads(line) for line in Path(bound['build_jsonl']).read_text().splitlines() if line.startswith('{')]
        assert [row['success'] for row in rows if row.get('reason')=='build-finished']==[True]
        assert not [row for row in rows if row.get('reason')=='compiler-message' and row.get('message',{}).get('level')=='error']
        first=[row for row in rows if row.get('reason')=='compiler-artifact' and row.get('package_id','').startswith('path+file://')]
        assert first and all(row['manifest_path'].startswith('/tmp/open46-debug-build/') for row in first)
        cli=[row for row in first if row.get('executable') and row['target']['name']=='bald' and not row['profile']['test']];assert len(cli)==1
        if 'actual_cli_artifact' in bound:assert cli==[bound['actual_cli_artifact']]
        log=Path(bound['build_log']).read_text();assert re.search(r'Finished\s+`(?:dev|ci-test)`\s+profile',log)
        assert not re.search(r'^error(?:\[|:)|No space left on device|Disk quota exceeded',log,re.M|re.I)
        result.update(actual_build_receipt=ref(receipt_path),completed_original_build_reverified=True,original_build_jsonl=ref(bound['build_jsonl']),original_build_log=ref(bound['build_log']))
        return result
    original_ref=bound['actual_build_receipt'];equivalence_ref=bound['qualification_binding']
    assert sha(original_ref['path'])==original_ref['sha256'] and sha(equivalence_ref['path'])==equivalence_ref['sha256']
    original=read(original_ref['path']);equivalence=read(equivalence_ref['path'])
    assert original['qualified_source_commit']==actual and original.get('actual_build_source_commit',original.get('source',actual))==actual and original['candidate_build_status']=='ready'
    assert equivalence['status']=='passed' and equivalence['actual_build_source']==actual and equivalence['qualified_source']==qualified
    assert equivalence['actual_build_receipt']==original_ref and equivalence['private_binary_sha256']==binary_digest
    allowed={'qualified_source_commit','qualified_git_tree','actual_build_source_commit','actual_build_receipt','qualification_binding','qualification_boundary'}
    assert all(bound.get(key)==value for key,value in original.items() if key not in allowed), 'Requalification must preserve every original build fact'
    assert set(bound)-set(original)<=allowed
    assert Path(original['candidate_binary']).resolve()==Path(bound['candidate_binary']).resolve() and sha(original['candidate_binary'])==binary_digest
    assert Path(original['candidate_binary']).stat().st_size==original['candidate_binary_bytes'] and Path(original['candidate_binary']).stat().st_nlink==1
    node=next(n for n in ast.parse((records/'prepare-candidate-build.py').read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='production');ns={};exec(compile(ast.Module(body=[node],type_ignores=[]),'<complete production classifier>','exec'),ns);production=ns['production']
    def entries(commit):
        out={}
        for row in subprocess.check_output(['git','ls-tree','-rz',commit],cwd='/workspace/bald').split(b'\0'):
            if row:
                metadata,name=row.split(b'\t',1);name=name.decode()
                if production(name):out[name]=metadata.decode()
        return out
    first,second=entries(actual),entries(qualified);assert first==second and len(first)==equivalence['complete_production_path_count']
    assert hashlib.sha256(json.dumps(first,sort_keys=True).encode()).hexdigest()==equivalence['production_git_entries_sha256']
    files=original.get('full_production_file_sha256')
    if files is None:
        base=read(records/'baseline-build-receipt.json');assert base['baseline_source']==original['baseline_source'];files=dict(base['baseline_production_file_sha256'])
        for name,digest in original['production_file_sha256'].items():
            if digest is None:files.pop(name,None)
            else:files[name]=digest
    assert set(files)==set(first)
    if 'full_production_file_sha256' in bound:assert bound['full_production_file_sha256']==files
    for tree in [Path('/workspace/bald'),Path(bound['candidate_worktree'])]:assert all(sha(tree/name)==digest for name,digest in files.items())
    for stream in ['build_jsonl','build_log']:assert sha(original[stream])==original[stream+'_sha256']
    rows=[json.loads(line) for line in Path(original['build_jsonl']).read_text().splitlines() if line.startswith('{')]
    assert [row['success'] for row in rows if row.get('reason')=='build-finished']==[True]
    assert not [row for row in rows if row.get('reason')=='compiler-message' and row.get('message',{}).get('level')=='error']
    firstparty=[row for row in rows if row.get('reason')=='compiler-artifact' and row.get('package_id','').startswith('path+file://')]
    assert firstparty and all(row['manifest_path'].startswith('/tmp/open46-debug-build/') for row in firstparty)
    cli=[row for row in firstparty if row.get('executable') and row['target']['name']=='bald' and not row['profile']['test']]
    assert cli==[original['actual_cli_artifact']]
    log=Path(original['build_log']).read_text();assert re.search(r'Finished\s+`(?:dev|ci-test)`\s+profile',log)
    assert not re.search(r'^error(?:\[|:)|No space left on device|Disk quota exceeded',log,re.M|re.I)
    result.update(actual_build_receipt=original_ref,production_equivalence=equivalence_ref,complete_production_path_count=len(first),production_Git_modes_types_blobs_equal=True,actual_production_file_hashes_equal=True,completed_original_build_reverified=True,original_build_jsonl=ref(original['build_jsonl']),original_build_log=ref(original['build_log']),boundary='Same completed private binary built at the recorded actual source; qualification transfers only through fully reverified production Git/file equivalence. No fresh build at the qualified source is claimed.')
    return result
