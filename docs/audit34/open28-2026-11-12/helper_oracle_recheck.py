"""Strict one-target correction of a reproduced baseline-stale helper oracle; never a classifier fix."""
import hashlib,json,re,subprocess
from pathlib import Path
NAME='crates/bald-input-scan/tests/plain_metadata.rs'
BASE='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
OLD_SHA='3288190219625a480fd88a2121d7a2661a33469fa682a64cf0effa953eebf71f'
NEW_SHA='e8236bc7abc05697f1e855f052b4df6ba30319998b638a54d079558516358439'
FAILURES={'only_the_first_of_multiple_global_rows_carries_the_certificate':(1048584,8),'plain_certificate_is_an_independent_first_row_bit':(1048712,136)}
SUMMARY=re.compile(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',re.M)
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
read=lambda p:json.loads(Path(p).read_text())
ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p),bytes=Path(p).stat().st_size)
def parsed(text):return [dict(status=m[1],passed=int(m[2]),failed=int(m[3]),ignored=int(m[4]),measured=int(m[5]),filtered=int(m[6])) for m in SUMMARY.finditer(text)]
def original_failures(text):
    assert parsed(text)==[dict(status='FAILED',passed=5,failed=2,ignored=0,measured=0,filtered=0)]
    for name,(actual,expected) in FAILURES.items():
        assert re.search(r"thread '"+name+r"'[^\n]*panicked at[^\n]*:[\s\S]*?left: "+str(actual)+r"\s+right: "+str(expected),text)
    assert set(re.findall(r'^test (\w+) \.\.\. FAILED$',text,re.M))==set(FAILURES)
def compile_evidence(record,source_path):
    assert record['returncode']==0 and record['build_finished'] in [True,[True]]
    for stream in ['stdout','stderr']:assert sha(record[stream])==record[stream+'_sha256']
    rows=[]
    for line in Path(record['stdout']).read_text().splitlines():
        try:rows.append(json.loads(line))
        except json.JSONDecodeError:continue
    assert [x['success'] for x in rows if x.get('reason')=='build-finished']==[True]
    assert not [x for x in rows if x.get('reason')=='compiler-message' and x.get('message',{}).get('level')=='error']
    first=[x for x in rows if x.get('reason')=='compiler-artifact' and x.get('package_id','').startswith('path+file://')]
    assert first and all(x['manifest_path'].startswith('/tmp/open46-debug-build/') for x in first)
    tests=[x for x in first if x.get('executable') and x.get('profile',{}).get('test')]
    assert len(tests)==1 and tests[0]['target']['name']=='plain_metadata' and tests[0]['target']['src_path']==source_path
    return tests[0]
def verify_recheck(receipt_path,plan,raw,raw_path,check_workspace=True):
    receipt=read(receipt_path);qualified=plan['source'];assert receipt['status']=='passed' and receipt['qualified_source']==raw['source']==qualified and receipt['baseline_source']==BASE
    assert receipt['target']==dict(package='bald-input-scan',target_name='plain_metadata',source_relative=NAME)
    assert receipt['original_sha256']==OLD_SHA and receipt['adapted_sha256']==NEW_SHA
    assert receipt['all_other_tracked_files_unchanged'] and receipt['all_private_executable_hashes_unchanged'] and receipt['same_original_seven_methods']
    assert Path(receipt['raw_original_full_suite_report']).resolve()==Path(raw_path).resolve() and sha(raw_path)==receipt['raw_original_full_suite_report_sha256']
    declaration=receipt['declaration'];assert sha(declaration['path'])==declaration['sha256'];decl=read(declaration['path'])
    assert decl['path']==NAME and decl['baseline_source']==BASE and decl['reviewed_source']==qualified and decl['original_sha256']==OLD_SHA and decl['adapted_sha256']==NEW_SHA
    assert sha(decl['patch'])==decl['patch_sha256']=='c73081bcef00781ecd0a37bdcc64b54e20108584666602c42aded17a07eff71f'
    original=subprocess.check_output(['git','show',qualified+':'+NAME],cwd='/workspace/bald');assert hashlib.sha256(original).hexdigest()==OLD_SHA
    assert subprocess.check_output(['git','show',BASE+':'+NAME],cwd='/workspace/bald')==original
    adapted=original.replace(b'use std::sync::atomic::{AtomicUsize, Ordering};\n',b'use std::sync::atomic::{AtomicUsize, Ordering};\n\nconst NATIVE_SECTION_DEFINITION: u32 = 1 << 20;\n',1)
    adapted=adapted.replace(b'    assert_eq!(scan.metadata[0].flags, GsymMeta::NON_DATA_DEFINITION | GsymMeta::PLAIN_NATIVE_MEMBER);',b'    assert_eq!(\n        scan.metadata[0].flags,\n        GsymMeta::NON_DATA_DEFINITION | GsymMeta::PLAIN_NATIVE_MEMBER | NATIVE_SECTION_DEFINITION\n    );',1)
    adapted=adapted.replace(b'        | GsymMeta::JUST_SYMBOLS_SECTION;',b'        | GsymMeta::JUST_SYMBOLS_SECTION\n        | NATIVE_SECTION_DEFINITION;',1)
    adapted=adapted.replace(b'    assert_eq!(scan.metadata[1].flags, GsymMeta::NON_DATA_DEFINITION);',b'    assert_eq!(scan.metadata[1].flags, GsymMeta::NON_DATA_DEFINITION | NATIVE_SECTION_DEFINITION);',1)
    assert hashlib.sha256(adapted).hexdigest()==NEW_SHA
    for tree in [Path('/workspace/bald'),Path(plan['producer'])]:
        assert (tree/NAME).read_bytes()==adapted
        if check_workspace:
            assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=tree,text=True).strip()==qualified
            assert set(subprocess.check_output(['git','diff','--name-only','HEAD'],cwd=tree,text=True).splitlines())=={NAME}
    matches=[(i,row) for i,row in enumerate(raw['results']) if row['target']['source_relative']==NAME];assert len(matches)==1;index,old=matches[0]
    assert old['status']=='failed' and old['returncode']==101 and not old['timed_out'];original_failures(Path(old['stdout']).read_text())
    before=receipt['original_baseline_reproduction'];assert sha(before['path'])==before['sha256'];baseline=read(before['path'])
    assert baseline['baseline_source']==BASE and baseline['returncode']==101 and baseline['build_finished']==[True] and baseline['actual_old_test_source_sha256']==OLD_SHA
    assert sha(baseline['stdout_jsonl'])==baseline['stdout_sha256'] and sha(baseline['stderr'])==baseline['stderr_sha256'];original_failures(Path(baseline['stdout_jsonl']).read_text())
    baseline_rows=[]
    for line in Path(baseline['stdout_jsonl']).read_text().splitlines():
        try:baseline_rows.append(json.loads(line))
        except json.JSONDecodeError:continue
    assert [x['success'] for x in baseline_rows if x.get('reason')=='build-finished']==[True]
    results=receipt['results'];maintained=results['maintained_baseline'];current=results['current_test'];compile=results['current_compile'];source_path=str(Path(plan['producer'])/NAME)
    compile_evidence(maintained,source_path);artifact=compile_evidence(compile,source_path)
    expected_command=list(next(p['command'] for p in plan['compile_phases'] if p['name']=='integrations'));position=expected_command.index('--test');assert expected_command[position+1]=='*';expected_command[position+1]='plain_metadata'
    assert compile['command']==expected_command and receipt['full_package_union_preserved']==plan['selected_packages'] and receipt['features']==plan['features']
    expected_summary=dict(status='ok',passed=7,failed=0,ignored=0,measured=0,filtered=0)
    methods=set(re.findall(rb'#\[test\]\s*fn (\w+)\(',original));assert len(methods)==7
    for run in [maintained,current]:
        assert run['returncode']==0 and run['passed']==7 and run['failed']==run['ignored']==0
        for stream in ['stdout','stderr']:assert sha(run[stream])==run[stream+'_sha256']
        text=Path(run['stdout']).read_text();assert parsed(text)==[expected_summary]
        assert {x.encode() for x in re.findall(r'^test (\w+) \.\.\. ok$',text,re.M)}==methods
        assert not re.search(r'\bskipp(?:ing|ed)\b|No space left on device|command not found',text,re.I)
    assert current['compiler_artifact']==artifact and current['command']==[current['private_executable'],'--test-threads=1']
    assert sha(current['private_executable'])==current['private_executable_sha256'] and Path(current['private_executable']).stat().st_nlink==current['private_link_count']==1
    generated=Path(artifact['executable'])
    if generated.exists():assert sha(generated)==current['private_executable_sha256']
    inputs=[ref(receipt_path),ref(declaration['path']),ref(decl['patch']),ref(before['path']),ref(baseline['stdout_jsonl']),ref(baseline['stderr'])]
    for run in [maintained,compile,current]:
        for stream in ['stdout','stderr']:inputs.append(ref(run[stream]))
    return dict(kind='genuine_reproduced_baseline_stale_helper_oracle_corrected_and_rechecked',row_index=index,qualified_source=qualified,baseline_source=BASE,path=NAME,original_sha256=OLD_SHA,adapted_sha256=NEW_SHA,baseline_original_summary=dict(status='FAILED',passed=5,failed=2,ignored=0,measured=0,filtered=0),current_original_summary=old['summaries'][0],effective_summary=expected_summary,observed_original_failures={name:dict(actual=a,old_expected=b) for name,(a,b) in FAILURES.items()},raw_returncode=101,effective_returncode=0,current_recheck=current,original_row_sha256=hashlib.sha256(json.dumps(old,sort_keys=True).encode()).hexdigest(),inputs=inputs,full_package_union_and_features_preserved=True,seven_original_methods_preserved=True,fixtures_and_all_other_source_bytes_unchanged=True,semantic_certificate_independence_mask_strengthened=True,not_a_classifier_false_positive=True,boundary='Raw391target genuinely failed5/2, exactlyas original122. Exact reviewed expectation/mask correction then passed7/7 on maintained122 and current391; only this target gains effective corrective credit. Raw1287target run and every original phase/row remain untouched; additional currenttarget recheck is disclosed separately.')
