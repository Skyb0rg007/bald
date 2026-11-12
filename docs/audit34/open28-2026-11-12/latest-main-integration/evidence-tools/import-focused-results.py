#!/usr/bin/env python3
"""Read-only root importer for complete focused runs with asserted child harnesses.

Never rerun tests or change the raw driver/report/logs. A nested success is
accepted only for an explicit frozen-source self-exec/status-assertion proof.
The final outer summary counts once; child summaries remain separate evidence.
"""
import argparse
import copy
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from canonical_suites import verify_canonical
from helper_oracle_recheck import verify_recheck, NAME as ORACLE_NAME

SOURCE=None
BASE='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
SUMMARY=re.compile(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',re.M)
LOCALE='crates/bald-elf-lib/tests/locale.rs'
METHOD='embedded_calls_refresh_locale_on_the_same_host_thread'
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--raw-report',type=Path,required=True)
parser.add_argument('--plan',type=Path,required=True)
parser.add_argument('--helper-oracle-recheck',type=Path)
parser.add_argument('--out',type=Path,required=True,help='Fresh normalized directory; raw evidence stays unchanged.')
args=parser.parse_args()
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
read=lambda p:json.loads(Path(p).read_text())
ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p),bytes=Path(p).stat().st_size)
def stat(path):
    s=Path(path).stat(follow_symlinks=False)
    return dict(device=s.st_dev,inode=s.st_ino,mode=s.st_mode,nlink=s.st_nlink,size=s.st_size,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns)
def parse(text):
    return [dict(status=m[1],passed=int(m[2]),failed=int(m[3]),ignored=int(m[4]),measured=int(m[5]),filtered=int(m[6])) for m in SUMMARY.finditer(text)]
def target_key(target):return target['target_name'],tuple(target['kind']),str((producer/target['source_relative']).resolve(strict=True))
def git(*argv):return subprocess.check_output(['git',*argv],cwd=producer)

assert not args.out.exists(),'Retain every prior normalization attempt.'
raw_ref=ref(args.raw_report);raw=read(args.raw_report);plan_ref=ref(args.plan);plan=read(args.plan)
SOURCE=plan['source'];assert re.fullmatch('[0-9a-f]{40}',SOURCE)
producer=Path(raw['producer']).resolve(strict=True)
assert str(producer)=='/tmp/open46-debug-build'
assert raw['format']=='open28-focused-results-v2-phased' and plan['format']=='open28-focused-plan-v2-phased'
assert raw['planned_compile_phases']==plan['compile_phase_count']==3 and 'compile' not in raw and 'compile_command' not in plan
assert raw['source']==plan['source']==SOURCE and plan['baseline']==BASE
assert raw['status'] in {'passed','failed'} and raw.get('finished_utc') and 'error' not in raw
expected_count=plan['test_target_count']
assert raw['expected_targets']==expected_count
assert len(raw['results'])==raw['totals']['targets']==expected_count
assert [r['target'] for r in raw['results']]==plan['targets']
assert {'bald-lto/lto','bald-wasm/lto'}<=set(plan['features'])
adapters=raw.get('test_source_adapters') or {}
assert adapters=={}, 'Final qualified source must contain committed helper compile fixes; no active uncommitted source adapters'
canonical_manifest=Path('/workspace/bald/docs/audit34/open28-2026-11-12/canonical-harness-source-manifest.json')
canonical=read(canonical_manifest)
canonical,canonical_proof=verify_canonical(canonical_manifest.parent)
assert len(canonical['file_sha256'])==59
assert all(sha(Path('/workspace/bald')/name)==digest for name,digest in canonical['current_file_sha256'].items())
correction=verify_recheck(args.helper_oracle_recheck,plan,raw,args.raw_report) if args.helper_oracle_recheck else None
maintenance_proof=dict(status='Zero raw helper adapters; helper compile fixes belong to qualified source; canonical reference-only correction verified separately',test_source_adapters={},canonical_manifest=ref(canonical_manifest),canonical_source_proof=canonical_proof)
def guard():
    assert git('rev-parse','HEAD').decode().strip()==SOURCE
    assert set(git('diff','--name-only','HEAD').decode().splitlines())==({ORACLE_NAME} if correction else set(adapters))
    assert not git('ls-files','--others','--exclude-standard').strip()
    for name,item in adapters.items():
        assert hashlib.sha256(git('show',SOURCE+':'+name)).hexdigest()==item['original_sha256']
        assert sha(producer/name)==item['adapted_sha256']
    for path,digest in raw['input_sha256'].items():assert sha(path)==digest
    assert all(sha(Path('/workspace/bald')/name)==digest for name,digest in canonical['current_file_sha256'].items())
    assert str(args.plan.resolve(strict=True)) in raw['input_sha256'] and raw['input_sha256'][str(args.plan.resolve(strict=True))]==plan_ref['sha256']
    for path,item in raw['protected'].items():assert stat(path)==item['stat'] and sha(path)==item['sha256']
    assert sha(args.raw_report)==raw_ref['sha256'] and sha(args.plan)==plan_ref['sha256']
guard()
expected={target_key(t):t for t in plan['targets']};emitted={}
assert len(raw['compile_phases'])==len(plan['compile_phases'])==3
assert [p['name'] for p in plan['compile_phases']]==['libraries','integrations','binaries']
assert [p['selector'] for p in plan['compile_phases']]==[['--lib'],['--test','*'],['--bins']]
assert [i for p in plan['compile_phases'] for i in p['target_indexes']]==list(range(expected_count))
phase_for_target={}
for phase,observed in zip(plan['compile_phases'],raw['compile_phases']):
    assert observed['name']==phase['name'] and observed['selector']==phase['selector'] and observed['target_indexes']==phase['target_indexes']
    assert observed['status']=='compiled-ran-and-disposed' and observed['all_phase_executables_absent_before_next_compile']
    assert observed['expected_targets']==observed['completed_targets']==observed['disposed_targets']==phase['target_count']==len(phase['target_indexes'])
    command=phase['command'];assert command[:6]==['cargo','test','--locked','--profile','ci-test','--no-run'] and command[6:6+len(phase['selector'])]==phase['selector']
    tail=['--message-format=json']
    for package in plan['selected_packages']:tail+=['-p',package]
    tail+=['--features',','.join(plan['features'])];assert command[6+len(phase['selector']):]==tail
    compile=observed['compile'];assert compile['returncode']==0 and compile['timed_out'] is False and compile['compiler_errors']==[]
    assert compile['build_finished']==[True] and compile['emitted_test_artifacts']==phase['target_count'] and compile['missing_targets']==[]
    assert compile['command']==command and Path(compile['cwd']).resolve(strict=True)==producer
    for stream in ['stdout','stderr']:assert sha(compile[stream])==compile[stream+'_sha256']
    phase_expected={target_key(plan['targets'][i]) for i in phase['target_indexes']};phase_emitted={};finished=[];errors=[]
    for line in Path(compile['stdout']).read_text(errors='replace').splitlines():
        try:message=json.loads(line)
        except json.JSONDecodeError:continue
        reason=message.get('reason')
        if reason=='compiler-artifact' and message.get('package_id','').startswith('path+file://'):assert message['manifest_path'].startswith(str(producer)+'/')
        if reason=='build-finished':finished.append(message.get('success'))
        if reason=='compiler-message' and message.get('message',{}).get('level')=='error':errors.append(message)
        if reason!='compiler-artifact' or not message.get('profile',{}).get('test') or not message.get('executable'):continue
        target=message['target'];key=target['name'],tuple(target['kind']),str(Path(target['src_path']).resolve(strict=True))
        assert key in phase_expected and key not in phase_emitted and key not in emitted
        phase_emitted[key]=message;emitted[key]=message;phase_for_target[key]=phase['name']
    assert phase_emitted.keys()==phase_expected and finished==[True] and not errors
assert emitted.keys()==expected.keys()

normalized=copy.deepcopy(raw);normalizations=[];custom_programs=[];unresolved=[];abi=[]
def allocation_program_proof(target,text,row,index):
    name='crates/bald-pe-incr-model/tests/key_allocations.rs'
    manifest='crates/bald-pe-incr-model/Cargo.toml'
    reference='crates/bald-pe-incr-model/tests/reference/mod.rs'
    assert target['source_relative']==name and target['package']=='bald-pe-incr-model' and target['target_name']=='key_allocations'
    sources={path:git('show',SOURCE+':'+path) for path in [name,manifest,reference]}
    assert all((producer/path).read_bytes()==body and (Path('/workspace/bald')/path).read_bytes()==body for path,body in sources.items())
    declarations=tomllib.loads(sources[manifest].decode())['test']
    assert [d for d in declarations if d['name']=='key_allocations']==[dict(name='key_allocations',harness=False)]
    source=sources[name]
    contracts=[
        b'for count in [0, 1, 16, 4096]',
        b'for shape in ["plain", "leaders", "star", "chain", "forward", "self", "cycle"]',
        b'let (expected, ba, br, bb) = counted(|| reference::section_keys(&object, &roles));',
        b'let (actual, aa, ar, ab) = counted(|| section_keys(&object, &roles));',
        b'assert_eq!(actual, expected, "{shape}-{count}");',
        b'assert_eq!(actual.capacity(), expected.capacity());',
        b'assert!(actual.iter().zip(&expected).all(|(a, b)| a.capacity() == b.capacity()), "{shape}-{count}");',
        b'assert!(aa <= ba && ar <= br && ab <= bb, "{shape}-{count}: ({ba},{br},{bb}) -> ({aa},{ar},{ab})");',
        b'if count >= 16 && shape != "leaders"',
        b'assert!(aa < ba, "{shape}-{count}");',b'println!(',
    ]
    positions=[source.index(statement) for statement in contracts]
    assert positions==sorted(positions) and b'catch_unwind' not in source
    records=[json.loads(line) for line in text.splitlines() if line.strip()]
    assert len(records)==28
    expected_cases=[f'{shape}-{count}' for count in [0,1,16,4096] for shape in ['plain','leaders','star','chain','forward','self','cycle']]
    assert [r['case'] for r in records]==expected_cases
    fields={'case','before_alloc','after_alloc','before_realloc','after_realloc','before_requested','after_requested'}
    for record in records:
        assert set(record)==fields and all(type(record[k]) is int and record[k]>=0 for k in fields-{'case'})
        assert all(record['after_'+key]<=record['before_'+key] for key in ['alloc','realloc','requested'])
        shape,count=record['case'].rsplit('-',1)
        if int(count)>=16 and shape!='leaders':assert record['after_alloc']<record['before_alloc']
    return dict(row_index=index,kind='harness_false_asserted_json_program',source_commit=SOURCE,
        source_sha256={path:hashlib.sha256(body).hexdigest() for path,body in sources.items()},
        manifest_path=manifest,test_target='key_allocations',harness=False,returncode=0,
        expected_case_count=28,expected_cases=expected_cases,records=records,
        assertions_before_every_print=['section_keys match reference','outer Vec capacity matches','each key capacity matches','alloc/realloc/requested do not increase','allocations strictly decrease for count>=16 except leaders'],
        original_classifier_status=row['status'],stdout=ref(row['stdout']),stderr=ref(row['stderr']),
        boundary='Custom main passed its real assertions and emitted28 exact case records; no libtest summary or libtest assertion count is invented.')

for index,(original,row) in enumerate(zip(raw['results'],normalized['results'])):
    target=row['target'];assert row['phase']==phase_for_target[target_key(target)]
    artifact=row['artifact'];executable=str(Path(artifact['executable']).absolute())
    assert artifact['target']==target and artifact['compiler_package_id']==emitted[target_key(target)]['package_id']
    assert executable==str(Path(emitted[target_key(target)]['executable']).absolute())
    assert row['command']==[executable,'--test-threads=1']
    assert Path(row['cwd']).resolve(strict=True)==producer/Path(target['package_manifest']).parent
    for stream in ['stdout','stderr']:assert sha(row[stream])==row[stream+'_sha256']
    text=Path(row['stdout']).read_text(errors='replace');summaries=parse(text)
    assert summaries==original['summaries']
    custom=None;corrective=correction is not None and index==correction['row_index']
    if corrective:
        assert original['returncode']==101 and original['status']=='failed'
        outer=correction['effective_summary'];children=[]
    elif row['returncode']==0 and row['timed_out'] is False and not summaries and target['source_relative']=='crates/bald-pe-incr-model/tests/key_allocations.rs':
        assert original['status']=='failed'
        custom=allocation_program_proof(target,text,original,index);custom_programs.append(custom)
        outer=None;children=[]
    elif row['returncode']!=0 or row['timed_out'] or not summaries or any(s['status']!='ok' or s['failed'] or s['filtered'] for s in summaries):
        assert original['status']=='failed'
        outer=summaries[-1] if summaries else None;children=summaries[:-1]
        unresolved.append(dict(row_index=index,target=target,returncode=row['returncode'],timed_out=row['timed_out'],summaries=summaries,stdout=ref(row['stdout']),stderr=ref(row['stderr']),reason='Real runtime/assertion failure or unproved result; not normalized into coverage.'))
    else:
        outer=summaries[-1];children=summaries[:-1]
    resolved=custom is not None or index not in {item['row_index'] for item in unresolved}
    if resolved and children:
        assert target['source_relative']==LOCALE and target['package']=='bald-elf-lib' and target['target_name']=='locale'
        assert len(summaries)==2 and all(s==dict(status='ok',passed=1,failed=0,ignored=0,measured=0,filtered=0) for s in summaries)
        source=git('show',SOURCE+':'+LOCALE)
        assert (producer/LOCALE).read_bytes()==source and (Path('/workspace/bald')/LOCALE).read_bytes()==source
        for snippet in [b'const CHILD: &str = "BALD_EMBEDDED_LOCALE_TEST_CHILD";',b'if std::env::var_os(CHILD).is_none()',b'Command::new(std::env::current_exe().unwrap())',b'.args(["--exact", "embedded_calls_refresh_locale_on_the_same_host_thread", "--test-threads=1"])',b'.env(CHILD, "1")',b'.status()',b'assert!(status.success());']:
            assert snippet in source
        assert text.count('running 1 test')==2 and text.count('test '+METHOD+' ... ')==2
        matches=list(SUMMARY.finditer(text));between=text[matches[0].end():matches[1].start()]
        assert re.search(r'^ok\s*$',between,re.M),'Outer test success marker is missing after the child summary.'
        proof=dict(row_index=index,source_commit=SOURCE,source_path=LOCALE,source_sha256=hashlib.sha256(source).hexdigest(),
            child_method=METHOD,child_environment_guard='BALD_EMBEDDED_LOCALE_TEST_CHILD',
            child_exit_status_asserted=True,child_self_exec_argv=['--exact',METHOD,'--test-threads=1'],
            observed_summaries=summaries,outer_summary=outer,nested_summaries=children,
            original_classifier_status=original['status'],stdout=ref(row['stdout']),stderr=ref(row['stderr']),
            reason='Frozen test self-executes one child, asserts child status.success(), then returns successfully; outer last summary counts once.')
        assert original['status']=='failed','Only the known len(summaries)==1 false failure is normalized.'
        normalizations.append(proof)
    elif resolved and not custom and not corrective:
        assert original['status']==('passed' if outer['passed'] else 'passed-empty')
    if target['expected_test_name']:
        assert resolved and not custom
        assert target['expected_test_name']=='independent_plugin_abi_descriptors_and_failure_cleanup'
        assert not children and outer['passed']==target['expected_passed_count']==1 and outer['ignored']==0
        assert 'test '+target['expected_test_name']+' ... ok' in text
        abi.append(index)
    disposal=row.get('disposal_receipt');assert disposal, 'Every phased test executable must be disposed before next compile'
    if disposal:
        assert disposal['pending'] is False and disposal['action']=='unlink'
        assert disposal['exact_emitted_target'] is True and disposal['unprotected'] is True and disposal['not_active'] is True
        assert disposal['sha256']==artifact['sha256'] and disposal['stat_before']==artifact['stat']
        if Path(executable).exists():
            assert corrective and executable==correction['current_recheck']['compiler_artifact']['executable'] and sha(executable)==correction['current_recheck']['private_executable_sha256']
    else:assert sha(executable)==artifact['sha256'] and stat(executable)==artifact['stat']
    row.update(raw_classifier_status=original['status'],raw_summaries=summaries,outer_summary=outer,
        nested_summaries=children,summaries=[outer] if outer is not None else [],
        status='passed-rechecked-helper-oracle' if corrective else 'passed-custom' if custom else ('passed' if outer['passed'] else 'passed-empty') if resolved else 'failed',
        summary_interpretation='genuine reproduced baseline-stale helper oracle; raw failure retained and exact corrected target actually rerun' if corrective else 'verified custom harness=false JSON program; no libtest summary' if custom else 'unresolved real failure retained' if not resolved else 'verified asserted child success; outer counted once' if children else 'single outer summary')
    if custom:row['custom_program_proof']=custom
    if corrective:row.update(helper_oracle_recheck=correction,effective_returncode=0)
assert len(abi)==1 and len(normalizations)==len(custom_programs)==1
expected_raw_totals=dict(targets=expected_count,passed=sum(r['status']=='passed' for r in raw['results']),empty=sum(r['status']=='passed-empty' for r in raw['results']),failed=sum(r['status']=='failed' for r in raw['results']),assertions_passed=sum(s['passed'] for r in raw['results'] for s in r['summaries']),ignored=sum(s['ignored'] for r in raw['results'] for s in r['summaries']))
assert raw['totals']==expected_raw_totals and raw['totals']['failed']==len(normalizations)+len(custom_programs)+int(correction is not None)+len(unresolved) and raw['status']=='failed'
normalized['format']='open28-focused-normalized-v2-phased';normalized['status']='failed' if unresolved else 'passed'
normalized['totals']=dict(targets=expected_count,passed=sum(r['status'] in {'passed','passed-rechecked-helper-oracle'} for r in normalized['results']),empty=sum(r['status']=='passed-empty' for r in normalized['results']),custom=sum(r['status']=='passed-custom' for r in normalized['results']),failed=len(unresolved),
    assertions_passed=sum(r['outer_summary']['passed'] for r in normalized['results'] if r['outer_summary'] is not None),ignored=sum(r['outer_summary']['ignored'] for r in normalized['results'] if r['outer_summary'] is not None),custom_records_verified=sum(p['expected_case_count'] for p in custom_programs),
    nested_harness_summaries=sum(len(r['nested_summaries']) for r in normalized['results']),nested_assertions_passed=sum(s['passed'] for r in normalized['results'] for s in r['nested_summaries']))
normalized['normalization_provenance']=dict(status='verified focused classifier corrections and any separately proven genuine stale-oracle corrective rerun; raw classification retained',helper_oracle_rechecks=[correction] if correction else [],actual_current_target_invocations=expected_count+int(correction is not None),
    importer=ref(Path(__file__).resolve()),raw_report=raw_ref,plan=plan_ref,source_commit=SOURCE,
    raw_status=raw['status'],raw_totals=raw['totals'],normalized_rows=normalizations,custom_program_rows=custom_programs,unresolved_failures=unresolved,maintenance_proof=maintenance_proof,
    all_planned_targets_argv_logs_compile_artifacts_and_protected_guards_verified=True,
    outer_summary_counting='Only last outer summary contributes to target/assertion totals; all earlier child summaries separately retained and must be successful with zero failed/filtered.',
    no_tests_builds_counters_or_git_mutations=True,raw_evidence_not_modified=True,
    recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
guard()
args.out.mkdir(parents=True,exist_ok=False)
(args.out/'report.json').write_text(json.dumps(normalized,indent=2)+'\n')
print(json.dumps(dict(status='focused evidence normalized; qualification remains closed' if unresolved else 'normalized verified focused evidence; raw failed classifier report unchanged',report=str(args.out/'report.json'),totals=normalized['totals'])))

if unresolved:
    raise SystemExit(1)
