#!/usr/bin/env python3
"""Prepared for parent/root execution only. Three real phase builds with exact test harnesses and bounded executable storage."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--plan', default='/tmp/open28-focused-plan.json')
parser.add_argument('--protect-manifest', required=True, help='JSON list of existing canonical harness/private CLI paths, or objects with executable/path field')
parser.add_argument('--source-adapters', help='Explicit hashed test-only API adapters; production remains exact HEAD')
parser.add_argument('--out', required=True, help='New directory; retain all logs and report, including failures')
parser.add_argument('--compile-timeout', type=int, default=3600)
parser.add_argument('--test-timeout', type=int, default=900)
parser.add_argument('--delete-focused-executables', action='store_true', help='After recording/running each exact selected unprotected test executable, reclaim it with guarded deletion')
args = parser.parse_args()
def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()
def read(path):
    return json.loads(Path(path).read_text())
def full_stat(path):
    s = Path(path).stat(follow_symlinks=False)
    return dict(device=s.st_dev,inode=s.st_ino,mode=s.st_mode,nlink=s.st_nlink,size=s.st_size,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns)
def git(*command):
    return subprocess.check_output(['git', *command], cwd=work, text=True).strip()
plan_path = Path(args.plan).resolve(strict=True)
plan = read(plan_path)
assert plan['format'] == 'open28-focused-plan-v2-phased'
assert plan['compile_phase_count']==len(plan['compile_phases'])==3 and 'compile_command' not in plan
assert [phase['name'] for phase in plan['compile_phases']]==['libraries','integrations','binaries']
assert [phase['selector'] for phase in plan['compile_phases']]==[['--lib'],['--test','*'],['--bins']]
assert [i for phase in plan['compile_phases'] for i in phase['target_indexes']]==list(range(plan['test_target_count']))
assert args.delete_focused_executables, 'Memory-safe phased protocol requires explicit exact executable disposal'
work = Path(plan['producer']).resolve(strict=True)
target = Path(plan['target_directory']).resolve(strict=True)
assert str(work) == '/tmp/open46-debug-build' and str(target) == '/dev/shm/open31-integration-opt-target'
assert plan['profile'] == 'ci-test' and re.fullmatch(r'[0-9a-f]{40}', plan['source'])
assert 'bald' not in plan['selected_packages'] and len(plan['targets']) == plan['test_target_count']
assert {'bald-lto/lto','bald-wasm/lto'} <= set(plan['features'])
assert args.compile_timeout > 0 and args.test_timeout > 0
meta_path = Path(plan['metadata']['path']).resolve(strict=True)
assert sha(meta_path) == plan['metadata']['sha256']
protect_path = Path(args.protect_manifest).resolve(strict=True)
protection = read(protect_path)
if isinstance(protection,dict): protection = protection['executables']
assert isinstance(protection,list) and protection, 'Supply canonical/private executable protection inventory; empty inventory is not accepted.'
protected = {}
for entry in protection:
    raw = entry if isinstance(entry,str) else entry.get('executable',entry.get('path'))
    p = Path(raw).resolve(strict=True)
    assert p.is_file(), str(p)
    protected[str(p)] = dict(stat=full_stat(p),sha256=sha(p))
inputs={str(p):sha(p) for p in [plan_path,meta_path,protect_path,Path(__file__).resolve()]}
adapters_path=Path(args.source_adapters).resolve(strict=True) if args.source_adapters else None
adapters=read(adapters_path) if adapters_path else {}
if adapters_path: inputs[str(adapters_path)]=sha(adapters_path)
assert not adapters, 'Final source must contain committed helper compile fixes; phased runs permit zero active adapters'
for name,row in adapters.items():
    assert name.startswith('crates/') and '/tests/' in name and '..' not in Path(name).parts
    assert hashlib.sha256(subprocess.check_output(['git','show',plan['source']+':'+name],cwd=work)).hexdigest()==row['original_sha256']
    assert sha(work/name)==row['adapted_sha256']

env=dict(os.environ,CARGO_TARGET_DIR=str(target))
assert not env.get('CARGO_BUILD_TARGET'), 'Driver artifact shape assumes host tests; clear CARGO_BUILD_TARGET.'
out=Path(args.out).absolute()
out.mkdir(parents=True,exist_ok=False)
report=dict(format='open28-focused-results-v2-phased',status='running',source=plan['source'],producer=str(work),target_directory=str(target),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),input_sha256=inputs,protected=protected,expected_targets=plan['test_target_count'],compile_phases=[],planned_compile_phases=3,results=[],acceptance_boundary='Focused helper unit/integration coverage only; canonical205 CLI regressions and performance remain separate root gates. Empty/ignored counts are disclosed, never treated as executed assertions.')
report['test_source_adapters']=adapters
def save():
    temporary=out/'report.json.tmp'
    temporary.write_text(json.dumps(report,indent=2)+'\n')
    temporary.replace(out/'report.json')
def guard(full_protected_hash=False):
    assert git('rev-parse','HEAD') == plan['source'], 'Producer HEAD changed.'
    assert set(git('diff','--name-only','HEAD').splitlines()) == set(adapters), 'Unexpected producer source changes.'
    assert not git('ls-files','--others','--exclude-standard'), 'Unexpected producer files.'
    assert all(sha(work/name)==row['adapted_sha256'] for name,row in adapters.items()), 'Test API adapter changed.'
    assert all(sha(p)==digest for p,digest in inputs.items()), 'Plan/metadata/driver/protection inventory changed.'
    for raw,old in protected.items():
        assert full_stat(raw)==old['stat'], 'Protected artifact stat changed: '+raw
        if full_protected_hash: assert sha(raw)==old['sha256'], 'Protected artifact bytes changed: '+raw

def execute(command,cwd,run_env,stdout,stderr,timeout):
    started=time.monotonic();timed_out=False
    with stdout.open('xb') as a,stderr.open('xb') as b:
        p=subprocess.Popen(command,cwd=cwd,env=run_env,stdout=a,stderr=b,start_new_session=True)
        try: rc=p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out=True;os.killpg(p.pid,signal.SIGKILL);rc=p.wait()
    return dict(command=command,cwd=str(cwd),returncode=rc,timed_out=timed_out,elapsed_seconds=time.monotonic()-started,stdout=str(stdout),stderr=str(stderr),stdout_sha256=sha(stdout),stderr_sha256=sha(stderr))
def target_key(t):
    return (t['target_name'],tuple(t['kind']),str((work/t['source_relative']).resolve(strict=True)))

def run_target(t,index,artifact,phase_name):
    guard()
    path=Path(artifact['executable'])
    assert full_stat(path)==artifact['stat'] and sha(path)==artifact['sha256'], 'Focused executable changed after compile.'
    package_dir=work/Path(t['package_manifest']).parent
    run_env=dict(env,CARGO_MANIFEST_DIR=str(package_dir),CARGO_MANIFEST_PATH=str(work/t['package_manifest']),CARGO_PKG_NAME=t['package'],CARGO_TARGET_TMPDIR=str(target/'tmp'),LD_LIBRARY_PATH=os.pathsep.join(loader_paths))
    tag=f"{index:03d}-{t['package']}-{t['target_name']}"
    row=dict(phase=phase_name,target=t,artifact=artifact,status='running')
    report['results'].append(row);save()
    row.update(execute([str(path),'--test-threads=1'],package_dir,run_env,out/(tag+'.stdout.log'),out/(tag+'.stderr.log'),args.test_timeout))
    matches=list(result_re.finditer(Path(row['stdout']).read_text(errors='replace')))
    row['summaries']=[dict(status=x[1],passed=int(x[2]),failed=int(x[3]),ignored=int(x[4]),measured=int(x[5]),filtered=int(x[6])) for x in matches]
    text=Path(row['stdout']).read_text(errors='replace')
    valid=row['returncode']==0 and not row['timed_out'] and len(matches)==1 and matches[0][1]=='ok' and int(matches[0][3])==0 and int(matches[0][6])==0
    if t['expected_test_name']:
        valid=valid and int(matches[0][2])==t['expected_passed_count'] and int(matches[0][4])==0 and ('test '+t['expected_test_name']+' ... ok') in text
    row['status']='passed' if valid and int(matches[0][2]) else 'passed-empty' if valid else 'failed'
    assert sha(path)==artifact['sha256'] and full_stat(path)==artifact['stat'], 'Test executable changed during execution.'
    guard();save()
    if args.delete_focused_executables:
        active=subprocess.run(['fuser','--',str(path)],capture_output=True)
        assert active.returncode==1, 'Executable may be active; retain it.'
        assert str(path.resolve()) not in protected and full_stat(path)==artifact['stat'] and sha(path)==artifact['sha256']
        assert sha(Path(row['stdout']))==row['stdout_sha256'] and sha(Path(row['stderr']))==row['stderr_sha256']
        row['disposal_receipt']=dict(exact_emitted_target=True,unprotected=True,not_active=True,stat_before=full_stat(path),sha256=sha(path),action='unlink',pending=True)
        save();path.unlink();assert not path.exists();row['disposal_receipt']['pending']=False;save()

save()
try:
    guard(True)
    sysroot=subprocess.check_output(['rustc','--print','sysroot'],cwd=work,env=env,text=True).strip()
    loader_paths=[str(target/'ci-test'/'deps'),str(target/'ci-test'),str(Path(sysroot)/'lib')]
    if env.get('LD_LIBRARY_PATH'):loader_paths.append(env['LD_LIBRARY_PATH'])
    result_re=re.compile(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;',re.MULTILINE)
    (target/'tmp').mkdir(exist_ok=True)
    seen_targets=set();seen_executables=set()
    for phase in plan['compile_phases']:
        guard(True)
        phase_targets=[plan['targets'][i] for i in phase['target_indexes']]
        assert len(phase_targets)==phase['target_count']
        # Every command retains the same complete package union/features; only the target selector changes.
        command=phase['command'];assert command[:6]==['cargo','test','--locked','--profile','ci-test','--no-run']
        assert command[6:6+len(phase['selector'])]==phase['selector']
        expected_tail=['--message-format=json']
        for name in plan['selected_packages']:expected_tail+=['-p',name]
        expected_tail+=['--features',','.join(plan['features'])]
        assert command[6+len(phase['selector']):]==expected_tail
        expected={target_key(t):t for t in phase_targets};assert len(expected)==len(phase_targets)
        assert not seen_targets & expected.keys()
        phase_record=dict(name=phase['name'],selector=phase['selector'],target_indexes=phase['target_indexes'],expected_targets=len(expected),status='compiling')
        report['compile_phases'].append(phase_record);save()
        stdout=out/(phase['name']+'.compile.stdout.jsonl');stderr=out/(phase['name']+'.compile.stderr.log')
        phase_record['compile']=execute(command,work,env,stdout,stderr,args.compile_timeout)
        compile=phase_record['compile'];artifacts={};errors=[];finished=[];firstparty=0
        for line in stdout.read_text(errors='replace').splitlines():
            try:message=json.loads(line)
            except json.JSONDecodeError:continue
            reason=message.get('reason')
            if reason=='compiler-artifact' and message.get('package_id','').startswith('path+file://'):
                assert message['manifest_path'].startswith(str(work)+'/'), 'Wrong first-party source prefix';firstparty+=1
            if reason=='compiler-message' and message.get('message',{}).get('level')=='error':errors.append(message['message'].get('message'))
            if reason=='build-finished':finished.append(message.get('success'))
            if reason!='compiler-artifact' or not message.get('profile',{}).get('test') or not message.get('executable'):continue
            t=message['target'];key=(t['name'],tuple(t['kind']),str(Path(t['src_path']).resolve(strict=True)))
            assert key in expected and key not in artifacts, 'Unexpected/duplicate phase test artifact'
            raw=message['executable'];path=Path(raw);assert path.is_absolute() and not path.is_symlink() and path.parent.resolve()==target/'ci-test'/'deps'
            assert str(path.resolve()) not in protected and str(path.resolve()) not in seen_executables
            s=full_stat(path);assert stat.S_ISREG(s['mode']) and s['mode'] & 0o111 and s['nlink']==1
            digest=sha(path);assert full_stat(path)==s
            artifacts[key]=dict(executable=raw,sha256=digest,stat=s,compiler_package_id=message['package_id'],target=expected[key])
        compile.update(compiler_errors=errors,build_finished=finished,emitted_test_artifacts=len(artifacts),missing_targets=[expected[k] for k in expected.keys()-artifacts.keys()],first_party_artifact_rows=firstparty,all_first_party_source_prefixes_verified=True)
        save();guard(True)
        assert compile['returncode']==0 and not compile['timed_out'] and not errors and finished==[True]
        assert artifacts.keys()==expected.keys(), 'Phase artifact set does not exactly cover the declared phase targets'
        phase_record['status']='running-tests';save()
        begin=len(report['results'])
        for t in phase_targets:
            run_target(t,len(report['results'])+1,artifacts[target_key(t)],phase['name'])
        phase_rows=report['results'][begin:]
        assert len(phase_rows)==len(expected) and all(row['disposal_receipt']['pending'] is False for row in phase_rows)
        assert all(not Path(row['artifact']['executable']).exists() for row in phase_rows), 'Finish disposal before compiling the next phase'
        seen_targets.update(expected);seen_executables.update(str(Path(row['artifact']['executable']).resolve()) for row in phase_rows)
        phase_record.update(status='compiled-ran-and-disposed',completed_targets=len(phase_rows),disposed_targets=len(phase_rows),all_phase_executables_absent_before_next_compile=True,finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat());guard(True);save()
    assert len(seen_targets)==len(report['results'])==plan['test_target_count'] and len(report['compile_phases'])==3
    report['totals']=dict(targets=len(report['results']),passed=sum(r['status']=='passed' for r in report['results']),empty=sum(r['status']=='passed-empty' for r in report['results']),failed=sum(r['status']=='failed' for r in report['results']),assertions_passed=sum(s['passed'] for r in report['results'] for s in r['summaries']),ignored=sum(s['ignored'] for r in report['results'] for s in r['summaries']))
    report['status']='passed' if not report['totals']['failed'] else 'failed'
except BaseException as error:
    report['status']='failed';report['error']=repr(error)
    raise
finally:
    report['finished_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat();save()
if report['status']!='passed':sys.exit(1)
print(json.dumps(dict(status=report['status'],report=str(out/'report.json'),actual_compile_phases=3,totals=report['totals'])))
