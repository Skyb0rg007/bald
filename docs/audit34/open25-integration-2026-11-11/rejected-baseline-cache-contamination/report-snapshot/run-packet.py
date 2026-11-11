import argparse
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import time

ap = argparse.ArgumentParser()
for name in ['binary', 'map', 'out']:
    ap.add_argument('--' + name, required=True)
for name in ['ids', 'plan', 'case-env']:
    ap.add_argument('--' + name)
args = ap.parse_args()
sha = lambda p: hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
binary = pathlib.Path(args.binary).resolve()
binary_sha = sha(binary)
mapping = json.load(open(args.map))
exes = {r['suite']: pathlib.Path(r['executable']) for r in mapping}
exe_sha = {s: sha(p) for s, p in exes.items()}
plan = json.loads(pathlib.Path(args.plan).read_text() if args.plan else pathlib.Path(__file__).with_name('scope.json').read_text())
plan = plan if 'findings' in plan else {'findings': [dict(id=r['suite'] + '-' + r['method'], suite=r['suite'], methods=[r['method']]) for r in plan['methods']]}
allowed_cases = {finding['suite'] + '::' + method for finding in plan['findings'] for method in finding['methods']}
case_env_path = pathlib.Path(args.case_env).resolve(strict=True) if args.case_env else None
case_env_sha = sha(case_env_path) if case_env_path else None
case_env = json.loads(case_env_path.read_text()) if case_env_path else {}
assert isinstance(case_env, dict) and set(case_env) <= allowed_cases
for key, override in case_env.items():
    assert isinstance(override, dict) and set(override) == {'path_prefix'}, key
    prefixes = override['path_prefix']
    assert isinstance(prefixes, list) and prefixes and len(prefixes) == len(set(prefixes)), key
    assert all(isinstance(prefix, str) and pathlib.Path(prefix).is_absolute() and pathlib.Path(prefix).is_dir()
               and os.pathsep not in prefix and '\0' not in prefix for prefix in prefixes), key

def guard_case_env():
    if case_env_path:
        assert sha(case_env_path) == case_env_sha

guard_case_env()
out = pathlib.Path(args.out)
out.mkdir(exist_ok=False)
ids = set(args.ids.split(',')) if args.ids else None
env = dict(os.environ, CARGO_BIN_EXE_bald=str(binary))
rows = []
for finding in plan['findings']:
    if ids and finding['id'] not in ids:
        continue
    for method in finding['methods']:
        guard_case_env()
        key = finding['suite'] + '::' + method
        override = case_env.get(key, {})
        case_environment = dict(env)
        if override:
            case_environment['PATH'] = os.pathsep.join([*override['path_prefix'], env.get('PATH', os.defpath)])
        assert {name for name in set(env) | set(case_environment) if env.get(name) != case_environment.get(name)} <= ({'PATH'} if override else set())
        cmd = [str(exes[finding['suite']]), method, '--exact', '--show-output', '--test-threads=1']
        start = time.monotonic()
        p = subprocess.Popen(cmd, env=case_environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            data, _ = p.communicate(timeout=600)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            data, _ = p.communicate()
            rc = -999
        guard_case_env()
        text = data.decode(errors='replace')
        log = out / (finding['id'] + '-' + method + '.log')
        log.write_text(text)
        skips = [line for line in text.splitlines() if re.search(r'\bskipping\b|^skip:', line, re.I)]
        summary = re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored', text)
        status = 'failed' if rc != 0 else 'blocked-skip' if skips else 'passed' if summary == [('ok', '1', '0', '0')] else 'invalid-count'
        row = dict(id=finding['id'], suite=finding['suite'], method=method, status=status, rc=rc,
                   elapsed_seconds=time.monotonic() - start, command=cmd, log=str(log), log_sha256=sha(log),
                   explicit_skip_notices=skips, case_environment_override=override,
                   effective_path=case_environment.get('PATH'))
        rows.append(row)
        (out / 'results.json').write_text(json.dumps(rows, indent=2) + '\n')
        print(finding['id'], method, status, flush=True)
assert sha(binary) == binary_sha and all(sha(exes[s]) == digest for s, digest in exe_sha.items())
guard_case_env()
case_environment_receipt = (dict(path=str(case_env_path), sha256=case_env_sha, manifest=case_env,
                                 base_path=env.get('PATH'), default_path=os.defpath,
                                 guard_verified_before_after=True, override_policy='prepend selected PATH only')
                            if case_env_path else None)
(out / 'summary.json').write_text(json.dumps(dict(binary=str(binary), binary_sha256=binary_sha,
    artifacts=[dict(suite=s, path=str(exes[s]), sha256=digest) for s, digest in exe_sha.items()],
    cases=rows, binary_and_artifact_guards=True, case_environment=case_environment_receipt), indent=2) + '\n')
