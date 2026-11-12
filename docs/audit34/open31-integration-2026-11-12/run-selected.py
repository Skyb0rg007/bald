#!/usr/bin/env python3
"""Run all 31 selected original findings, with no skip credit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

parser = argparse.ArgumentParser()
for name in ['plan', 'artifacts', 'binary', 'out', 'profile', 'source', 'harness-source']:
    parser.add_argument('--' + name, required=True)
parser.add_argument('--baseline', action='store_true')
args = parser.parse_args()
records = Path(__file__).resolve().parent
plan = json.loads(Path(args.plan).read_text())
assert plan['count'] == len(plan['findings']) == plan['count']
assert len({f['id'] for f in plan['findings']}) == plan['count']
assert plan == json.loads((records / 'scope.json').read_text())
assert all(f['verification_kind'] == 'exact_rust_test_method' for f in plan['findings']), 'Independent variants supplement; they cannot replace canonical tests.'
artifacts = {item['suite']: item for item in json.loads(Path(args.artifacts).read_text())}
binary = Path(args.binary).resolve(strict=True)
out = Path(args.out).resolve()
assert not out.exists(), 'Use a fresh namespace; retain failed/prerequisite attempts.'
out.mkdir(parents=True)
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
before = sha(binary)
scratch = Path('/dev/shm') / ('open31-integration-functional-' + out.name)
scratch.mkdir(exist_ok=False)
environment = dict(os.environ, CARGO_BIN_EXE_bald=str(binary), RAYON_NUM_THREADS='1',
                   RUST_TEST_THREADS='1', TMPDIR=str(scratch))
environment.pop('BALD_CACHE', None)
report = dict(status='running', profile=args.profile, binary=str(binary), binary_sha256=before,
              source_commit=args.source, harness_source_commit=args.harness_source,
              mode='baseline reproduction' if args.baseline else 'candidate verification',
              selected_count=plan['count'], scratch=str(scratch), findings=[], duplicate_witnesses=[],
              scope_sha256=sha(args.plan), artifacts_sha256=sha(args.artifacts))
used_harnesses = {}

def save():
    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

def one(finding, method, index):
    identity = finding['id']
    stem = f'{index:02d}-' + hashlib.sha256((identity + '\0' + method).encode()).hexdigest()[:16]
    native = finding.get('verification_kind') == 'independent_native_fixture'
    if native:
        proof_out = out / (stem + '-native-fixture')
        command = [sys.executable, str(records / finding['verification_adapter']), '--binary', str(binary),
                   '--source', args.source, '--out', str(proof_out)]
    else:
        artifact = artifacts[finding['suite']]
        assert sha(artifact['executable']) == artifact['sha256']
        used_harnesses[artifact['executable']] = artifact['sha256']
        command = [sys.executable, str(records / 'bounded-run.py'), 'timeout', '--signal=TERM',
                   '--kill-after=10s', '600s', artifact['executable'], '--exact',
                   method, '--nocapture', '--test-threads=1']
    start = time.monotonic()
    process = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = out / (stem + '.log')
    log.write_bytes(process.stdout)
    text = process.stdout.decode(errors='replace')
    skipped = bool(re.search(r'\bskipp(?:ing|ed)\b|not run:|Task still has live adopted workers', text, re.I))
    blocked = bool(re.search(r'No space left on device|command not found|error while loading shared libraries', text, re.I))
    blocked |= bool(re.search(r'\b(?:ref|reference)(?: \([^\n)]*\))?(?::|\s)+(?:refuses|failed|lld: error|ld: error)', text))
    blocked |= 'reference PE must execute' in text or "LLD keeps the first extracted (bitcode) copy" in text
    proof = None
    if native:
        proof_path = proof_out / 'report.json'
        if proof_path.is_file():
            proof = json.loads(proof_path.read_text())
            assert proof['kind'] == 'independent_native_fixture' and proof['finding'] == identity
            assert proof['binary'] == str(binary) and proof['binary_sha256'] == before
            assert proof['source_commit'] == args.source
        blocked |= proof is None or proof['status'] == 'blocked'
        passed = (process.returncode == 0 and proof is not None and proof['status'] == 'passed'
                  and proof['reference_all_modes_passed'] and proof['candidate_all_modes_passed']
                  and proof['fixture_bytes_unchanged'] and proof['binary_sha256_before_after_identical']
                  and proof['no_skips'] and not skipped and not blocked)
        reproduced = (process.returncode == 101 and proof is not None and proof['status'] == 'reproduced'
                      and proof['reference_all_modes_passed'] and not proof['candidate_all_modes_passed']
                      and proof['fixture_bytes_unchanged'] and proof['binary_sha256_before_after_identical']
                      and proof['no_skips'] and not skipped and not blocked)
    else:
        passed = process.returncode == 0 and 'running 1 test' in text and '1 passed; 0 failed' in text and not skipped and not blocked
        reproduced = process.returncode == 101 and 'running 1 test' in text and '0 passed; 1 failed' in text and not skipped and not blocked
    row = dict(id=identity, suite=finding['suite'], method=method,
               verification_kind='independent_native_fixture' if native else 'exact_rust_test_method',
               command=command, returncode=process.returncode, passed=passed, reproduced=reproduced,
               skipped=skipped, prerequisite_blocked=blocked, elapsed_seconds=time.monotonic()-start,
               log=str(log), log_sha256=sha(log))
    if native and proof is not None:
        row.update(native_report=str(proof_path), native_report_sha256=sha(proof_path))
    elif not native:
        row['harness_sha256'] = artifacts[finding['suite']]['sha256']
    print(identity, method, 'PASS' if passed else 'REPRODUCED' if reproduced else 'BLOCKED/FAILED', flush=True)
    return row

save()
index = 0
for finding in plan['findings']:
    methods = finding['methods']
    assert methods and len(methods) == len(set(methods))
    cases = []
    for method in methods:
        index += 1
        cases.append(one(finding, method, index))
    report['findings'].append(dict(id=finding['id'], methods=cases,
                                  passed=all(row['passed'] for row in cases),
                                  reproduced=any(row['reproduced'] for row in cases)
                                  and all(row['passed'] or row['reproduced'] for row in cases)))
    save()
for duplicate in plan['duplicate_witnesses']:
    index += 1
    finding = dict(id='duplicate:' + duplicate['suite'] + '::' + duplicate['method'], **duplicate)
    row = one(finding, duplicate['method'], index)
    row['duplicate_of'] = duplicate['duplicate_of']
    report['duplicate_witnesses'].append(row)
    save()
all_cases = [row for finding in report['findings'] for row in finding['methods']] + report['duplicate_witnesses']
assert len(all_cases) == plan['required_primary_method_count'] + len(plan['duplicate_witnesses']) == plan['count']
assert all(sha(path) == expected for path, expected in used_harnesses.items())
report.update(binary_sha256_before_after_identical=before == sha(binary),
              no_skips=all(not row['skipped'] for row in all_cases),
              no_blocked_prerequisites=all(not row['prerequisite_blocked'] for row in all_cases),
              selected_findings_passed=sum(row['passed'] for row in report['findings']),
              selected_findings_reproduced=sum(row['reproduced'] for row in report['findings']),
              selected_findings=[row['id'] for row in report['findings']],
              method_case_count=len(all_cases), rust_method_case_count=sum(row['verification_kind'] == 'exact_rust_test_method' for row in all_cases),
              native_fixture_case_count=sum(row['verification_kind'] == 'independent_native_fixture' for row in all_cases),
              used_harnesses=used_harnesses)
wanted = 'reproduced' if args.baseline else 'passed'
okay = (sum(row['passed'] or row['reproduced'] for row in report['findings']) == plan['count'] if args.baseline
        else report['selected_findings_passed'] == plan['count'])
okay &= all(row[wanted] for row in report['duplicate_witnesses'])
report['status'] = 'passed' if okay and report['no_skips'] and report['no_blocked_prerequisites'] and report['binary_sha256_before_after_identical'] else 'failed'
save()
raise SystemExit(0 if report['status'] == 'passed' else 1)
