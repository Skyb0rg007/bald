#!/usr/bin/env python3
"""Group already executed exact-method results; never rerun or relax a test.

The root-owned identity receipt must bind qualified_source_commit,
harness_source_commit, binary_sha256, plan_sha256, artifact_map_sha256,
runner_path and runner_sha256 to the actual completed invocation. It may also
reference build/SDK/adapter receipts. This importer verifies the raw results,
logs, argv, artifacts and before/after guard rather than inferring success from
a manually entered count. Historical harness source is recorded separately.
"""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re

parser = argparse.ArgumentParser()
for name in ['summary', 'results', 'plan', 'artifacts', 'identity', 'out']:
    parser.add_argument('--' + name, required=True)
parser.add_argument('--profile', choices=['debug', 'optimized'], required=True)
args = parser.parse_args()
records = Path(__file__).resolve().parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
read = lambda p: json.loads(Path(p).read_text())
scope = read(records / 'scope.json')
summary, rows, plan, artifacts, identity = map(read, [args.summary, args.results, args.plan, args.artifacts, args.identity])
assert summary['binary_and_artifact_guards'] is True
binary = Path(summary['binary']).resolve()
assert sha(binary) == summary['binary_sha256'] == identity['binary_sha256']
assert sha(args.plan) == identity['plan_sha256']
assert sha(args.artifacts) == identity['artifact_map_sha256']
assert sha(identity['runner_path']) == identity['runner_sha256']
assert re.fullmatch('[0-9a-f]{40}', identity['qualified_source_commit'])
assert re.fullmatch('[0-9a-f]{40}', identity['harness_source_commit'])
assert rows == summary['cases'], 'The completed guarded summary must contain the same raw rows.'
expected = [(row['suite'], row['method']) for row in plan['methods']]
actual = [(row['suite'], row['method']) for row in rows]
assert len(expected) == len(set(expected)) and set(actual) == set(expected) and len(actual) == len(expected)
exes = {row['suite']: Path(row['executable']).resolve() for row in artifacts}
assert len(exes) == len(artifacts)
summary_artifacts = {row['suite']: row for row in summary['artifacts']}
for row in artifacts:
    captured = summary_artifacts[row['suite']]
    assert Path(captured['path']).resolve() == exes[row['suite']]
    assert sha(exes[row['suite']]) == row['sha256'] == captured['sha256']
for row in rows:
    assert row['status'] == 'passed' and row['rc'] == 0
    assert not row['explicit_skip_notices']
    assert sha(row['log']) == row['log_sha256']
    text = Path(row['log']).read_text()
    assert not re.search(r'\bskipping\b|^skip:', text, re.I | re.M)
    assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored', text) == [('ok', '1', '0', '0')]
    assert row['command'] == [str(exes[row['suite']]), row['method'], '--exact', '--show-output', '--test-threads=1']
    assert not re.search(r'No space left on device|error while loading shared libraries|command not found', text, re.I)
selected = {(finding['suite'], method) for finding in scope['findings'] for method in finding['methods']}
duplicates = {(row['suite'], row['method']) for row in scope['duplicate_witnesses']}
assert len(scope['findings']) == scope['count'] == 46
assert len(selected) == scope['required_primary_method_count'] == 47
assert len(duplicates) == 2 and not selected & duplicates
required = selected | duplicates
assert len(required) == 49 and required <= set(actual)
preservation = set(expected) - required
assert preservation, 'Positive preservation must be declared in the exact completed plan.'
for reference in identity.get('provenance_receipts', []):
    assert sha(reference['path']) == reference['sha256']
report = dict(status='passed', profile=args.profile,
              qualified_source_commit=identity['qualified_source_commit'],
              harness_source_commit=identity['harness_source_commit'],
              binary=str(binary), binary_sha256=sha(binary),
              binary_sha256_before_after_identical=True,
              selected_findings=[finding['id'] for finding in scope['findings']],
              selected_findings_passed=46, selected_primary_method_count=47,
              selected_method_case_count=49, duplicate_witnesses_passed=2,
              preservation_status='passed', preservation_passed=len(preservation),
              preservation_expected=len(preservation), no_skips=True,
              exact_method_case_count=len(rows), no_test_execution_by_importer=True,
              all_raw_logs_argv_results_and_runtime_guards_verified=True,
              inputs={name: dict(path=str(Path(getattr(args, name)).resolve()), sha256=sha(getattr(args, name)))
                      for name in ['summary', 'results', 'plan', 'artifacts', 'identity']},
              selected_groups=[dict(id=finding['id'], methods=finding['methods'], status='passed')
                               for finding in scope['findings']],
              preservation_methods=[dict(suite=suite, method=method) for suite, method in sorted(preservation)],
              identity_receipt=identity,
              boundary='The root identity receipt supplies build and historical harness provenance. All run/log/argv/hash/guard claims are checked here; this importer does not claim harnesses were rebuilt at the qualified production source.',
              recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
out = Path(args.out)
assert not out.exists(), 'Preserve the existing grouped gate.'
out.write_text(json.dumps(report, indent=2) + '\n')
print(args.profile, 'PASS:', 46, 'findings,', 49, 'selected methods and', len(preservation), 'preservation methods; no tests rerun.')
