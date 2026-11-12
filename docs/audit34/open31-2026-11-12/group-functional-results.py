#!/usr/bin/env python3
"""Group already executed exact-method results; never rerun or relax a test.

The root-owned identity receipt must bind qualified_source_commit,
harness_source_commits, binary_sha256, plan_sha256, artifact_map_sha256,
runner_path and runner_sha256 to the actual completed invocation. It may also
reference build/SDK/adapter receipts. This importer verifies the raw results,
logs, argv, artifacts and before/after guard rather than inferring success from
a manually entered count. Historical harness source is recorded separately.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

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
assert isinstance(identity['harness_source_commits'], dict) and identity['harness_source_commits']
assert rows == summary['cases'], 'The completed guarded summary must contain the same raw rows.'
declared = read(records / 'functional-plan.json')
assert plan['methods'] == declared['methods'], 'Require the declared selected and preservation methods.'
assert len(plan['methods']) == len(declared['methods'])
canonical = read(records / 'canonical-harness-source-manifest.json')
assert identity['harness_source_commits'] == canonical['file_source_commit']
assert set(canonical['file_sha256']) == set(canonical['file_source_commit'])
for name, digest in canonical['file_sha256'].items():
    commit = identity['harness_source_commits'][name]
    assert re.fullmatch('[0-9a-f]{40}', commit)
    blob = subprocess.check_output(['git', 'show', commit + ':' + name], cwd='/workspace/bald')
    assert hashlib.sha256(blob).hexdigest() == digest, ('Original assertions/fixtures changed', name, commit)
expected = [(row['suite'], row['method']) for row in plan['methods']]
actual = [(row['suite'], row['method']) for row in rows]
assert len(expected) == len(set(expected)) and set(actual) == set(expected) and len(actual) == len(expected)
captured_env = summary.get('case_environment')
identity_env = identity.get('case_environment')
if captured_env is None:
    assert identity_env is None
    assert all(row.get('case_environment_override', {}) == {} for row in rows)
else:
    assert isinstance(identity_env, dict)
    env_path = Path(identity_env['path']).resolve(strict=True)
    assert Path(captured_env['path']).resolve(strict=True) == env_path
    assert sha(env_path) == identity_env['sha256'] == captured_env['sha256']
    manifest = read(env_path)
    assert manifest == identity_env['manifest'] == captured_env['manifest']
    assert manifest == read(records / 'functional-case-environment.json')
    assert captured_env['guard_verified_before_after'] is True
    assert captured_env['override_policy'] == 'prepend selected PATH only'
    assert captured_env['default_path'] == os.defpath
    assert set(manifest) <= {suite + '::' + method for suite, method in expected}
    for key, override in manifest.items():
        assert isinstance(override, dict) and set(override) == {'path_prefix'}, key
        prefixes = override['path_prefix']
        assert isinstance(prefixes, list) and prefixes and len(prefixes) == len(set(prefixes))
        assert all(isinstance(prefix, str) and Path(prefix).is_absolute() and Path(prefix).is_dir()
                   and os.pathsep not in prefix and '\0' not in prefix for prefix in prefixes)
    assert identity_env['provenance_receipts'], 'Require hashed authentic SDK provenance.'
    for reference in identity_env['provenance_receipts']:
        assert sha(reference['path']) == reference['sha256']
    for row in rows:
        override = manifest.get(row['suite'] + '::' + row['method'], {})
        assert row['case_environment_override'] == override
        expected_path = (os.pathsep.join([*override['path_prefix'], captured_env['base_path']
                         if captured_env['base_path'] is not None else os.defpath])
                         if override else captured_env['base_path'])
        assert row['effective_path'] == expected_path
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
assert len(scope['findings']) == scope['count']
assert len(selected) == scope['required_primary_method_count']
assert len(duplicates) == 0 and not selected & duplicates
required = selected | duplicates
assert len(required) == scope['required_primary_method_count'] + len(duplicates) and required <= set(actual)
preservation = set(expected) - required
declared_preservation = {(r['suite'], r['method']) for r in read(records / 'preservation-plan.json')['methods']}
assert preservation == declared_preservation
for reference in identity.get('provenance_receipts', []):
    assert sha(reference['path']) == reference['sha256']
report = dict(status='passed', profile=args.profile,
              qualified_source_commit=identity['qualified_source_commit'],
              harness_source_commits=identity['harness_source_commits'],
              harness_sources=sorted(set(identity['harness_source_commits'].values())),
              binary=str(binary), binary_sha256=sha(binary),
              binary_sha256_before_after_identical=True,
              selected_findings=[finding['id'] for finding in scope['findings']],
              selected_findings_passed=scope['count'], selected_primary_method_count=len(selected),
              selected_method_case_count=len(required), duplicate_witnesses_passed=len(duplicates),
              preservation_status='passed', preservation_passed=len(preservation),
              preservation_expected=len(preservation), no_skips=True,
              exact_method_case_count=len(rows), no_test_execution_by_importer=True,
              all_raw_logs_argv_results_and_runtime_guards_verified=True,
              canonical_original_suite_source_bytes_verified=True,
              canonical_harness_source_manifest_sha256=sha(records / 'canonical-harness-source-manifest.json'),
              case_environment_overrides_verified=True, case_environment=identity_env,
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
print(args.profile, 'PASS:', scope['count'], 'findings,', len(required), 'selected methods and', len(preservation), 'preservation methods; no tests rerun.')
