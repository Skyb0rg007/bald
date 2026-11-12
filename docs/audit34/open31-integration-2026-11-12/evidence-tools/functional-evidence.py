#!/usr/bin/env python3
"""Import completed173-method evidence only; never run tests, builds or counters.

candidate: prepare a checked identity and exact grouping invocation.
baseline: strictly collate31 confirmed product failures and142 passes.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex

BASE = '994a7c0c317fd0544a233468e21514c27c2b27c8'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('mode', choices=['baseline', 'candidate'])
for name in ['summary', 'artifacts', 'build-receipt', 'out']:
    parser.add_argument('--' + name, type=Path, required=True)
parser.add_argument('--records', type=Path, default=Path('/workspace/bald/docs/audit34/open31-integration-2026-11-12'))
parser.add_argument('--results', type=Path)
parser.add_argument('--plan', type=Path)
parser.add_argument('--runner', type=Path)
parser.add_argument('--harness-receipt', type=Path)
parser.add_argument('--source')
parser.add_argument('--profile', choices=['debug', 'optimized'])
parser.add_argument('--group-out', type=Path)
parser.add_argument('--selection', type=Path, default=Path('/tmp/current-open-bugs-5fa9ca992b.json'))
parser.add_argument('--provenance', type=Path, action='append', default=[])
args = parser.parse_args()
read = lambda p: json.loads(Path(p).read_text())
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
ref = lambda p: dict(path=str(Path(p).resolve(strict=True)), sha256=sha(p))
records = args.records.resolve(strict=True)
summary_path = args.summary.resolve(strict=True)
results_path = (args.results or summary_path.with_name('results.json')).resolve(strict=True)
plan_path = (args.plan or records / 'functional-plan.json').resolve(strict=True)
runner = (args.runner or records / 'run-packet.py').resolve(strict=True)
harness_receipt_path = (args.harness_receipt or args.artifacts.parent / 'receipt.json').resolve(strict=True)
assert not args.out.exists(), 'Retain every prior identity/collation attempt.'
summary, rows, plan, artifacts, build = map(read, [summary_path, results_path, plan_path, args.artifacts, args.build_receipt])
scope = read(records / 'scope.json')
canonical = read(records / 'canonical-harness-source-manifest.json')
harness = read(harness_receipt_path)
assert plan['methods'] == read(records / 'functional-plan.json')['methods']
expected = {(r['suite'], r['method']) for r in plan['methods']}
selected = {(f['suite'], m) for f in scope['findings'] for m in f['methods']}
preservation = {(r['suite'], r['method']) for r in read(records / 'preservation-plan.json')['methods']}
assert len(plan['methods']) == len(expected) == 173
assert len(selected) == scope['count'] == 31 and len(preservation) == 142
assert not selected & preservation and selected | preservation == expected
assert len(rows) == 173 and {(r['suite'], r['method']) for r in rows} == expected
assert rows == summary['cases'] and summary['binary_and_artifact_guards'] is True
binary = Path(summary['binary']).resolve(strict=True)
assert sha(binary) == summary['binary_sha256']
source = build.get('qualified_source_commit', build.get('source', build.get('baseline_source')))
assert re.fullmatch('[0-9a-f]{40}', source)
if args.source:
    assert args.source == source
if args.mode == 'candidate':
    assert source == '28d38d8f293f5acab434b02239ec381c2983bab4'
build_binary = build.get('candidate_binary', build.get('binary', build.get('baseline_binary')))
build_digest = build.get('candidate_binary_sha256', build.get('binary_sha256', build.get('baseline_binary_sha256')))
assert Path(build_binary).resolve(strict=True) == binary and build_digest == summary['binary_sha256']
if 'candidate_build_status' in build:
    assert build['candidate_build_status'] == 'ready'
if 'baseline_ready' in build:
    assert build['baseline_ready'] is True
exes = {r['suite']: Path(r['executable']).resolve(strict=True) for r in artifacts}
assert len(exes) == len(artifacts) == 52
assert set(canonical['file_sha256']) == set(canonical['file_source_commit'])
assert len(canonical['file_sha256']) == 52
summary_artifacts = {r['suite']: r for r in summary['artifacts']}
assert set(summary_artifacts) == set(exes)
for artifact in artifacts:
    suite = artifact['suite']
    name = 'crates/bald/tests/' + suite + '.rs'
    assert Path(summary_artifacts[suite]['path']).resolve(strict=True) == exes[suite]
    assert sha(exes[suite]) == artifact['sha256'] == summary_artifacts[suite]['sha256']
    if 'original_source' in artifact:
        assert artifact['original_source'] == canonical['file_source_commit'][name]
assert harness['count'] == 173 and harness['suites'] == 52
assert harness['producer_suite_bytes_restored'] is True
adapters = {r['path']: r for r in harness['adapters']}
assert set(adapters) == set(canonical['file_sha256'])
for name, digest in canonical['file_sha256'].items():
    adapter = adapters[name]
    assert adapter['original_source'] == canonical['file_source_commit'][name]
    assert adapter['original_sha256'] == digest
    assert sha(harness_receipt_path.parent / 'frozen-originals' / Path(name).name) == digest
    assert sha(harness_receipt_path.parent / 'compiled-sources' / Path(name).name) == adapter['compiled_sha256']
case_env = summary.get('case_environment')
assert isinstance(case_env, dict) and case_env['guard_verified_before_after'] is True
assert case_env['override_policy'] == 'prepend selected PATH only' and case_env['default_path'] == os.defpath
assert sha(case_env['path']) == case_env['sha256']
assert read(case_env['path']) == case_env['manifest'] == read(records / 'functional-case-environment.json')
provenance = [args.build_receipt, harness_receipt_path,
    Path('/dev/shm/open35-reference-sdk/sdk-receipt.json'), Path('/tmp/open31-global-tools-restoration.json'),
    *args.provenance]
provenance_refs = [ref(p) for p in dict.fromkeys(provenance)]
blocked = re.compile(r'\bskipp(?:ing|ed)\b|^skip:|No space left on device|command not found|No such file or directory|Permission denied|cannot execute|error while loading shared libraries|failed to (?:spawn|execute)|Task still has live adopted workers', re.I | re.M)
reference_failed = re.compile(r'\b(?:ref|reference)(?: \([^\n)]*\))?(?::|\s)+(?:refuses|failed|lld: error|ld: error)', re.I)
for row in rows:
    suite, method = row['suite'], row['method']
    assert row['command'] == [str(exes[suite]), method, '--exact', '--show-output', '--test-threads=1']
    assert not row['explicit_skip_notices'] and sha(row['log']) == row['log_sha256']
    text = Path(row['log']).read_text()
    assert not blocked.search(text) and not reference_failed.search(text), ('Tool/skip/reference block', suite, method)
    override = case_env['manifest'].get(suite + '::' + method, {})
    assert row['case_environment_override'] == override
    expected_path = os.pathsep.join([*override['path_prefix'], case_env['base_path'] if case_env['base_path'] is not None else os.defpath]) if override else case_env['base_path']
    assert row['effective_path'] == expected_path

inputs = {name:ref(path) for name,path in [('summary',summary_path),('results',results_path),('plan',plan_path),('artifacts',args.artifacts),('runner',runner),('build_receipt',args.build_receipt),('harness_receipt',harness_receipt_path)]}
if args.mode == 'candidate':
    assert args.profile and args.group_out and not args.group_out.exists()
    assert build.get('profile') in ({'dev','debug'} if args.profile == 'debug' else {'ci-test','release','optimized'})
    for row in rows:
        text = Path(row['log']).read_text()
        assert row['status'] == 'passed' and row['rc'] == 0
        assert re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored', text) == [('ok','1','0','0')]
    identity = dict(qualified_source_commit=source, harness_source_commits=canonical['file_source_commit'],
        binary_sha256=summary['binary_sha256'], plan_sha256=sha(plan_path), artifact_map_sha256=sha(args.artifacts),
        runner_path=str(runner), runner_sha256=sha(runner),
        case_environment={**case_env, 'provenance_receipts':provenance_refs},
        provenance_receipts=provenance_refs, completed_invocation_inputs=inputs,
        profile=args.profile, status='checked identity; grouping still required',
        recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    command = ['python3',str(records/'group-functional-results.py'),'--summary',str(summary_path),'--results',str(results_path),'--plan',str(plan_path),'--artifacts',str(args.artifacts.resolve()),'--identity',str(args.out.resolve()),'--out',str(args.group_out.resolve()),'--profile',args.profile]
    command_path = args.out.with_name(args.out.name + '.group-command.json')
    assert not command_path.exists()
    args.out.write_text(json.dumps(identity,indent=2)+'\n')
    command_path.write_text(json.dumps(dict(argv=command, shell=shlex.join(command), status='prepared only; importer not invoked'),indent=2)+'\n')
    print(shlex.join(command))
else:
    assert source == BASE
    inventory = read(args.selection)
    confirmed = {(f['suite'],f['method']):f for f in inventory['findings']}
    assert set(confirmed) == selected
    selected_rows = []
    passed_rows = []
    for row in rows:
        key = row['suite'],row['method']
        text = Path(row['log']).read_text()
        summaries = re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored', text)
        if key in selected:
            assert row['status'] == 'failed' and row['rc'] == 101
            assert summaries == [('FAILED','0','1','0')]
            locations = [p for p in re.findall(r'panicked at ([^\s:]+:\d+:\d+)',confirmed[key]['failure_excerpt']) if p.startswith('crates/bald/tests/')]
            assert locations and all('panicked at ' + p in text for p in locations), ('Not the confirmed product assertion',key)
            selected_rows.append(dict(row, finding_id=confirmed[key]['id'], confirmed_product_assertion_locations=locations,
                failure_excerpt=text[-10000:]))
        else:
            assert row['status'] == 'passed' and row['rc'] == 0 and summaries == [('ok','1','0','0')]
            passed_rows.append(row)
    assert len(selected_rows) == 31 and len(passed_rows) == 142
    report = dict(status='confirmed independent994 integration baseline:31 product failures and142 preservation passes',
        baseline_source=BASE, binary=str(binary), binary_sha256=sha(binary), selected_product_failures=31,
        preservation_passed=142, total_exact_methods=173, canonical_original_suites=52,
        no_skips=True, no_tool_or_reference_blocks=True, binary_and_artifact_guards_verified=True,
        authentic_logs_retained_in_place=True, selected_findings=selected_rows, preservation_methods=passed_rows,
        canonical_harness_source_manifest=ref(records/'canonical-harness-source-manifest.json'),
        selection_evidence=ref(args.selection), inputs=inputs, provenance_receipts=provenance_refs,
        case_environment=case_env, recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        boundary='Collation of actual completed guarded runs only; no tests rerun and no old successes substituted.')
    args.out.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['status','selected_product_failures','preservation_passed','total_exact_methods']}))
