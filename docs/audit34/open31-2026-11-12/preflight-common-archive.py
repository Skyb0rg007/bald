#!/usr/bin/env python3
"""Uninstrumented baseline repeat/GNU oracles and optional guarded candidate proof."""
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import traceback

parser = argparse.ArgumentParser()
parser.add_argument('--out', required=True)
parser.add_argument('--candidate')
args = parser.parse_args()
records = Path(__file__).resolve().parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
master_path = records / 'performance-plan.json'
master = json.loads(master_path.read_text())
assert master['frozen'] is False, 'No preflight/metadata mutations during counters.'
plan_path = records / 'common-archive-performance-plan.json'
plan = json.loads(plan_path.read_text())
base_path = records / 'baseline-build-receipt.json'
baseline = json.loads(base_path.read_text())
assert baseline['baseline_ready'] and baseline['baseline_source'] == plan['baseline_source'] == 'e1da8ffbc22711df50b282ed4226bdfb35978d68'
assert sha(baseline['baseline_binary']) == baseline['baseline_binary_sha256'] == plan['baseline_sha256']
spec = importlib.util.spec_from_file_location('common_archive_fixture', records / 'common-archive-fixture.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
receipt = None
if args.candidate:
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert receipt['candidate_build_status'] == 'ready'
    assert Path(args.candidate).resolve() == Path(receipt['candidate_binary']).resolve()
    assert sha(args.candidate) == receipt['candidate_binary_sha256']
    nodes = [n for n in ast.walk(ast.parse((records / 'measure.py').read_text()))
             if isinstance(n, ast.FunctionDef) and n.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
    assert len(nodes) == 3
    namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<actual complete source guard>', 'exec'), namespace)
master_sha, plan_sha, base_sha = map(sha, [master_path, plan_path, base_path])

def guard():
    assert [sha(p) for p in [master_path, plan_path, base_path]] == [master_sha, plan_sha, base_sha]
    fixture.check_inputs(plan)
    assert sha(baseline['baseline_binary']) == baseline['baseline_binary_sha256']
    assert all(sha(records / name) == value for name, value in master['helper_sha256'].items())
    if receipt:
        namespace['verify_snapshot']()
        assert sha(args.candidate) == receipt['candidate_binary_sha256']

def publish(path, data):
    if path.exists():
        history = records / 'preflight-history'
        history.mkdir(exist_ok=True)
        old = history / (sha(path) + '-' + path.name)
        assert not old.exists() or old.read_bytes() == path.read_bytes()
        old.write_bytes(path.read_bytes())
    path.write_text(json.dumps(data, indent=2) + '\n')

guard()
root = Path(args.out).resolve()
assert not root.exists(), 'Preserve previous raw attempts.'
work = fixture.prepare(root, plan)
report = dict(status='running', baseline_source=baseline['baseline_source'],
              baseline_binary_sha256=baseline['baseline_binary_sha256'], raw_preflight_root=str(root))
try:
    gnu = subprocess.run([str(records / 'common-archive-fixtures/gnu.out')], env=fixture.environment(), capture_output=True)
    assert gnu.returncode == 0 and gnu.stdout.decode() == plan['expected_stdout']
    (root / 'gnu-runtime.stdout').write_bytes(gnu.stdout)
    proofs = []
    trace = root / 'platform-files.trace'
    for index in range(2):
        guard()
        destination = root / f'baseline-{index}'
        fixture.run(baseline['baseline_binary'], work, destination, plan, trace_files=trace if index == 0 else None)
        proofs.append(fixture.verify(work, destination, plan))
    assert proofs[0]['output_sha256'] == proofs[1]['output_sha256'], 'Baseline GCC output differs between identical links.'
    candidate_report = None
    if receipt:
        destination = root / 'candidate'
        fixture.run(args.candidate, work, destination, plan)
        candidate = fixture.verify(work, destination, plan)
        assert candidate['output_sha256'] == proofs[0]['output_sha256'], 'Candidate output differs from baseline bytes.'
        candidate_report = dict(status='passed', qualified_source_commit=receipt['qualified_source_commit'],
                                candidate=str(Path(args.candidate).resolve()), candidate_sha256=sha(args.candidate),
                                proof=candidate, byte_equal_to_baseline=True,
                                baseline_binary_sha256=plan['baseline_sha256'], source_guards_verified_before_after=True)
    guard()
    external = dict(plan['external_file_sha256'])
    for line in trace.read_text().splitlines():
        if '= -1 ' in line:
            continue
        for value in re.findall(r'"([^"\n]+)"', line):
            if value.startswith(('/usr/', '/lib/', '/lib64/', '/bin/', '/sbin/', '/workspace/.bald-tools/', '/workspace/tooling/')) or value in ['/etc/ld.so.cache', '/etc/ld.so.preload']:
                path = Path(value)
                if path.is_file():
                    external[str(path.resolve() if path.is_symlink() else path)] = sha(path)
    report.update(status='passed', scope='Uninstrumented45th baseline preflight; no counters or comparative performance claim.',
                  baseline_repeat_byte_equality=True, all_baseline_oracles_passed=True, baseline_proofs=proofs,
                  gnu_runtime_stdout=gnu.stdout.decode(), gnu_reference_sha256=sha(records / 'common-archive-fixtures/gnu.out'),
                  input_sha256=plan['fixture_sha256'], helper_sha256=plan['helper_sha256'],
                  external_file_sha256=external, platform_trace_sha256=sha(trace))
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    path = records / 'common-archive-baseline-preflight.json'
    publish(path, report)
    plan.update(external_file_sha256=external, baseline_preflight_sha256=sha(path))
    plan_path.write_text(json.dumps(plan, indent=2) + '\n')
    fixture.check_inputs(plan)
    if candidate_report:
        (root / 'candidate-preflight.json').write_text(json.dumps(candidate_report, indent=2) + '\n')
        publish(records / 'common-archive-candidate-preflight.json', candidate_report)
    print('baseline repeats/all64 values/GNU metadata passed; candidate proof ' + ('passed' if candidate_report else 'not requested') + '; no counters')
except BaseException as error:
    report.update(status='blocked', error=repr(error), traceback=traceback.format_exc())
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise
