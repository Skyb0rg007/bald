#!/usr/bin/env python3
"""Zero-collection actual-replacement preflight: --out FRESH [--candidate CLI]."""
import argparse
import ast
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import traceback

parser = argparse.ArgumentParser()
parser.add_argument('--out', required=True)
parser.add_argument('--candidate')
args = parser.parse_args()
records = Path(__file__).resolve().parent
root = Path(args.out).resolve()
assert Path('/dev/shm').resolve() in root.parents and not root.exists()
master_path = records / 'performance-plan.json'
master = json.loads(master_path.read_text())
assert master['frozen'] is False, 'No preflight/metadata mutations during counters.'
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
base_path = records / 'baseline-build-receipt.json'
base = json.loads(base_path.read_text())
assert base['baseline_ready'] and base['baseline_source'] == '994a7c0c317fd0544a233468e21514c27c2b27c8'
plan_path = records / 'incremental-performance-plan.json'
plan = json.loads(plan_path.read_text())
assert plan['baseline_source'] == base['baseline_source'] and plan['baseline_sha256'] == base['baseline_binary_sha256']
spec = importlib.util.spec_from_file_location('incremental_fixture', records / 'incremental-fixture.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
bins = {'baseline': Path(base['baseline_binary']).resolve()}
expected = {'baseline': base['baseline_binary_sha256']}
receipt = None
if args.candidate:
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert receipt['candidate_build_status'] == 'ready'
    bins['candidate'] = Path(args.candidate).resolve()
    expected['candidate'] = receipt['candidate_binary_sha256']
    assert bins['candidate'] == Path(receipt['candidate_binary']).resolve()
    nodes = [n for n in ast.walk(ast.parse((records / 'measure.py').read_text()))
             if isinstance(n, ast.FunctionDef) and n.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
    assert len(nodes) == 3
    namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<actual source guard>', 'exec'), namespace)
master_sha, base_sha, plan_sha = map(sha, [master_path, base_path, plan_path])

def guard():
    assert [sha(p) for p in [master_path, base_path, plan_path]] == [master_sha, base_sha, plan_sha]
    assert all(sha(binary) == expected[arm] for arm, binary in bins.items())
    fixture.check_inputs(plan)
    assert all(sha(records / name) == value for name, value in master['helper_sha256'].items())
    if receipt:
        namespace['verify_snapshot']()

guard()
root.mkdir(parents=True)
report = dict(status='running', counter_measurement=False, all_instruction_collection_disabled=True,
              baseline_source=base['baseline_source'], binary_sha256=expected, plan_sha256=plan_sha,
              source_commit=receipt['qualified_source_commit'] if receipt else None, arms=[])

def save():
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

save()
try:
    for arm, binary in bins.items():
        guard()
        directory = root / arm
        preparation = fixture.prepare(binary, directory, plan)
        trace = directory / 'replacement-no-collection.cg'
        stats = directory / 'replacement.stderr'
        command = [plan['valgrind'], '--tool=callgrind', '--trace-children=no', '--collect-atstart=no',
                   f'--callgrind-out-file={trace}', str(binary), *preparation['arguments']]
        env = fixture.environment()
        env['VALGRIND_LIB'] = plan['valgrind_lib']
        process = subprocess.run(command, cwd=directory, env=env, capture_output=True)
        (directory / 'replacement.stdout').write_bytes(process.stdout)
        stats.write_bytes(process.stderr)
        assert process.returncode == 0, (arm, process.stderr)
        events = re.search(r'^events:\s*(.+)$', trace.read_text(), re.M)
        summary = re.search(r'^summary:\s*(\d+)\s*$', trace.read_text(), re.M)
        assert events and events[1].split() == ['Ir'] and summary and int(summary[1]) == 0
        proof = fixture.verify(directory, stats, plan)
        guard()
        report['arms'].append(dict(arm=arm, binary=str(binary), binary_sha256_before_after=expected[arm],
                                   preparation=preparation, command=command, returncode=0,
                                   replacement_summary_ir=0, replacement_collection_disabled=True,
                                   replacement_trace=str(trace), replacement_trace_sha256=sha(trace),
                                   stats_sha256=sha(stats), proof=proof))
        save()
        print(arm, 'PASS: zero collected instructions, actual replacement, all1000 bodies/runtime/GNU', flush=True)
    equal = len({arm['proof']['output_sha256'] for arm in report['arms']}) == 1
    assert equal
    report.update(status='passed matched warm replacement preflight' if receipt else 'passed baseline-only matched warm replacement preflight',
                  all_both_arm_oracles_passed=bool(receipt), outputs_byte_identical=equal,
                  before_after_binary_identity_verified=True,
                  recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save()
    published = records / 'incremental-baseline-preflight.json'
    if published.exists():
        history = records / 'preflight-history'
        history.mkdir(exist_ok=True)
        old = history / (sha(published) + '-incremental.json')
        assert not old.exists() or old.read_bytes() == published.read_bytes()
        old.write_bytes(published.read_bytes())
    published.write_text(json.dumps(report, indent=2) + '\n')
except BaseException as error:
    report.update(status='blocked', error=repr(error), traceback=traceback.format_exc())
    save()
    raise
