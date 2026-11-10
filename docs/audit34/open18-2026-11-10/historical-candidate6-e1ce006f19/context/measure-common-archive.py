#!/usr/bin/env python3
"""Supplemental 45th COMMON/archive control, after root's final frozen gates."""
import ast
import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import statistics
import subprocess
import sys

records = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
assert not root.exists(), 'Preserve every earlier supplemental attempt.'
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
plan_path = records / 'common-archive-performance-plan.json'
plan = json.loads(plan_path.read_text())
plan_sha = sha(plan_path)
receipt_path = records / 'candidate-build-receipt.json'
receipt = json.loads(receipt_path.read_text())
baseline_path = records / 'baseline-build-receipt.json'
baseline = json.loads(baseline_path.read_text())
frozen_path = records / 'performance-plan.json'
frozen = json.loads(frozen_path.read_text())
assert frozen['frozen'] is True and receipt['candidate_build_status'] == 'ready'
assert frozen['metadata_sha256']['common-archive-performance-plan.json'] == plan_sha
assert plan['baseline_source'] == baseline['baseline_source'] == receipt['baseline_source']
assert plan['baseline_sha256'] == baseline['baseline_binary_sha256']
assert plan['pairs'] == 3 and plan['order'] == ['AB', 'BA', 'AB']
assert plan['strict_instruction_budget_percent'] == 1.0 and plan['metric'] == 'Ir' and plan['trace_children'] is False
assert sha(records / 'common-archive-baseline-preflight.json') == plan['baseline_preflight_sha256']
preflight = json.loads((records / 'common-archive-baseline-preflight.json').read_text())
assert preflight['status'] == 'passed' and preflight['baseline_binary_sha256'] == plan['baseline_sha256']
assert preflight['baseline_repeat_byte_equality'] and preflight['all_baseline_oracles_passed']
for name, expected in plan['helper_sha256'].items():
    assert frozen['helper_sha256'][name] == expected and sha(records / name) == expected
spec = importlib.util.spec_from_file_location('common_archive_fixture', records / 'common-archive-fixture.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
bins = {'baseline': Path(baseline['baseline_binary']).resolve(), 'candidate': Path(receipt['candidate_binary']).resolve()}
expected = {'baseline': baseline['baseline_binary_sha256'], 'candidate': receipt['candidate_binary_sha256']}
frozen_sha = sha(frozen_path)
receipt_sha = sha(receipt_path)
nodes = [node for node in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(node, ast.FunctionDef) and node.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(records / 'measure.py'), 'exec'), namespace)

def guard():
    assert sha(plan_path) == plan_sha and sha(frozen_path) == frozen_sha and sha(receipt_path) == receipt_sha
    namespace['verify_snapshot']()
    fixture.check_inputs(plan)
    for arm, binary in bins.items():
        assert sha(binary) == expected[arm], ('immutable CLI changed', arm)
    assert sha(plan['valgrind']) == plan['valgrind_sha256']

guard()
work = fixture.prepare(root, plan)
counts = {arm: [] for arm in bins}
hashes = {arm: [] for arm in bins}
runs = []
report = {'status': 'running', 'control': plan['name'], 'purpose': plan['purpose'], 'pair_order': plan['order'],
          'pairs': 3, 'strict_instruction_budget_percent': 1.0, 'metric': 'Ir', 'trace_children': False,
          'qualified_source_commit': receipt['qualified_source_commit'], 'baseline_source': baseline['baseline_source'],
          'binary_sha256': expected, 'common_plan_sha256': plan_sha, 'frozen43_plan_sha256': frozen_sha,
          'candidate_receipt_sha256': receipt_sha, 'helper_sha256': plan['helper_sha256'],
          'input_sha256': plan['fixture_sha256'], 'runs': runs, 'instructions': counts, 'output_sha256': hashes,
          'scope': 'Supplemental 45th control; all43 inherited workloads and supplemental44 remain separate.',
          'instrumentation_boundary': plan['instrumentation_boundary']}

def save():
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

save()
for pair, order in enumerate(plan['order']):
    for letter in order:
        arm = 'baseline' if letter == 'A' else 'candidate'
        guard()
        directory = root / f'pair{pair}-{arm}'
        counter = directory / 'instructions.cg'
        link = fixture.run(bins[arm], work, directory, plan, counter)
        text = counter.read_text()
        pid = re.search(r'^pid:\s*(\d+)\s*$', text, re.M)
        assert pid and int(pid[1]) == link['linker_parent_pid'], 'counter must belong to the wrapped CLI parent'
        events = re.search(r'^events:\s*(.+)$', text, re.M)
        assert events and events[1].split() == ['Ir'], ('unexpected counter events', events[1] if events else None)
        total = re.search(r'^summary:\s*(\d+)\s*$', text, re.M)
        assert total and int(total[1]) > 0, 'missing instruction summary'
        proof = fixture.verify(work, directory, plan)
        counts[arm].append(int(total[1]))
        hashes[arm].append(proof['output_sha256'])
        runs.append({'pair': pair, 'arm': arm, 'link_receipt': link, 'instructions': int(total[1]),
                     'raw_callgrind': str(counter), 'raw_callgrind_sha256': sha(counter),
                     'raw_callgrind_bytes': counter.stat().st_size,
                     'oracle_proof': str(directory / 'oracle-proof.json'),
                     'oracle_proof_sha256': sha(directory / 'oracle-proof.json')})
        guard()
        save()
        print(pair, arm, total[1], 'all64 values, archive extraction and GNU metadata passed', flush=True)
guard()
delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
byte_equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
passed = delta < 1.0 and byte_equal and all(len(counts[arm]) == 3 for arm in bins)
report.update(status='accepted' if passed else 'rejected', paired_median_percent=delta,
              paired_increase_percent=[(b / a - 1) * 100 for a, b in zip(counts['baseline'], counts['candidate'])],
              outputs_byte_identical=byte_equal, all_six_oracles_passed=True,
              source_guards_verified_before_after_every_arm=True, immutable_binaries_verified_before_after_every_arm=True,
              raw_traces_and_outputs_retained=True, recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
save()
print(report['status'], f'{delta:+.6f}%', 'byteequal', byte_equal, flush=True)
raise SystemExit(0 if passed else 1)
