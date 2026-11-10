#!/usr/bin/env python3
"""Supplemental safe new-definition control: OUTDIR, after functional/source freeze."""
import ast
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import traceback

records = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
assert Path('/dev/shm').resolve() in root.parents, 'Use executable tmpfs so the intended re-placement path is exercised.'
assert not root.exists(), 'Retain all previous supplemental measurement attempts.'
root.mkdir(parents=True)

def record_unhandled_failure(kind, error, tb):
    # Initial source/fixture/plan assertions can fail before the run report is
    # built. Leave a terminal record in this fresh namespace in that case too.
    terminal = globals().get('report', {'control': 'elf-safe-new-definition-replace-1000', 'runs': []})
    if terminal.get('status') not in {'blocked', 'rejected'}:
        terminal.update(status='blocked', paired_median_percent=None,
                        failure={'kind': kind.__name__, 'message': str(error),
                                 'traceback': ''.join(traceback.format_exception(kind, error, tb))},
                        raw_traces_and_outputs_retained=True,
                        recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    (root / 'report.json').write_text(json.dumps(terminal, indent=2) + '\n')
    sys.__excepthook__(kind, error, tb)

sys.excepthook = record_unhandled_failure
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
plan_path = records / 'incremental-performance-plan.json'
plan = json.loads(plan_path.read_text())
plan_sha = sha(plan_path)
receipt_path = records / 'candidate-build-receipt.json'
receipt = json.loads(receipt_path.read_text())
baseline_path = records / 'baseline-build-receipt.json'
baseline = json.loads(baseline_path.read_text())
frozen_path = records / 'performance-plan.json'
frozen = json.loads(frozen_path.read_text())
assert frozen['frozen'] is True and receipt['candidate_build_status'] == 'ready'
assert frozen['metadata_sha256']['incremental-performance-plan.json'] == plan_sha
assert plan['baseline_source'] == baseline['baseline_source'] == receipt['baseline_source']
assert plan['baseline_sha256'] == baseline['baseline_binary_sha256']
assert plan['pairs'] == 3 and plan['order'] == ['AB', 'BA', 'AB'] and plan['strict_instruction_budget_percent'] == 1.0
assert plan['metric'] == 'Ir' and plan['trace_children'] is False
for name, expected in plan['helper_sha256'].items():
    assert frozen['helper_sha256'][name] == expected and sha(records / name) == expected
spec = importlib.util.spec_from_file_location('incremental_fixture', records / 'incremental-fixture.py')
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
    for name, value in plan['helper_sha256'].items():
        assert sha(records / name) == value, ('supplemental helper changed', name)
    for arm, binary in bins.items():
        assert sha(binary) == expected[arm], ('immutable CLI changed', arm)
    assert sha(plan['valgrind']) == plan['valgrind_sha256']

guard()
env = fixture.environment()
env['VALGRIND_LIB'] = plan['valgrind_lib']
counts = {arm: [] for arm in bins}
hashes = {arm: [] for arm in bins}
proofs = {arm: [] for arm in bins}
runs = []
report = {'status': 'running', 'control': plan['name'], 'purpose': plan['purpose'], 'pair_order': plan['order'],
          'pairs': 3, 'strict_instruction_budget_percent': 1.0, 'metric': 'Ir', 'trace_children': False,
          'qualified_source_commit': receipt['qualified_source_commit'], 'baseline_source': baseline['baseline_source'],
          'binary_sha256': expected, 'incremental_plan_sha256': plan_sha, 'frozen43_plan_sha256': frozen_sha,
          'candidate_receipt_sha256': receipt_sha, 'helper_sha256': plan['helper_sha256'],
          'input_sha256': plan['fixture_sha256'], 'runs': runs, 'instructions': counts, 'output_sha256': hashes,
          'scope': 'Supplemental 44th control; the inherited43 workloads and their acceptance remain separate.'}

def save():
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

save()
try:
    for pair, order in enumerate(plan['order']):
        for letter in order:
            arm = 'baseline' if letter == 'A' else 'candidate'
            guard()
            directory = root / f'pair{pair}-{arm}'
            report['current_arm'] = {'pair': pair, 'arm': arm, 'stage': 'preparing'}
            save()
            preparation = fixture.prepare(bins[arm], directory, plan)
            guard()
            instrument = directory / 'instructions.cg'
            stats = directory / 'link.stderr'
            command = [plan['valgrind'], '--tool=callgrind', '--trace-children=no',
                       f'--callgrind-out-file={instrument}', str(bins[arm]), *preparation['arguments']]
            result = subprocess.run(command, cwd=directory, env=env, capture_output=True)
            (directory / 'link.stdout').write_bytes(result.stdout)
            stats.write_bytes(result.stderr)
            row = {'pair': pair, 'arm': arm, 'command': command, 'cwd': str(directory),
                   'returncode': result.returncode, 'preparation': preparation,
                   'raw_callgrind': str(instrument), 'raw_stdout': str(directory / 'link.stdout'), 'raw_stderr': str(stats)}
            runs.append(row)
            save()
            assert result.returncode == 0, row
            text = instrument.read_text()
            events = re.search(r'^events:\s*(.+)$', text, re.M)
            assert events and events[1].split() == ['Ir'], ('unexpected counter events', events[1] if events else None)
            total = re.search(r'^summary:\s*(\d+)\s*$', text, re.M)
            assert total and int(total[1]) > 0, 'missing instruction summary'
            row['observed_ir_before_oracle_acceptance'] = int(total[1])
            report['current_arm']['stage'] = 'verifying'
            save()
            proof = fixture.verify(directory, stats, plan)
            counts[arm].append(int(total[1]))
            hashes[arm].append(proof['output_sha256'])
            proofs[arm].append(proof)
            row.update(instructions=int(total[1]), raw_callgrind_sha256=sha(instrument),
                       raw_callgrind_bytes=instrument.stat().st_size,
                       oracle_proof=str(directory / 'oracle-proof.json'), oracle_proof_sha256=sha(directory / 'oracle-proof.json'))
            guard()
            save()
            print(pair, arm, total[1], 'replace-link and all independent oracles passed', flush=True)
    guard()
    delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
    byte_equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    passed = delta < 1.0 and byte_equal and all(len(proofs[arm]) == 3 for arm in bins)
    report.update(status='accepted' if passed else 'rejected', paired_median_percent=delta,
                  paired_increase_percent=[(b / a - 1) * 100 for a, b in zip(counts['baseline'], counts['candidate'])],
                  outputs_byte_identical=byte_equal, all_six_oracles_passed=True,
                  source_guards_verified_before_after_every_arm=True, immutable_binaries_verified_before_after_every_arm=True,
                  raw_traces_and_outputs_retained=True, recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save()
    print(report['status'], f'{delta:+.6f}%', 'byteequal', byte_equal, flush=True)
    if not passed:
        raise RuntimeError('The completed supplemental control exceeded its budget or differed in output bytes.')
except BaseException as error:
    # Partial or wrong-path instruction totals are raw diagnostics, never a
    # candidate comparison or an accepted performance sample.
    if report['status'] != 'rejected':
        report['status'] = 'blocked'
        report['paired_median_percent'] = None
    report['failure'] = {'kind': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
    report['raw_traces_and_outputs_retained'] = True
    report['recorded_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    save()
    raise
