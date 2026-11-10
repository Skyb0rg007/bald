#!/usr/bin/env python3
"""Uninstrumented baseline repeat/oracle and optional candidate byte preflight."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--out', required=True)
parser.add_argument('--candidate')
args = parser.parse_args()
records = Path(__file__).resolve().parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
plan_path = records / 'common-archive-performance-plan.json'
plan = json.loads(plan_path.read_text())
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
assert baseline['baseline_ready'] and sha(baseline['baseline_binary']) == baseline['baseline_binary_sha256'] == plan['baseline_sha256']
spec = importlib.util.spec_from_file_location('common_archive_fixture', records / 'common-archive-fixture.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
fixture.check_inputs(plan)
root = Path(args.out).resolve()
work = fixture.prepare(root, plan)
gnu = subprocess.run([str(records / 'common-archive-fixtures/gnu.out')], env=fixture.environment(), capture_output=True)
assert gnu.returncode == 0 and gnu.stdout.decode() == plan['expected_stdout']
(root / 'gnu-runtime.stdout').write_bytes(gnu.stdout)
proofs = []
trace = root / 'platform-files.trace'
for index in range(2):
    destination = root / f'baseline-{index}'
    fixture.run(baseline['baseline_binary'], work, destination, plan, trace_files=trace if index == 0 else None)
    proofs.append(fixture.verify(work, destination, plan))
assert proofs[0]['output_sha256'] == proofs[1]['output_sha256'], 'baseline GCC output is not deterministic under declared flags'
external = dict(plan['external_file_sha256'])
for line in trace.read_text().splitlines():
    if '= -1 ' in line:
        continue
    for value in re.findall(r'"([^"\n]+)"', line):
        if value.startswith(('/usr/', '/lib/', '/lib64/', '/bin/', '/sbin/', '/workspace/.bald-tools/', '/workspace/tooling/')) or value in ['/etc/ld.so.cache', '/etc/ld.so.preload']:
            path = Path(value)
            if path.is_file() and not path.is_symlink():
                external[str(path)] = sha(path)
            elif path.is_file():
                external[str(path.resolve())] = sha(path.resolve())
report = {'status': 'passed', 'scope': 'Uninstrumented45th baseline preflight; no counters or comparative performance claim.',
          'baseline_source': plan['baseline_source'], 'baseline_binary_sha256': plan['baseline_sha256'],
          'baseline_repeat_byte_equality': True, 'all_baseline_oracles_passed': True,
          'baseline_proofs': proofs, 'gnu_runtime_stdout': gnu.stdout.decode(), 'gnu_reference_sha256': sha(records / 'common-archive-fixtures/gnu.out'),
          'input_sha256': plan['fixture_sha256'], 'helper_sha256': plan['helper_sha256'],
          'external_file_sha256': external, 'platform_trace_sha256': sha(trace), 'raw_preflight_root': str(root)}
path = records / 'common-archive-baseline-preflight.json'
assert not path.exists(), 'Preserve an existing baseline preflight before requalification.'
path.write_text(json.dumps(report, indent=2) + '\n')
plan.update(external_file_sha256=external, baseline_preflight_sha256=sha(path))
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
fixture.check_inputs(plan)
print('baseline repeats, all64 values and GNU metadata passed; no counters', flush=True)
if args.candidate:
    destination = root / 'candidate'
    fixture.run(args.candidate, work, destination, plan)
    candidate = fixture.verify(work, destination, plan)
    assert candidate['output_sha256'] == proofs[0]['output_sha256'], 'candidate output differs from baseline bytes'
    (root / 'candidate-preflight.json').write_text(json.dumps({'status': 'passed', 'candidate': str(Path(args.candidate).resolve()),
        'candidate_sha256': sha(args.candidate), 'proof': candidate, 'byte_equal_to_baseline': True,
        'baseline_binary_sha256': plan['baseline_sha256']}, indent=2) + '\n')
    print('candidate all64 values, GNU metadata and baseline byte equality passed; no counters', flush=True)
