#!/usr/bin/env python3
"""Three alternating exact-byte archive/LTO diagnostics: PREPARED_FIXTURE_DIRECTORY."""
from pathlib import Path
import ast
import datetime
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys

records = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
inputs = json.loads((records / (root.name + '-input-receipt.json')).read_text())
run_output = Path(sys.argv[2]).resolve()
run_output.mkdir(parents=True, exist_ok=True)
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
assert receipt['candidate_build_status'] == 'ready'
assert inputs['head'] == receipt['qualified_source_commit']
assert inputs['production_file_sha256'] == receipt['production_file_sha256']
assert inputs['baseline_sha256'] == baseline['baseline_binary_sha256']
bins = {'baseline': Path(baseline['baseline_binary']), 'candidate': Path(receipt['candidate_binary'])}
expected = {'baseline': baseline['baseline_binary_sha256'], 'candidate': receipt['candidate_binary_sha256']}
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
lto = inputs.get('oracle') == 'lto512-export-tls-runtime'
if lto:
    from lto_oracle import validate as validate_lto
    assert sha(inputs['plugin']) == inputs['plugin_sha256']
    assert sha(records / 'lto_oracle.py') == inputs['oracle_sha256']

nodes = [n for n in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(n, ast.FunctionDef) and n.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(records / 'measure.py'), 'exec'), namespace)
def guard():
    namespace['verify_snapshot']()
    for name, digest in inputs['inputs_sha256'].items():
        assert sha(root / name) == digest, name
    for arm, binary in bins.items():
        assert sha(binary) == expected[arm], arm
    if lto:
        assert sha(inputs['plugin']) == inputs['plugin_sha256']
        assert sha(records / 'lto_oracle.py') == inputs['oracle_sha256']

guard()
env = dict(os.environ, **inputs['environment'], VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
counts = {arm: [] for arm in bins}
hashes = {arm: [] for arm in bins}
oracle_proofs = {arm: [] for arm in bins}
driver = root / 'ld'
outputs = run_output / 'outputs'
outputs.mkdir(exist_ok=True)
for pair in range(3):
    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
        driver.unlink(missing_ok=True)
        driver.symlink_to(bins[arm])
        profile = run_output / f'pair{pair}-{arm}.cg'
        assert not profile.exists(), 'Preserve previous attempts before measuring a new candidate.'
        command = ['/workspace/tooling/valgrind/usr/bin/valgrind', '--tool=callgrind', f'--callgrind-out-file={profile}', str(driver), *inputs['arguments']]
        result = subprocess.run(command, cwd=root, env=env, capture_output=True)
        (run_output / f'pair{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, (arm, result.stderr.decode(errors='replace'))
        match = re.search(r'^summary: (\d+)', profile.read_text(), re.M)
        assert match
        counts[arm].append(int(match[1]))
        image = Path(inputs['arguments'][-1])
        hashes[arm].append(sha(image))
        if lto:
            oracle_proofs[arm].append(validate_lto(image))
        shutil.copy2(image, outputs / arm)
        print(pair, arm, counts[arm][-1], flush=True)
guard()
delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
passed = delta < 1.0 and equal
report = {'status': 'diagnostic-passed' if passed else 'diagnostic-rejected',
          'purpose': inputs['purpose'], 'qualified_source_commit': receipt['qualified_source_commit'],
          'baseline_source': baseline['baseline_source'], 'shape': inputs['shape'],
          'binary_sha256': expected, 'input_receipt': inputs, 'candidate_receipt': receipt,
          'script_sha256': sha(Path(__file__)), 'instructions': counts, 'output_sha256': hashes,
          'outputs_equal': equal, 'paired_median_percent': delta, 'pairs': 3,
          'order': ['AB', 'BA', 'AB'], 'strict_instruction_budget_percent': 1.0,
          'full_source_set_and_digests_verified_at_start_and_end': True,
          'production_path_count': len(receipt['production_file_sha256']),
          'oracle_proofs': oracle_proofs,
          'instrumentation_boundary': inputs.get('instrumentation_boundary', 'Parent-process instruction controls; no elapsed-time claim.'),
          'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
(run_output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(root.name, report['status'], f'{delta:+.6f}%', 'byteequal', equal, flush=True)
raise SystemExit(0 if passed else 1)
