#!/usr/bin/env python3
"""Strict1%/three-pair Loong1024 GOT controls with predeclared exact address/data oracles."""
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
from loong_got_oracle import check

records = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
inputs = json.loads((root / 'open53-receipt.json').read_text())
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
assert receipt['candidate_build_status'] == 'ready'
assert inputs['head'] == receipt['qualified_source_commit'] and inputs['production_file_sha256'] == receipt['production_file_sha256']
bins = {'baseline': Path(inputs['baseline']), 'candidate': Path(receipt['candidate_binary'])}
expected = {'baseline': inputs['baseline_sha256'], 'candidate': receipt['candidate_binary_sha256']}
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
nodes = [n for n in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(n, ast.FunctionDef) and n.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(records / 'measure.py'), 'exec'), namespace)
def guard():
    namespace['verify_snapshot']()
    assert sha(records / 'loong_got_oracle.py') == inputs['oracle_sha256']
    for arm, binary in bins.items():
        assert sha(binary) == expected[arm]
    for case in inputs['cases']:
        assert sha(case['input']) == case['input_sha256']
        assert sha(root / (case['shape'] + '.s')) == case['source_sha256']
        assert sha(case['baseline_output']) == case['baseline_output_sha256']
        assert sha(case['reference_output']) == case['reference_output_sha256']

guard()
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC', VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
driver = root / 'ld.lld'
outputs = root / 'measured-images'
outputs.mkdir(exist_ok=True)
results = {}
for case in inputs['cases']:
    name = case['shape']
    counts = {arm: [] for arm in bins}
    hashes = {arm: [] for arm in bins}
    oracles = {arm: [] for arm in bins}
    for pair in range(3):
        for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
            driver.unlink(missing_ok=True)
            driver.symlink_to(bins[arm])
            profile = root / f'{name}-pair{pair}-{arm}.cg'
            assert not profile.exists(), 'Preserve previous attempts before rerunning.'
            command = ['/workspace/tooling/valgrind/usr/bin/valgrind', '--tool=callgrind', f'--callgrind-out-file={profile}', str(driver), *case['argv']]
            process = subprocess.run(command, cwd=root, env=env, capture_output=True)
            (root / f'{name}-pair{pair}-{arm}.log').write_bytes(process.stdout + process.stderr)
            assert process.returncode == 0, process.stderr.decode(errors='replace')
            match = re.search(r'^summary: (\d+)', profile.read_text(), re.M)
            assert match
            counts[arm].append(int(match[1]))
            image = root / case['argv'][-1]
            hashes[arm].append(sha(image))
            oracle = check(image)
            assert oracle['got_size'] == case['required_' + arm + '_got_size']
            assert oracle['pairs'] == case['required_addi_pairs'] == case['required_exact_named_address_targets']
            assert oracle['target_payloads_exact'] and oracle['targets_exact']
            oracles[arm].append(oracle)
            shutil.copy2(image, outputs / (name + '-' + arm))
            print(name, pair, arm, counts[arm][-1], flush=True)
    delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
    equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    oracle_correct = all(proof['targets_exact'] and proof['target_payloads_exact']
                         and proof['pairs'] == 1024
                         and proof['got_size'] == case['required_' + arm + '_got_size']
                         for arm in bins for proof in oracles[arm])
    correctness = oracle_correct and (equal if case['strict_candidate_baseline_bytes'] else
                                     not equal and case['required_baseline_got_size'] == 0
                                     and case['required_candidate_got_size'] == case['required_reference_got_size'] == 8192)
    results[name] = {'instructions': counts, 'output_sha256': hashes, 'outputs_equal': equal,
                     'oracle_proofs': oracles, 'oracle_correct': oracle_correct, 'predeclared_oracle_requirements': case,
                     'paired_median_percent': delta, 'pass': delta < 1.0 and correctness}
    print(name, f'{delta:+.6f}%', 'byteequal', equal, 'predeclared-oracle', True, flush=True)
guard()
passed = all(case['pass'] for case in results.values())
report = {'status': 'diagnostic-passed' if passed else 'diagnostic-rejected',
          'qualified_source_commit': receipt['qualified_source_commit'], 'baseline_source': receipt['baseline_source'],
          'binary_sha256': expected, 'cases': results, 'input_receipt': inputs, 'candidate_receipt': receipt,
          'script_sha256': sha(Path(__file__)), 'pairs': 3, 'order': ['AB', 'BA', 'AB'],
          'strict_instruction_budget_percent': 1.0, 'full_source_set_and_digests_verified_at_start_and_end': True,
          'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
raise SystemExit(0 if passed else 1)
