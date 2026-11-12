#!/usr/bin/env python3
"""Uninstrumented fresh upstream baseline validation for3archive/LTO+2Loong controls."""
import hashlib
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from loong_got_oracle import check
from lto_oracle import validate as validate_lto

records = Path(__file__).resolve().parent
assert json.loads((records / 'performance-plan.json').read_text())['frozen'] is False, 'No preparation mutations during counters.'
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
binary = Path(baseline['baseline_binary'])
assert baseline['baseline_ready'] and sha(binary) == baseline['baseline_binary_sha256']
parser = argparse.ArgumentParser()
parser.add_argument('--tag', required=True)
args = parser.parse_args()
assert args.tag and all(c.isalnum() or c in '-_.' for c in args.tag)
output = Path('/tmp') / ('open31-integration-baseline-' + args.tag + '-supplemental-preflight')
output.mkdir(exist_ok=False)
rows = []
for name in ['open53-longname-archive-diagnostic', 'open53-cpp-archive-diagnostic', 'open53-lto512-diagnostic']:
    path = records / (name + '-input-receipt.json')
    spec = json.loads(path.read_text())
    root = Path('/tmp') / name
    assert all(sha(root / name) == digest for name, digest in spec['inputs_sha256'].items())
    driver = root / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    env = dict(os.environ, **spec['environment'])
    image = Path(spec['arguments'][-1])
    hashes = []
    for attempt in range(2):
        result = subprocess.run([str(driver), *spec['arguments']], cwd=root, env=env, capture_output=True)
        (output / (name + '-' + str(attempt) + '.log')).write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, result.stderr
        hashes.append(sha(image))
    assert hashes[0] == hashes[1]
    copy = output / name
    shutil.copy2(image, copy)
    proof = validate_lto(image) if spec.get('oracle') == 'lto512-export-tls-runtime' else None
    spec.update(status='Freshupstream uninstrumented baseline validated; no counters/candidate acceptance', baseline_output=str(copy), baseline_output_sha256=sha(copy), baseline_oracle=proof)
    path.write_text(json.dumps(spec, indent=2) + '\n')
    rows.append(dict(name=name, output=str(copy), sha256=sha(copy), repeated_links_identical=True, oracle=proof))

path = records / 'loong-input-receipt.json'
spec = json.loads(path.read_text())
root = Path('/tmp/open53-loong-near-got-diagnostic')
driver = root / 'ld.lld'
driver.unlink(missing_ok=True)
driver.symlink_to(binary)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
for case in spec['cases']:
    assert sha(case['input']) == case['input_sha256']
    assert sha(root / (case['shape'] + '.s')) == case['source_sha256']
    result = subprocess.run([str(driver), *case['argv']], cwd=root, env=env, capture_output=True)
    (output / ('loong-' + case['shape'] + '.log')).write_bytes(result.stdout + result.stderr)
    assert result.returncode == 0, result.stderr
    image = root / case['argv'][-1]
    copy = Path(case['baseline_output'])
    assert not copy.exists()
    shutil.copy2(image, copy)
    proof = check(copy)
    assert proof['got_size'] == case['required_baseline_got_size']
    assert proof['pairs'] == case['required_addi_pairs'] == case['required_exact_named_address_targets'] == 1024
    assert proof['targets_exact'] and proof['target_payloads_exact']
    assert sha(case['reference_output']) == case['reference_output_sha256']
    reference_proof = check(case['reference_output'])
    assert reference_proof['got_size'] == case['required_reference_got_size']
    assert reference_proof['pairs'] == 1024 and reference_proof['targets_exact'] and reference_proof['target_payloads_exact']
    case.update(baseline_output_sha256=sha(copy), baseline_oracle=proof)
    rows.append(dict(name='loong-' + case['shape'], output=str(copy), sha256=sha(copy), oracle=proof))
spec['status'] = 'Freshupstream uninstrumented baseline validated; no counters/candidate acceptance'
path.write_text(json.dumps(spec, indent=2) + '\n')
assert sha(binary) == baseline['baseline_binary_sha256']
report = dict(status='all5 supplemental freshbaseline controls validated; no counters/candidate acceptance', baseline_source=baseline['baseline_source'], baseline_binary_sha256=sha(binary), cases=rows)
(records / 'supplemental-baseline-preflight.json').write_text(json.dumps(report, indent=2) + '\n')
print(report['status'])
