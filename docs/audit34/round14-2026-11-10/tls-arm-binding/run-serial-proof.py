#!/usr/bin/env python3
"""Run GD and IE proof jobs sequentially for one immutable qualified candidate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ap = argparse.ArgumentParser()
ap.add_argument('--candidate', required=True)
ap.add_argument('--expected-sha256', required=True)
ap.add_argument('--label', required=True)
ap.add_argument('--profile', required=True)
ap.add_argument('--scratch', required=True)
args = ap.parse_args()
records = Path(__file__).resolve().parent
candidate = Path(args.candidate).resolve()
scratch = Path(args.scratch).resolve()
assert args.label and all(c.isalnum() or c in '-_' for c in args.label)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
assert sha(candidate) == args.expected_sha256
scratch.mkdir(parents=True, exist_ok=False)
env = dict(os.environ, RAYON_NUM_THREADS='1')
attempt = {'status': 'running', 'candidate_binary': str(candidate),
           'candidate_sha256': args.expected_sha256, 'label': args.label,
           'profile': args.profile, 'rayon_num_threads': '1',
           'candidate_extra_args': ['--no-fork', '--threads=1'], 'models': []}
def save():
    (scratch / 'attempt.json').write_text(json.dumps(attempt, indent=2) + '\n')
save()
for model in ['gd', 'ie']:
    helper = records / ('proof-' + model + '-serial.py')
    command = [sys.executable, str(helper), str(candidate), str(scratch / model)]
    log = scratch / (model + '.log')
    with log.open('wb') as output:
        process = subprocess.run(command, env=env, stdout=output, stderr=subprocess.STDOUT)
    entry = {'model': model, 'command': command, 'returncode': process.returncode,
             'log_sha256': sha(log), 'helper_sha256': sha(helper)}
    attempt['models'].append(entry)
    save()
    if process.returncode:
        attempt['status'] = 'unqualified-failed-attempt'
        save()
        raise SystemExit(process.returncode)
    raw = scratch / model / 'baseline-reference.json'
    proof = json.loads(raw.read_text())
    assert proof['baseline_sha256'] == args.expected_sha256
    rows = proof['rows']
    assert len(rows) == 60
    for visibility in ['default', 'weak', 'protected', 'hidden', 'local']:
        for policy in ['plain', 'unlisted', 'listed', 'data', 'functions', 'symbolic']:
            pair = [row for row in rows if row['visibility'] == visibility and row['option'] == policy]
            assert len(pair) == 2 and {row['linker'] for row in pair} == {'gnu', 'bald'}
            expected = 100 if visibility in ['default', 'weak'] and policy in ['plain', 'listed'] else 6
            assert all(row['exit'] == expected for row in pair), pair
            assert pair[0]['symbolic_tls'] == pair[1]['symbolic_tls'], pair
    entry.update(candidate_reference_pairs=30, runtime_rows=60, actual_links=120,
                 proof_sha256=sha(raw), passed=True)
    save()
assert sha(candidate) == args.expected_sha256
attempt.update(status='passed', candidate_reference_pairs=60, runtime_rows=120,
               actual_links=240, all_symbolic_tls_policies_match=True,
               candidate_sha256_before_after_identical=True)
save()
for model in ['gd', 'ie']:
    destination = records / (args.label + '-' + model + '.json')
    assert not destination.exists()
    shutil.copy2(scratch / model / 'baseline-reference.json', destination)
destination = records / (args.label + '-summary.json')
assert not destination.exists()
shutil.copy2(scratch / 'attempt.json', destination)
manifest = {p.name: sha(p) for p in sorted(records.iterdir()) if p.is_file() and p.name != 'sha256.json'}
(records / 'sha256.json').write_text(json.dumps(manifest, indent=2) + '\n')
print(args.label + ': all60referencepairs passed;120runtime rows;240links')
