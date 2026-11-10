#!/usr/bin/env python3
"""Serialized final TLS proofs: PROFILE CANDIDATE EXPECTED_SHA256 [--tag TAG] (prepare does not execute)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument('profile', choices=['debug', 'optimized'])
parser.add_argument('candidate', type=Path)
parser.add_argument('expected_sha256')
parser.add_argument('--tag', default='')
args = parser.parse_args()
assert not args.tag or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]*', args.tag)
receipt_tag = args.tag or 'final'
records = Path(__file__).resolve().parent
candidate = args.candidate.resolve(strict=True)
assert re.fullmatch('[0-9a-f]{64}', args.expected_sha256)
digest = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
assert digest(candidate) == args.expected_sha256
weak = records / ('loong-weak-' + receipt_tag + '-' + args.profile + '.json')
marker = records / ('loong-marker-preservation-' + receipt_tag + '-' + args.profile + '.json')
summary = records / ('loong-' + receipt_tag + '-' + args.profile + '-summary.json')
assert not any(path.exists() for path in [weak, marker, summary]), 'Preserve earlier runs; use fresh output names'
helpers = [records / 'loong-weak-runtime-proof.py', records / 'loong-marker-runtime-proof.py']
helper_hashes = {path.name: digest(path) for path in helpers}
environment = dict(os.environ, RAYON_NUM_THREADS='1', RUST_TEST_THREADS='1', BALD_CACHE='0')
commands = [
    [sys.executable, str(helpers[0]), '--candidate', str(candidate), '--out', str(weak)],
    [sys.executable, str(helpers[1]), '--candidate', str(candidate), '--output', str(marker)],
]
for command in commands:
    subprocess.run(command, env=environment, check=True)
w = json.loads(weak.read_text())
m = json.loads(marker.read_text())
assert w['status'] == 'passed' and w['runtime_checks'] == 72
assert w['candidate_sha256'] == args.expected_sha256 and w['candidate_sha_stable']
assert len([row for row in w['rows'] if row['linker'].startswith('candidate')]) == 24
assert all(row['exit'] == 42 for row in w['rows'] if row['linker'].startswith('candidate'))
assert (m['links'], m['runtime_checks'], m['preload_checks']) == (96, 84, 24)
assert m['all_expected_outcomes_match'] and m['all_candidate_runs_pass']
assert m['candidate']['sha256_before'] == args.expected_sha256 == m['candidate']['sha256_after']
assert digest(candidate) == args.expected_sha256
assert all(digest(path) == helper_hashes[path.name] for path in helpers)
summary_record = {
    'status': 'passed', 'profile': args.profile, 'candidate': str(candidate),
    'candidate_sha256_before_and_after': args.expected_sha256,
    'weak_runtime_comparisons': 72, 'candidate_weak_runtime_comparisons': 24,
    'shared_marker_links': 96, 'shared_marker_runtime_checks': 84, 'shared_marker_preloads': 24,
    'helper_sha256': helper_hashes, 'helper_sha256_stable': True,
    'commands': commands, 'process_policy': 'Serialized; Bald --no-fork --threads=1, LLD --threads=1, RAYON_NUM_THREADS=1.',
    'receipts': [str(weak), str(marker)],
}
if args.tag:
    summary_record['tag'] = args.tag
summary.write_text(json.dumps(summary_record, indent=2) + '\n')
print(str(summary))
