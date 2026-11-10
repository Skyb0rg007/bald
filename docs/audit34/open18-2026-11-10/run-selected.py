#!/usr/bin/env python3
"""Run each original selected finding by its exact method, without skip credit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument('--plan', required=True)
parser.add_argument('--artifacts', required=True)
parser.add_argument('--binary', required=True)
parser.add_argument('--out', required=True)
parser.add_argument('--profile', required=True)
parser.add_argument('--source', required=True)
parser.add_argument('--baseline', action='store_true')
args = parser.parse_args()
records = Path(__file__).resolve().parent
plan = json.loads(Path(args.plan).read_text())
artifacts = {item['suite']: item for item in json.loads(Path(args.artifacts).read_text())}
binary = Path(args.binary).resolve()
out = Path(args.out).resolve()
assert not out.exists(), 'Use a fresh namespace; preserve rejected attempts.'
out.mkdir(parents=True)
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
before = sha(binary)
scratch = Path('/dev/shm') / ('r17-functional-' + out.name)
scratch.mkdir(exist_ok=False)
environment = dict(os.environ, CARGO_BIN_EXE_bald=str(binary), RAYON_NUM_THREADS='1',
                   RUST_TEST_THREADS='1', TMPDIR=str(scratch))
# INCRRUN enables caching by inheriting the default and explicitly disables it
# only for its cold reference. A global BALD_CACHE=0 would mask every patch bug.
environment.pop('BALD_CACHE', None)
report = dict(status='running', profile=args.profile, binary=str(binary), binary_sha256=before,
              source_commit=args.source,
              harness_source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              mode='baseline reproduction' if args.baseline else 'candidate verification',
              selected_count=18, scratch=str(scratch), findings=[])
def save():
    (out / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
save()
for finding in plan['findings']:
    artifact = artifacts[finding['suite']]
    assert sha(artifact['executable']) == artifact['sha256']
    command = ['python3', str(records / 'bounded-run.py'), 'timeout', '--signal=TERM',
               '--kill-after=10s', '240s', artifact['executable'], '--exact',
               finding['method'], '--nocapture', '--test-threads=1']
    start = time.monotonic()
    process = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    content = process.stdout
    log = out / (finding['id'] + '.log')
    log.write_bytes(content)
    text = content.decode(errors='replace')
    skipped = bool(re.search(r'\bskipp(?:ing|ed)\b|not run:|Task still has live adopted workers', text, re.I))
    passed = process.returncode == 0 and 'running 1 test' in text and '1 passed; 0 failed' in text and not skipped
    reproduced = process.returncode == 101 and '0 passed; 1 failed' in text and not skipped
    row = dict(**finding, command=command, returncode=process.returncode, passed=passed,
               reproduced=reproduced, skipped=skipped, elapsed_seconds=time.monotonic()-start,
               log_sha256=sha(log), harness_sha256=artifact['sha256'])
    report['findings'].append(row)
    save()
    print(finding['id'], 'PASS' if passed else 'REPRODUCED' if reproduced else 'FAILED/PREREQUISITE', flush=True)
report.update(binary_sha256_before_after_identical=before == sha(binary),
              no_skips=all(not row['skipped'] for row in report['findings']),
              selected_findings_passed=sum(row['passed'] for row in report['findings']),
              selected_findings_reproduced=sum(row['reproduced'] for row in report['findings']),
              selected_findings=[row['id'] for row in report['findings']])
okay = report['selected_findings_reproduced' if args.baseline else 'selected_findings_passed'] == 18
report['status'] = 'passed' if okay and report['no_skips'] and report['binary_sha256_before_after_identical'] else 'failed'
save()
raise SystemExit(0 if report['status'] == 'passed' else 1)
