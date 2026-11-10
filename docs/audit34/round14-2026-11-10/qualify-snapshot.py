#!/usr/bin/env python3
"""Qualify one frozen snapshot: PROFILE CLI SHA MAP ROOT TAG."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys

profile, cli, expected, mapping, directory, tag = sys.argv[1:]
records = Path(__file__).resolve().parent
root = Path(directory).resolve()
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
assert sha(cli) == expected
def run(arguments):
    subprocess.run(['python3', str(records / 'bounded-run.py'), *map(str, arguments)], check=True)
run(['python3', records / 'run-final-qualification.py', profile, cli, expected, mapping, root, '--tag', tag])
for label, plan, count in [
    ('upstream-merge-qualified', 'upstream-required-preservation-plan.json', 22),
    ('latest-upstream-followup', 'latest-upstream-followup-plan.json', 5),
]:
    destination = root / label
    run(['python3', records / 'run-packet.py', '--binary', cli, '--map', mapping,
         '--plan', records / plan, '--out', destination])
    results = json.loads((destination / 'results.json').read_text())
    assert len(results) == count and all(row['status'] == 'passed' for row in results)
    assert sha(cli) == expected
gate = json.loads((root / 'qualification.json').read_text())
gate.update(upstream_merge_regressions_passed=22,
            upstream_merge_results_directory=str(root / 'upstream-merge-qualified'),
            upstream_merge_results_sha256=sha(root / 'upstream-merge-qualified/results.json'),
            latest_upstream_followup_passed=5,
            latest_upstream_followup_results_directory=str(root / 'latest-upstream-followup'),
            latest_upstream_followup_results_sha256=sha(root / 'latest-upstream-followup/results.json'),
            upstream_optional_sdk_blocked_methods=8,
            upstream_optional_blocker='GNU reference static SH4 glibc program also hangs under QEMU; authenticated SDK/probe receipt retained. Optional broad suites are outside the original13; all11 upstream primary cases are executed.',
            snapshot_qualification_driver_sha256=sha(__file__))
(root / 'qualification.json').write_text(json.dumps(gate, indent=2) + '\n')
print('Snapshot qualified', profile, expected, flush=True)
