#!/usr/bin/env python3
"""Serial acceptance packet: PROFILE IMMUTABLE_CLI SHA256 ARTIFACT_MAP FRESH_ROOT [--tag TAG]."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument('profile')
parser.add_argument('binary')
parser.add_argument('expected')
parser.add_argument('mapping')
parser.add_argument('output')
parser.add_argument('--tag', default='')
args = parser.parse_args()
profile, binary, expected, mapping, output = args.profile, args.binary, args.expected, args.mapping, args.output
assert not args.tag or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]*', args.tag)
qualified_label = 'qualified-' + (args.tag + '-' if args.tag else '') + profile
assert profile in {'debug', 'optimized'}
records = Path(__file__).resolve().parent
binary, output = Path(binary).resolve(), Path(output).resolve()
output.mkdir(exist_ok=False)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
assert sha(binary) == expected
report = dict(status='running', profile=profile, binary=str(binary), binary_sha256=expected, jobs=[])
if args.tag:
    report['tag'] = args.tag
def save():
    (output / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
def run(label, arguments, seconds=900):
    command = ['python3', str(records / 'bounded-run.py'), 'timeout', '--signal=TERM', '--kill-after=10s', str(seconds) + 's', *map(str, arguments)]
    print(label, flush=True)
    log = output / (label + '.log')
    with log.open('wb') as stream:
        result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT)
    report['jobs'].append(dict(label=label, command=command, returncode=result.returncode, log_sha256=sha(log)))
    save()
    assert result.returncode == 0, (label, result.returncode, str(log))
    assert sha(binary) == expected

save()
common = ['--binary', str(binary), '--map', mapping]
run('primary', ['python3', records / 'run-packet.py', *common, '--out', output / 'primary'])
rows = json.loads((output / 'primary/results.json').read_text())
assert len(rows) == 13 and all(row['status'] == 'passed' for row in rows)
run('preservation', ['python3', records / 'run-packet.py', *common, '--plan', records / 'preservation-plan.json', '--out', output / 'preservation'])
rows = json.loads((output / 'preservation/results.json').read_text())
known = {'ifunc_binding_aliases_and_slot_order', 'lld_raw_symbol_insertion_order', 'lld_selected_archive_members_insert_undefined_names_at_load_time'}
assert len(rows) == 318 and sum(row['status'] == 'passed' for row in rows) == 315
assert {(row['suite'], row['method'], row['status']) for row in rows if row['status'] != 'passed'} == {('ifunc_order', method, 'failed') for method in known}
run('arm', ['python3', records / 'tls-arm-binding/run-serial-proof.py', '--candidate', binary, '--expected-sha256', expected, '--label', qualified_label, '--profile', profile, '--scratch', output / 'arm'])
loong_arguments = ['python3', records / 'run-loong-final-proof.py', profile, binary, expected]
if args.tag:
    loong_arguments += ['--tag', args.tag]
run('loong', loong_arguments)
run('ifunc', ['python3', records / 'ifunc-binding/final-packet.py', binary, output / 'ifunc'])
run('sparc', ['python3', records / 'sparc-relro/verify.py', binary, output / 'sparc'])
sparc = json.loads((output / 'sparc/report.json').read_text())
assert (sparc['structural_rows'], sparc['structural_matches'], sparc['known_unchanged_neighbor_rows'], sparc['runtime_rows']) == (96, 92, 4, 8)
assert all(row['exit'] == 18 for row in sparc['runtime'])
run('bss', ['python3', records / 'weak-bss-reference/verify-combinations.py', binary, output / 'bss'])
bss = json.loads((output / 'bss/results.json').read_text())
assert bss['cases'] == bss['passed'] == 36
report.update(status='passed', primary_passed=13, preservation_passed=315, preservation_known_failures=sorted(known), no_skips=True, binary_sha256_before_after_identical=True)
save()
print(str(output / 'qualification.json'))
