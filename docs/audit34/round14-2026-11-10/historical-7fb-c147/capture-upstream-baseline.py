#!/usr/bin/env python3
"""Capture the actually built declared upstream baseline without rebuilding or changing sources."""
from pathlib import Path
import ast
import argparse
import datetime
import hashlib
import json
import shutil
import subprocess

records = Path(__file__).resolve().parent
root = records.parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('--source', required=True)
parser.add_argument('--binary', required=True)
parser.add_argument('--expected-sha256', required=True)
parser.add_argument('--build-log', required=True)
parser.add_argument('--history', required=True)
parser.add_argument('--tag', required=True)
parser.add_argument('--build-jobs', required=True, type=int)
args = parser.parse_args()
assert len(args.source) == 40 and all(c in '0123456789abcdef' for c in args.source)
assert args.tag and all(c.isalnum() or c in '-_.' for c in args.tag)
assert args.build_jobs > 0 and '..' not in Path(args.history).parts
source, binary, expected_sha, log = args.source, Path(args.binary), args.expected_sha256, Path(args.build_log)
history = records / args.history
work = Path('/tmp/recent100-perf-build')
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
def git(*args, cwd=root):
    return subprocess.check_output(['git', *args], cwd=cwd)
assert sha(binary) == expected_sha
assert git('rev-parse', 'HEAD', cwd=work).decode().strip() == source
assert not git('status', '--porcelain', cwd=work).strip()
old = json.loads((history / 'baseline-build-receipt.json').read_text())
preserved = json.loads((history / 'preservation-manifest.json').read_text())
assert all(sha(history / name) == entry['sha256']
           for name, entry in preserved['members'].items())
assert sha(old['baseline_binary']) == old['baseline_binary_sha256']
assert all(sha(records / name) == entry['sha256'] for name, entry in preserved.get('accepted_originals_retained_in_place', {}).items())
assert sha(preserved['candidate_binary']) == preserved['candidate_binary_sha256']
namespace = {}
tree = ast.parse((records / 'prepare-candidate-build.py').read_text())
node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'production')
exec(compile(ast.Module(body=[node], type_ignores=[]), '<same production classifier>', 'exec'), namespace)
production = namespace['production']
blobs = {}
for row in git('ls-tree', '-rz', source).split(b'\0'):
    if not row:
        continue
    metadata, name = row.split(b'\t', 1)
    name = name.decode()
    if production(name):
        blobs[name] = metadata.split()[2].decode()
unique = list(dict.fromkeys(blobs.values()))
process = subprocess.run(['git', 'cat-file', '--batch'], cwd=root,
                         input=('\n'.join(unique) + '\n').encode(), capture_output=True, check=True)
data = process.stdout
at = 0
hashes = {}
for blob in unique:
    end = data.index(b'\n', at)
    header = data[at:end].decode().split()
    assert header[:2] == [blob, 'blob']
    size = int(header[2])
    start = end + 1
    hashes[blob] = hashlib.sha256(data[start:start + size]).hexdigest()
    at = start + size
    assert data[at:at + 1] == b'\n'
    at += 1
assert at == len(data)
manifest = {name: hashes[blob] for name, blob in blobs.items()}
assert len(manifest) == len(blobs) and len(manifest) > 3800
assert all(sha(work / name) == digest for name, digest in manifest.items())
receipt = {key: old[key] for key in ['build_command', 'build_environment', 'profile', 'compiler_version', 'cargo_version']}
receipt['build_environment'] = dict(receipt['build_environment'], CARGO_BUILD_JOBS=str(args.build_jobs))
receipt.update(baseline_source=source, actual_build_source=source, baseline_ready=True,
               baseline_binary=str(binary), baseline_binary_sha256=expected_sha,
               baseline_binary_size=binary.stat().st_size, baseline_production_file_sha256=manifest,
               full_production_manifest_sha256=hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest(),
               build_worktree=str(work), build_git_tree=git('rev-parse', source + '^{tree}').decode().strip(),
               build_log=str(log), build_log_sha256=sha(log),
               captured_main_head=git('rev-parse', 'HEAD').decode().strip(),
               boundary='Fresh optimized build actually made from the declared upstream source. Full production Git blobs and isolated build checkout hashes verified; main contains separate candidate fixes and is not claimed baseline-equivalent. Build command/profile/toolchain are the unchanged root-run protocol. No earlier executable substitution. Build parallelism is recorded accurately and does not change runtime RAYON1/threads1 policy.',
               recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
(records / 'baseline-build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
shutil.copy2(log, records / 'baseline-build.log')
extension = dict(baseline_source=source, baseline_binary_sha256=expected_sha,
                 full_production_file_sha256=manifest, additional_file_sha256={},
                 boundary='Actual upstream receipt already contains completeactual-full-production paths under the expanded classifier.')
(records / 'baseline-build-inputs-extension.json').write_text(json.dumps(extension, indent=2) + '\n')
plan_path = records / 'performance-plan.json'
plan = json.loads(plan_path.read_text())
assert all(sha(records / name) == digest for name, digest in plan['helper_sha256'].items())
prior = json.loads((history / 'performance-plan.json').read_text())
assert plan['workloads'] == prior['workloads'] and plan['measurement_policy'] == prior['measurement_policy']
plan.update(status='Identical43controls frozen; fresh upstream actual baseline captured; unmeasured preflight pending',
            baseline_source=source, actual_baseline_build_source=source, baseline_binary_sha256=expected_sha)
plan.setdefault('baseline_refresh_history', []).append(dict(
    old_source=old['baseline_source'], old_binary_sha256=old['baseline_binary_sha256'],
    new_source=source, new_binary_sha256=expected_sha,
    reason='Upstream disjoint production optimizations require a fresh actual baseline. Exact43workloads, existing helpers, inputs, order, budget and oracles unchanged; no counters have run.',
    historical_records=str(history.relative_to(records) / 'preservation-manifest.json')))
for name in ['capture-upstream-baseline.py', 'baseline-tagged-supplemental-preflight.py', 'finalize-upstream-preflight.py']:
    plan['helper_sha256'][name] = sha(records / name)
(records / 'performance-plan.json').write_text(json.dumps(plan, indent=2) + '\n')
for path in records.glob('*input-receipt.json'):
    item = json.loads(path.read_text())
    for key in list(item):
        if key.startswith('baseline') and key not in {'baseline', 'baseline_source', 'baseline_sha256'}:
            item.pop(key)
    item.update(status='Pending actual upstream unmeasured preflight; immutable inherited workload inputs/oracles',
                baseline=str(binary), baseline_source=source, baseline_sha256=expected_sha,
                head=None, production_file_sha256=None)
    if path.name == 'loong-input-receipt.json':
        for case in item['cases']:
            case['baseline_output'] = '/tmp/round14-' + args.tag + '-baseline-loong-' + case['shape']
            case['baseline_output_sha256'] = None
            case.pop('baseline_oracle', None)
    path.write_text(json.dumps(item, indent=2) + '\n')
fixture = records / 'cache-upgrade-fixture.json'
item = json.loads(fixture.read_text())
item.update(status='Pending fresh upstream baseline-wrong preflight; original fixture/helper bytes unchanged',
            baseline_source=source, baseline_binary_sha256=expected_sha)
item.pop('baseline_cold_seed_null_exit_statuses', None)
item.pop('baseline_null_reuse', None)
fixture.write_text(json.dumps(item, indent=2) + '\n')
plan['cache_upgrade_proof'].update(status='Pending fresh upstream baseline-wrong proof; fixture/helper unchanged',
                                   declaration_sha256=sha(fixture))
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
print(json.dumps(dict(status='fresh upstream baseline captured; preflights pending', source=source,
                      binary_sha256=expected_sha, full_production_paths=len(manifest))))
