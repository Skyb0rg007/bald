#!/usr/bin/env python3
"""Capture the actually built d112 baseline without rebuilding or changing sources."""
from pathlib import Path
import ast
import datetime
import hashlib
import json
import shutil
import subprocess

records = Path(__file__).resolve().parent
root = records.parents[2]
source = 'd112bd8fe0ac1c24765e2ac2f36ed283ac519b80'
binary = Path('/tmp/round14-optimized-baseline-d112bd8-bald')
expected_sha = 'bd1349aef7ee6df02726cc6408ea485eb1756928d22f8ff76dad8dc367272144'
log = Path('/tmp/round14-d112-baseline-build.log')
work = Path('/tmp/recent100-perf-build')
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
def git(*args, cwd=root):
    return subprocess.check_output(['git', *args], cwd=cwd)
assert sha(binary) == expected_sha
assert git('rev-parse', 'HEAD', cwd=work).decode().strip() == source
assert not git('status', '--porcelain', cwd=work).strip()
old = json.loads((records / 'historical-80b-baseline/baseline-build-receipt.json').read_text())
preserved = json.loads((records / 'historical-80b-baseline/preservation-manifest.json').read_text())
assert all(sha(records / 'historical-80b-baseline' / name) == entry['sha256']
           for name, entry in preserved['members'].items())
assert sha(old['baseline_binary']) == old['baseline_binary_sha256']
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
assert len(manifest) == 3855
assert all(sha(work / name) == digest for name, digest in manifest.items())
receipt = {key: old[key] for key in ['build_command', 'build_environment', 'profile', 'compiler_version', 'cargo_version']}
receipt.update(baseline_source=source, actual_build_source=source, baseline_ready=True,
               baseline_binary=str(binary), baseline_binary_sha256=expected_sha,
               baseline_binary_size=binary.stat().st_size, baseline_production_file_sha256=manifest,
               full_production_manifest_sha256=hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest(),
               build_worktree=str(work), build_git_tree=git('rev-parse', source + '^{tree}').decode().strip(),
               build_log=str(log), build_log_sha256=sha(log),
               captured_main_head=git('rev-parse', 'HEAD').decode().strip(),
               boundary='Fresh optimized build actually made from d112. Full production Git blobs and isolated build checkout hashes verified; main contains separate candidate fixes and is not claimed baseline-equivalent. Build command/profile/toolchain are the unchanged root-run protocol. No80b executable substitution.',
               recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
(records / 'baseline-build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
shutil.copy2(log, records / 'baseline-build.log')
extension = dict(baseline_source=source, baseline_binary_sha256=expected_sha,
                 full_production_file_sha256=manifest, additional_file_sha256={},
                 boundary='Actual d112 receipt already contains complete3855production paths under the expanded classifier.')
(records / 'baseline-build-inputs-extension.json').write_text(json.dumps(extension, indent=2) + '\n')
plan_path = records / 'performance-plan.json'
plan = json.loads(plan_path.read_text())
assert all(sha(records / name) == digest for name, digest in plan['helper_sha256'].items())
prior = json.loads((records / 'historical-80b-baseline/performance-plan.json').read_text())
assert plan['workloads'] == prior['workloads'] and plan['measurement_policy'] == prior['measurement_policy']
plan.update(status='Identical43controls frozen; fresh d112 actual baseline captured; unmeasured preflight pending',
            baseline_source=source, actual_baseline_build_source=source, baseline_binary_sha256=expected_sha)
plan.setdefault('baseline_refresh_history', []).append(dict(
    old_source=old['baseline_source'], old_binary_sha256=old['baseline_binary_sha256'],
    new_source=source, new_binary_sha256=expected_sha,
    reason='Upstream disjoint production optimizations require a fresh actual baseline. Exact43workloads, existing helpers, inputs, order, budget and oracles unchanged; no counters have run.',
    historical_records='historical-80b-baseline/preservation-manifest.json'))
for name in ['capture-d112-baseline.py', 'baseline-d112-supplemental-preflight.py', 'finalize-d112-preflight.py']:
    plan['helper_sha256'][name] = sha(records / name)
(records / 'performance-plan.json').write_text(json.dumps(plan, indent=2) + '\n')
for path in records.glob('*input-receipt.json'):
    item = json.loads(path.read_text())
    for key in list(item):
        if key.startswith('baseline') and key not in {'baseline', 'baseline_source', 'baseline_sha256'}:
            item.pop(key)
    item.update(status='Pending actual d112 unmeasured preflight; immutable inherited workload inputs/oracles',
                baseline=str(binary), baseline_source=source, baseline_sha256=expected_sha,
                head=None, production_file_sha256=None)
    if path.name == 'loong-input-receipt.json':
        for case in item['cases']:
            case['baseline_output'] = '/tmp/round14-d112-baseline-loong-' + case['shape']
            case['baseline_output_sha256'] = None
            case.pop('baseline_oracle', None)
    path.write_text(json.dumps(item, indent=2) + '\n')
fixture = records / 'cache-upgrade-fixture.json'
item = json.loads(fixture.read_text())
item.update(status='Pending fresh d112 baseline-wrong preflight; original fixture/helper bytes unchanged',
            baseline_source=source, baseline_binary_sha256=expected_sha)
item.pop('baseline_cold_seed_null_exit_statuses', None)
item.pop('baseline_null_reuse', None)
fixture.write_text(json.dumps(item, indent=2) + '\n')
plan['cache_upgrade_proof'].update(status='Pending fresh d112 baseline-wrong proof; fixture/helper unchanged',
                                   declaration_sha256=sha(fixture))
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
print(json.dumps(dict(status='fresh d112 baseline captured; preflights pending', source=source,
                      binary_sha256=expected_sha, full_production_paths=len(manifest))))
