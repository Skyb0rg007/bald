#!/usr/bin/env python3
"""Prepare only after root declares a frozen source: QUALIFIED_COMMIT TAG."""
from pathlib import Path
import datetime
import hashlib
import json
import subprocess
import sys

main = Path('/workspace/bald')
records = Path(__file__).resolve().parent
work = Path('/tmp/recent100-perf-build')
qualified, tag = sys.argv[1:]
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
assert baseline['baseline_ready'] and sha(baseline['baseline_binary']) == baseline['baseline_binary_sha256']
assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=main, text=True).strip() == qualified
assert not subprocess.check_output(['git', 'status', '--porcelain'], cwd=work, text=True).strip()
previous = records / 'candidate-build-receipt.json'
if previous.exists():
    old = json.loads(previous.read_text())
    archived = records / ('historical-' + old['qualified_source_commit'][:12] + '-build-receipt.json')
    assert not archived.exists() or archived.read_bytes() == previous.read_bytes()
    archived.write_bytes(previous.read_bytes())
subprocess.run(['git', 'checkout', '--detach', qualified], cwd=work, check=True)
scope = ['.']  # Classify the whole repository, including root .cargo inputs.
def production(name):
    # Keep the original scope and conservatively include custom package build
    # inputs such as adapter/, shim/ and runtime-data/ outside Rust's src/.
    return (name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'build.rs')
            or name.startswith(('.cargo/', 'third-party/'))
            or '/src/' in name or name.endswith(('/Cargo.toml', '/build.rs'))
            or name.startswith('crates/')
            and not any(part in {'tests', 'benches', 'examples'} for part in name.split('/')[2:]))
extension_path = records / 'baseline-build-inputs-extension.json'
extension = json.loads(extension_path.read_text())
assert extension['baseline_source'] == baseline['baseline_source']
assert extension['baseline_binary_sha256'] == baseline['baseline_binary_sha256']
baseline_paths = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', baseline['baseline_source'], '--', *scope], cwd=main, text=True).splitlines()
assert {name for name in baseline_paths if production(name)} == set(extension['full_production_file_sha256'])
assert all(extension['full_production_file_sha256'][name] == digest for name, digest in baseline['baseline_production_file_sha256'].items())
for name, digest in extension['additional_file_sha256'].items():
    assert hashlib.sha256(subprocess.check_output(['git', 'show', baseline['baseline_source'] + ':' + name], cwd=main)).hexdigest() == digest
names = subprocess.check_output(['git', 'diff', '--name-only', '--no-renames', baseline['baseline_source'], qualified, '--', *scope], cwd=main, text=True).splitlines()
paths = sorted(n for n in names if production(n))
tracked = set(subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', qualified, '--', *scope], cwd=main, text=True).splitlines())
digests = {}
for name in paths:
    if name not in tracked:
        assert not (main / name).exists() and not (work / name).exists()
        digests[name] = None
    else:
        blob = subprocess.check_output(['git', 'show', qualified + ':' + name], cwd=main)
        digest = hashlib.sha256(blob).hexdigest()
        assert sha(main / name) == digest == sha(work / name), name
        digests[name] = digest
actual = subprocess.check_output(['git', 'diff', '--name-only', '--no-renames', baseline['baseline_source'], '--', *scope], cwd=main, text=True).splitlines()
actual += subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '--', *scope], cwd=main, text=True).splitlines()
assert {n for n in actual if production(n)} == set(digests)
receipt = {k: baseline[k] for k in ('baseline_source', 'build_command', 'build_environment', 'profile', 'compiler_version', 'cargo_version')}
receipt.update(qualified_source_commit=qualified,
               production_scope='Original Rust/Cargo scope plus all other package files outside standard tests/benches/examples, .cargo and root build.rs; covers native adapters, shims and included runtime data.',
               baseline_build_inputs_extension={'path': str(extension_path), 'sha256': sha(extension_path), 'full_baseline_production_path_count': len(extension['full_production_file_sha256'])},
               qualified_git_tree=subprocess.check_output(['git', 'rev-parse', qualified + '^{tree}'], cwd=main, text=True).strip(),
               candidate_build_status='building', candidate_worktree=str(work), candidate_worktree_clean=True,
               production_file_sha256=digests, production_manifest_sha256=hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest(),
               expected_production_path_count=len(digests), qualified_deleted_production_paths=[n for n, h in digests.items() if h is None],
               build_log='/tmp/open53-optimized-candidate-' + tag + '-build.log',
               recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
               measurement_status='Build only. Root functional/source-freeze gate required before comparative measurements.')
previous.write_text(json.dumps(receipt, indent=2) + '\n')
for label, directory in (('longname', Path('/tmp/open53-longname-archive-diagnostic')), ('cpp', Path('/tmp/open53-cpp-archive-diagnostic')), ('lto512', Path('/tmp/open53-lto512-diagnostic'))):
    path = directory / 'input-receipt.json'
    supplement = json.loads(path.read_text())
    assert all(sha(directory / n) == h for n, h in supplement['inputs_sha256'].items())
    supplement.update(head=qualified, production_file_sha256=digests)
    path.write_text(json.dumps(supplement, indent=2) + '\n')
loong = Path('/tmp/open53-loong-near-got-diagnostic/open53-receipt.json')
if loong.exists():
    supplement = json.loads(loong.read_text())
    supplement.update(head=qualified, production_file_sha256=digests)
    loong.write_text(json.dumps(supplement, indent=2) + '\n')
print(json.dumps({'qualified_source': qualified, 'production_paths': len(digests), 'manifest': receipt['production_manifest_sha256'], 'build_log': receipt['build_log']}))
