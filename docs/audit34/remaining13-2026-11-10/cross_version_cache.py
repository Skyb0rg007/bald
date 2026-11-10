#!/usr/bin/env python3
"""Unmeasured IFUNCRUN03 upgrade proof: BASE CAND FRESH_OUT [--prepare-only]."""
import ast
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from elf_oracles import elf

records = Path(__file__).resolve().parent
baseline, candidate, root = (Path(arg).resolve() for arg in sys.argv[1:4])
prepare = '--prepare-only' in sys.argv[4:]
root.mkdir(parents=True, exist_ok=False)
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
reference_ld = Path('/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld')
emulator = Path(shutil.which('qemu-s390x-static')).resolve()
base_receipt = json.loads((records / 'baseline-build-receipt.json').read_text())
assert base_receipt['baseline_ready'] and sha(baseline) == base_receipt['baseline_binary_sha256']

def run(args, environment=env):
    result = subprocess.run(list(map(str, args)), cwd=root, env=environment, capture_output=True)
    assert result.returncode == 0, (args, result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace'))
    return (result.stdout + result.stderr).decode(errors='replace')

def execute(path):
    process = subprocess.run([str(emulator), str(path)], cwd=root, env=env, capture_output=True)
    assert not process.stdout and not process.stderr, process.stderr
    return process.returncode

for label, filename in [('m', 'cache-fixture-main.c'), ('d', 'cache-fixture-ifunc.c')]:
    source = root / (label + '.c')
    shutil.copy2(records / filename, source)
    assert not source.samefile(records / filename)
    run(['clang', '--target=s390x-linux-gnu', '-O1', '-fPIE', '-ffreestanding', '-fno-stack-protector', '-fno-asynchronous-unwind-tables', '-c', source.name, '-o', label + '.o'])
inputs = {path.name: sha(path) for path in root.iterdir() if path.suffix in {'.c', '.o'}}
driver, image, reference = root / 'ld.lld', root / 'image', root / 'reference'
link_arguments = ['--no-fork', '--threads=1', '-pie', '--no-dynamic-linker', 'm.o', 'd.o', '--defsym', 'ds=g_ifunc', '-o', 'image', '--stats']
run([reference_ld, '-pie', '--no-dynamic-linker', 'm.o', 'd.o', '--defsym', 'ds=g_ifunc', '-o', reference])
assert execute(reference) == 0


def facts(path):
    return {symbol['name']: {key: symbol[key] for key in ('value', 'section', 'bind', 'type', 'visibility')}
            for symbol in elf(path)['symbols']
            if symbol['table'] == '.symtab' and symbol['name'] in {'g_ifunc', 'ds', 'tg', 'td'}}


def cache_snapshot(label):
    """Preserve every base-cache and derived shard byte after each phase."""
    destination = root / 'cache-snapshots' / label
    destination.mkdir(parents=True, exist_ok=False)
    files = []
    for item in root.iterdir():
        if item.name == 'cache' or item.name.startswith(('cache.', 'cache-')) and item.name != 'cache-snapshots':
            assert not item.is_symlink(), item
            files.extend(item.rglob('*') if item.is_dir() else [item])
    result = {}
    for path in sorted(files):
        assert not path.is_symlink(), path
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        copied = destination / relative
        copied.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, copied)
        assert sha(copied) == sha(path)
        result[str(relative)] = {'sha256': sha(path), 'size': path.stat().st_size}
    return result

phases = []

def link(binary, cache, label):
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    text = run([driver, *link_arguments], dict(env, BALD_CACHE=cache))
    snapshot = root / 'images' / label
    snapshot.parent.mkdir(exist_ok=True)
    shutil.copy2(image, snapshot)
    entry = {'phase': label, 'binary_sha256': sha(binary), 'argv': [str(driver), *link_arguments],
             'cache_value': cache, 'output_sha256': sha(image), 'null_link_reported': 'bald: null-link:' in text,
             'exit_status': execute(image), 'symbol_facts': facts(image), 'stats': text,
             'cache_files': cache_snapshot(label), 'preserved_image': str(snapshot)}
    phases.append(entry)
    return entry

if not prepare:
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert receipt['candidate_build_status'] == 'ready' and sha(candidate) == receipt['candidate_binary_sha256']
    declaration = json.loads((records / 'cache-upgrade-fixture.json').read_text())
    assert inputs == declaration['input_sha256']
    assert declaration['script_sha256'] == sha(Path(__file__))
    assert declaration['baseline_source'] == base_receipt['baseline_source']
    assert declaration['reference_sha256'] == sha(reference)
    assert declaration['reference_binary_sha256'] == sha(reference_ld)
    assert declaration['emulator_binary_sha256'] == sha(emulator)
    nodes = [node for node in ast.walk(ast.parse((records / 'measure.py').read_text()))
             if isinstance(node, ast.FunctionDef) and node.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
    assert len(nodes) == 3
    namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'actual-source-guard', 'exec'), namespace)
    namespace['verify_snapshot']()
    fresh = link(candidate, '0', 'candidate-fresh')
    assert fresh['exit_status'] == 0 and not fresh['null_link_reported']
else:
    fresh = link(baseline, '0', 'baseline-fresh-wrong')
    assert fresh['exit_status'] == 1 and not fresh['null_link_reported']

cache = str(root / 'cache')
seed = link(baseline, cache, 'baseline-seeds-wrong-output')
assert seed['exit_status'] == 1 and not seed['null_link_reported'] and seed['cache_files']
assert any(entry['size'] > 0 for entry in seed['cache_files'].values())
old_reuse = link(baseline, cache, 'baseline-null-reuses-wrong-output')
assert old_reuse['null_link_reported'] and old_reuse['exit_status'] == 1
assert old_reuse['output_sha256'] == seed['output_sha256']

if not prepare:
    rebuilt = link(candidate, cache, 'candidate-unforced-rebuild')
    assert not rebuilt['null_link_reported'] and rebuilt['exit_status'] == 0
    assert rebuilt['output_sha256'] == fresh['output_sha256']
    assert rebuilt['cache_files'] and rebuilt['cache_files'] != seed['cache_files']
    new_reuse = link(candidate, cache, 'candidate-null-reuses-corrected-output')
    assert new_reuse['null_link_reported'] and new_reuse['exit_status'] == 0
    assert new_reuse['output_sha256'] == fresh['output_sha256']
    assert rebuilt['symbol_facts']['g_ifunc']['value'] == rebuilt['symbol_facts']['ds']['value']
    namespace['verify_snapshot']()

assert all(sha(root / name) == digest for name, digest in inputs.items())
assert sha(baseline) == base_receipt['baseline_binary_sha256']
for phase in phases:
    for name, manifest in phase['cache_files'].items():
        retained = root / 'cache-snapshots' / phase['phase'] / name
        assert retained.stat().st_size == manifest['size'] and sha(retained) == manifest['sha256'], ('retained cache snapshot changed', phase['phase'], name)
report = {'status': 'baseline-wrong cache seed validated; no candidate/performance acceptance' if prepare else 'passed',
          'selected_finding': 'A34-IFUNCRUN-03', 'baseline_source': base_receipt['baseline_source'],
          'baseline_binary_sha256': sha(baseline), 'input_sha256': inputs, 'script_sha256': sha(Path(__file__)),
          'reference_tool': run([reference_ld, '--version']).strip(), 'reference_binary_sha256': sha(reference_ld),
          'reference_sha256': sha(reference), 'reference_exit_status': 0, 'reference_symbol_facts': facts(reference),
          'emulator_binary_sha256': sha(emulator), 'phases': phases, 'instrumented': False,
          'required_acceptance_exit_statuses': [0, 1, 1, 0, 0], 'required_acceptance_null_reuse': [False, False, True, False, True],
          'old_and_new_cache_shards_preserved_per_phase': True,
          'all_retained_cache_snapshot_sizes_and_hashes_verified_at_end': True,
          'boundary': 'Independent baseline-wrong runtime seed, same driver/link argv/output/cache namespace across upgrades. No cache deletion or forced relink occurs. Executable identity and namespace guards may both reject stale proofs; no salt-only cause claim. Functional proof only, outside43 performance controls.',
          'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
if not prepare:
    report.update(qualified_source_commit=receipt['qualified_source_commit'], candidate_binary_sha256=sha(candidate), source_guards_verified_at_start_and_end=True)
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(report['status'])
