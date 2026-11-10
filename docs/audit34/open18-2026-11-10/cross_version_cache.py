#!/usr/bin/env python3
"""Unmeasured selected empty-orphan cache proof: BASE CAND FRESH_OUT [--prepare-only]."""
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
assert len(sys.argv) == 4 + int(prepare)
root.mkdir(parents=True, exist_ok=False)
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
declaration_path = records / 'cache-upgrade-fixture.json'
declaration = json.loads(declaration_path.read_text())
selected = 'gnu_section_start_of_empty_orphan_keeps_its_symbol_address'
assert declaration['selected_finding'] == selected
assert declaration['expected_marker_address'] == 0x20000000
base_receipt_path = records / 'baseline-build-receipt.json'
base_receipt = json.loads(base_receipt_path.read_text())
base_receipt_sha = sha(base_receipt_path)
assert base_receipt['baseline_ready'] and sha(baseline) == base_receipt['baseline_binary_sha256']
assert baseline == Path(base_receipt['baseline_binary']).resolve()
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
reference_ld = Path(declaration['reference_binary'])
assembler = Path(declaration['assembler_binary'])
assert sha(reference_ld) == declaration['reference_binary_sha256']
assert sha(assembler) == declaration['assembler_binary_sha256']
if not prepare:
    assert declaration['status'] == 'baseline cold/seed/null-wrong proven; exact new fixture frozen before candidate proof'
    assert declaration['baseline_source'] == base_receipt['baseline_source']
    assert declaration['baseline_binary_sha256'] == base_receipt['baseline_binary_sha256']
    assert declaration['script_sha256'] == sha(__file__)
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert receipt['candidate_build_status'] == 'ready'
    assert candidate == Path(receipt['candidate_binary']).resolve()
    assert sha(candidate) == receipt['candidate_binary_sha256']
    nodes = [node for node in ast.walk(ast.parse((records / 'measure.py').read_text()))
             if isinstance(node, ast.FunctionDef)
             and node.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
    assert len(nodes) == 3
    namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<actual full source guard>', 'exec'), namespace)
    namespace['verify_snapshot']()

def run(arguments, environment=env):
    result = subprocess.run(list(map(str, arguments)), cwd=root, env=environment, capture_output=True)
    assert result.returncode == 0, (arguments, result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace'))
    return result.stdout + result.stderr

def execute(path):
    result = subprocess.run([str(path)], cwd=root, env=env, capture_output=True)
    assert not result.stdout and not result.stderr, (result.stdout, result.stderr)
    return result.returncode

def projection(path):
    parsed = elf(path)
    assert parsed['header']['class'] == 2 and parsed['header']['endian'] == '<'
    assert parsed['header']['machine'] == 62 and parsed['header']['type'] == 2
    symbols = {}
    for name in ['far', 'farptr']:
        found = [symbol for symbol in parsed['symbols'] if symbol['table'] == '.symtab' and symbol['name'] == name]
        assert len(found) == 1, (name, found)
        symbols[name] = {key: found[0][key] for key in ['value', 'size', 'section', 'bind', 'type', 'visibility']}
    pointer = symbols['farptr']
    assert pointer['section'] == '.data' and pointer['type'] == 1 and pointer['size'] == 8 and pointer['bind'] == 1
    data = next(section for section in parsed['sections'] if section['name'] == '.data')
    payload = bytes.fromhex(data['data'])
    offset = pointer['value'] - data['address']
    assert 0 <= offset <= len(payload) - 8
    return dict(symbols=symbols, farptr_payload=int.from_bytes(payload[offset:offset + 8], 'little'),
                farptr_offset_in_data=offset, data_size=len(payload))

def assert_outcome(entry, expected):
    assert entry['exit_status'] == int(expected == 0)
    proof = entry['elf_projection']
    assert proof['symbols']['far']['value'] == expected
    assert proof['farptr_payload'] == expected

for name, text in declaration['sources'].items():
    assert name in ['start.s', 'hi.s']
    (root / name).write_text(text)
    run([assembler, '--64', name, '-o', Path(name).with_suffix('.o')])
inputs = {path.name: sha(path) for path in root.iterdir() if path.suffix in ['.s', '.o']}
assert set(inputs) == {'start.s', 'start.o', 'hi.s', 'hi.o'}
if not prepare:
    assert inputs == declaration['input_sha256']
link_arguments = declaration['link_arguments']
assert link_arguments == ['-static', '-e', '_start', 'start.o', 'hi.o', '--section-start=.hi=0x20000000', '-o', 'image']
reference = root / 'reference'
reference_arguments = [*link_arguments[:-1], str(reference)]
(root / 'reference-link.log').write_bytes(run([reference_ld, *reference_arguments]))
reference_proof = projection(reference)
assert reference_proof['symbols']['far']['value'] == reference_proof['farptr_payload'] == 0x20000000
assert execute(reference) == 0
(root / 'reference-readelf.log').write_bytes(run(['readelf', '-h', '-l', '-S', '-s', '-r', reference]))
reference_tool = run([reference_ld, '--version']).decode(errors='replace').strip()
assert reference_tool.startswith('GNU ld ') and '2.44' in reference_tool.splitlines()[0]
if not prepare:
    assert sha(reference) == declaration['reference_sha256']
    assert reference_proof == declaration['reference_elf_projection']

def cache_snapshot(label):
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
        if path.is_file():
            relative = path.relative_to(root)
            copied = destination / relative
            copied.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, copied)
            assert sha(copied) == sha(path)
            result[str(relative)] = dict(sha256=sha(path), size=path.stat().st_size)
    return result

phases = []
driver, image = root / 'ld', root / 'image'

def link(binary, cache, label):
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    command = [str(driver), '--no-fork', '--threads=1', *link_arguments, '--stats']
    raw = run(command, dict(env, BALD_CACHE=cache))
    (root / (label + '.log')).write_bytes(raw)
    text = raw.decode(errors='replace')
    snapshot = root / 'images' / label
    snapshot.parent.mkdir(exist_ok=True)
    shutil.copy2(image, snapshot)
    entry = dict(phase=label, binary_sha256=sha(binary), argv=command, cache_value=cache,
                 output_sha256=sha(image), null_link_reported='bald: null-link:' in text,
                 exit_status=execute(image), elf_projection=projection(image), stats=text,
                 cache_files=cache_snapshot(label), preserved_image=str(snapshot))
    phases.append(entry)
    (root / 'phases.json').write_text(json.dumps(phases, indent=2) + '\n')
    return entry

fresh = link(baseline if prepare else candidate, '0', 'baseline-fresh-wrong' if prepare else 'candidate-fresh')
assert_outcome(fresh, 0 if prepare else 0x20000000)
assert not fresh['null_link_reported']
cache = str(root / 'cache')
seed = link(baseline, cache, 'baseline-seeds-wrong-output')
assert_outcome(seed, 0)
assert not seed['null_link_reported'] and seed['cache_files']
assert any(entry['size'] > 0 for entry in seed['cache_files'].values())
old_reuse = link(baseline, cache, 'baseline-null-reuses-wrong-output')
assert_outcome(old_reuse, 0)
assert old_reuse['null_link_reported'] and old_reuse['output_sha256'] == seed['output_sha256']
if not prepare:
    rebuilt = link(candidate, cache, 'candidate-unforced-rebuild')
    assert_outcome(rebuilt, 0x20000000)
    assert not rebuilt['null_link_reported']
    assert rebuilt['output_sha256'] == fresh['output_sha256'] != seed['output_sha256']
    assert rebuilt['cache_files'] and rebuilt['cache_files'] != seed['cache_files']
    new_reuse = link(candidate, cache, 'candidate-null-reuses-corrected-output')
    assert_outcome(new_reuse, 0x20000000)
    assert new_reuse['null_link_reported'] and new_reuse['output_sha256'] == fresh['output_sha256']
    namespace['verify_snapshot']()
    assert sha(candidate) == receipt['candidate_binary_sha256']
assert all(sha(root / name) == digest for name, digest in inputs.items())
assert sha(base_receipt_path) == base_receipt_sha
assert sha(baseline) == base_receipt['baseline_binary_sha256']
assert sha(reference_ld) == declaration['reference_binary_sha256']
assert sha(assembler) == declaration['assembler_binary_sha256']
for phase in phases:
    for name, manifest in phase['cache_files'].items():
        retained = root / 'cache-snapshots' / phase['phase'] / name
        assert retained.stat().st_size == manifest['size'] and sha(retained) == manifest['sha256']
report = dict(status='baseline-wrong cache seed validated; no candidate/performance acceptance' if prepare else 'passed',
              selected_finding=selected, baseline_source=base_receipt['baseline_source'],
              baseline_binary_sha256=sha(baseline), input_sha256=inputs, script_sha256=sha(__file__),
              reference_tool=reference_tool, reference_binary_sha256=sha(reference_ld), reference_sha256=sha(reference),
              reference_exit_status=0, reference_elf_projection=reference_proof,
              execution='native x86-64 freestanding; exact symbol and relocated pointer payload oracle', phases=phases,
              instrumented=False, required_acceptance_exit_statuses=[0, 1, 1, 0, 0],
              required_acceptance_null_reuse=[False, False, True, False, True],
              baseline_finding_reproduced=True, old_and_new_cache_shards_preserved_per_phase=True,
              all_retained_cache_snapshot_sizes_and_hashes_verified_at_end=True,
              boundary='Same fixture bytes/driver/argv/output/cache path in every phase. No cache deletion, forced relink or mutation between upgrades. Binary identity and namespace guards may both reject stale proofs; no salt-only cause claim. Outside43 performance counters.',
              recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
if prepare:
    declaration.update(status='baseline cold/seed/null-wrong proven; exact new fixture frozen before candidate proof',
                       baseline_source=base_receipt['baseline_source'], baseline_binary_sha256=sha(baseline),
                       input_sha256=inputs, script_sha256=sha(__file__), reference_sha256=sha(reference),
                       reference_tool=reference_tool, reference_elf_projection=reference_proof,
                       baseline_preflight_directory=str(root))
    declaration_path.write_text(json.dumps(declaration, indent=2) + '\n')
else:
    report.update(qualified_source_commit=receipt['qualified_source_commit'], candidate_binary_sha256=sha(candidate),
                  source_guards_verified_at_start_and_end=True, candidate_finding_fixed=True,
                  stale_cache_rejected=True, corrected_null_reuse_verified=True)
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(report['status'])
