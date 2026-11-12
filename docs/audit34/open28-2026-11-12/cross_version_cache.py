#!/usr/bin/env python3
"""Native correct-to-correct zero-size KEEP marker INSERT cache compatibility proof: BASE CAND FRESH_OUT [--prepare-only]."""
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
proof_name = 'native-zero-size-marker-cross-version-cache-compatibility'
assert declaration['proof_name'] == proof_name
assert declaration['expected_data_delta'] == declaration['expected_image_delta'] == 0
base_receipt_path = records / 'baseline-build-receipt.json'
base_receipt = json.loads(base_receipt_path.read_text())
base_receipt_sha = sha(base_receipt_path)
assert base_receipt['baseline_ready'] and sha(baseline) == base_receipt['baseline_binary_sha256']
assert baseline == Path(base_receipt['baseline_binary']).resolve()
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
reference_ld, assembler = map(Path, [declaration['reference_binary'], declaration['assembler_binary']])
assert sha(reference_ld) == declaration['reference_binary_sha256']
assert sha(assembler) == declaration['assembler_binary_sha256']
if not prepare:
    assert declaration['status'] == 'baseline correct cold/seed/null proven; exact fixture frozen before candidate compatibility proof'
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
    result = {}
    for name in ['tag', 'buffer', 'data_end', 'image_end', '_edata', '_end', '_start']:
        found = [symbol for symbol in parsed['symbols'] if symbol['table'] == '.symtab' and symbol['name'] == name]
        assert len(found) == 1, (name, found)
        result[name] = {key: found[0][key] for key in ['value', 'size', 'section', 'type', 'bind']}
    assert result['tag']['section'] == '.data' and result['buffer']['section'] == '.bss'
    assert result['tag']['size'] == 3 and result['buffer']['size'] == 100
    assert result['buffer']['value'] % 32 == 0
    assert result['data_end']['size'] == result['image_end']['size'] == 0
    assert result['data_end']['value'] % 8 == result['image_end']['value'] % 64 == 0
    sections = {section['name']: section for section in parsed['sections']}
    assert sections['.data']['data'] == '616200' and sections['.data']['size'] == 3
    assert sections['.bss']['address'] <= result['buffer']['value']
    assert result['buffer']['value'] + 100 <= sections['.bss']['address'] + sections['.bss']['size']
    return dict(symbols=result,
                data_delta=result['data_end']['value'] - result['_edata']['value'],
                image_delta=result['image_end']['value'] - result['_end']['value'],
                alloc_sections=[{key: section[key] for key in ['name', 'type', 'flags', 'address', 'size', 'align']}
                                for section in parsed['sections'] if section['flags'] & 2],
                load_segments=[segment for segment in parsed['programs'] if segment['type'] == 1])

def assert_outcome(entry, correct):
    assert entry['exit_status'] == (0 if correct else 1)
    projection = entry['elf_projection']
    matches = (projection['data_delta'] == declaration['expected_data_delta']
               and projection['image_delta'] == declaration['expected_image_delta'])
    assert matches is correct

for name, text in declaration['sources'].items():
    assert name in ['start.s', 'insert.ld']
    assert hashlib.sha256(text.encode()).hexdigest() == declaration['source_sha256'][name]
    (root / name).write_text(text)
run([assembler, '--64', 'start.s', '-o', 'start.o'])
inputs = {name: sha(root / name) for name in ['start.s', 'start.o', 'insert.ld']}
if not prepare:
    assert inputs == declaration['input_sha256']
link_arguments = declaration['link_arguments']
assert link_arguments == ['-static', '-e', '_start', 'start.o', '-T', 'insert.ld', '-o', 'image']
reference = root / 'reference'
(root / 'reference-link.log').write_bytes(run([reference_ld, *link_arguments[:-1], str(reference)]))
reference_proof = projection(reference)
assert reference_proof['data_delta'] == reference_proof['image_delta'] == 0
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
        if (item.name == 'cache' or item.name.startswith(('cache.', 'cache-'))) and item.name != 'cache-snapshots':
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

fresh = link(baseline if prepare else candidate, '0', 'baseline-fresh-correct' if prepare else 'candidate-fresh')
assert_outcome(fresh, True)
assert not fresh['null_link_reported']
cache = str(root / 'cache')
seed = link(baseline, cache, 'baseline-seeds-correct-output')
assert_outcome(seed, True)
assert not seed['null_link_reported'] and seed['cache_files']
assert any(entry['size'] > 0 for entry in seed['cache_files'].values())
old_reuse = link(baseline, cache, 'baseline-null-reuses-correct-output')
assert_outcome(old_reuse, True)
assert old_reuse['null_link_reported'] and old_reuse['output_sha256'] == seed['output_sha256']
if not prepare:
    rebuilt = link(candidate, cache, 'candidate-unforced-rebuild')
    assert_outcome(rebuilt, True)
    assert not rebuilt['null_link_reported']
    assert rebuilt['output_sha256'] == fresh['output_sha256'] == seed['output_sha256']
    assert rebuilt['cache_files'] and rebuilt['cache_files'] != seed['cache_files']
    new_reuse = link(candidate, cache, 'candidate-null-reuses-correct-output')
    assert_outcome(new_reuse, True)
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
report = dict(status='baseline correct cache seed validated; no candidate/performance acceptance' if prepare else 'passed',
              proof_name=proof_name, baseline_source=base_receipt['baseline_source'],
              baseline_binary_sha256=sha(baseline), input_sha256=inputs, script_sha256=sha(__file__),
              reference_tool=reference_tool, reference_binary_sha256=sha(reference_ld), reference_sha256=sha(reference),
              reference_exit_status=0, reference_elf_projection=reference_proof,
              execution='native x86-64 freestanding; data_end==_edata and image_end==_end checked by runtime exit and independent ELF projection', phases=phases,
              instrumented=False, required_acceptance_exit_statuses=[0, 0, 0, 0, 0],
              required_acceptance_null_reuse=[False, False, True, False, True],
              baseline_correct_cold_seed_null_verified=True, old_and_new_cache_shards_preserved_per_phase=True,
              all_retained_cache_snapshot_sizes_and_hashes_verified_at_end=True,
              boundary='Previously repaired marker fixture is already correct at this task baseline; this is cache compatibility coverage, not a selected-bug reproduction. Same fixture bytes/driver/argv/output/cache path in every phase. No cache deletion, forced relink or mutation between upgrades. Binary identity and namespace guards may both reject stale proofs; no salt-only cause claim. Outside all45 performance counters.',
              recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
if prepare:
    declaration.update(status='baseline correct cold/seed/null proven; exact fixture frozen before candidate compatibility proof',
                       baseline_source=base_receipt['baseline_source'], baseline_binary_sha256=sha(baseline),
                       input_sha256=inputs, script_sha256=sha(__file__), reference_sha256=sha(reference),
                       reference_tool=reference_tool, reference_elf_projection=reference_proof,
                       baseline_preflight_directory=str(root))
    declaration_path.write_text(json.dumps(declaration, indent=2) + '\n')
else:
    report.update(qualified_source_commit=receipt['qualified_source_commit'], candidate_binary_sha256=sha(candidate),
                  source_guards_verified_at_start_and_end=True, candidate_correct_cold_and_upgrade_verified=True,
                  baseline_cache_unforced_rebuild_verified=True, candidate_null_reuse_verified=True)
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(report['status'])
