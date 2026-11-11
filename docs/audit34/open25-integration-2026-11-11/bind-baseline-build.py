#!/usr/bin/env python3
"""Bind a completed root build to the fixed task-start source; never build/run it."""
import argparse
import ast
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--facts', required=True)
args = parser.parse_args()
records = Path(__file__).resolve().parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
read = lambda p: json.loads(Path(p).read_text())
baseline_source = 'b2a585f2c796e052d0532d468a6ed53a03a2511e'
assert read(records / 'performance-plan.json')['frozen'] is False
previous = read(records / 'baseline-build-receipt.json')
assert previous['baseline_ready'] is False, 'The task baseline may be bound only once.'
facts_path = Path(args.facts).resolve(strict=True)
facts = read(facts_path)
assert facts['source'] == baseline_source
assert facts['profile'] == 'ci-test'
assert facts['build_command'] == ['cargo', 'build', '-p', 'bald', '--profile', 'ci-test']
assert facts.get('build_status', 'passed') == 'passed'
binary = Path(facts['binary']).resolve(strict=True)
assert binary.is_file() and binary.stat().st_mode & 0o111
assert sha(binary) == facts['binary_sha256'] and binary.stat().st_size == facts['binary_bytes']
log = Path(facts['build_log']).resolve(strict=True)
assert sha(log) == facts['build_log_sha256']
text = re.sub(r'\x1b\[[0-9;]*m', '', log.read_text(errors='replace'))
assert re.search(r'Finished\s+`ci-test`\s+profile\s+\[optimized', text), 'Require the completed optimized build log.'
assert not re.search(r'^error(?:\[|:)|No space left on device', text, re.M | re.I)
producer = Path(facts['worktree']).resolve(strict=True)
# The historical compiler prefix may be reused after this one-time binding.
# Preserve an independently guarded, byte-identical b2a585 source tree first.
work = Path(facts.get('immutable_worktree', facts['worktree'])).resolve(strict=True)
# A rejected cross-prefix Cargo artifact pool cannot become a second baseline
# merely by rebinding its same bytes. Recovery preserves the exact task source.
recovery = None
rejection_path = records / 'baseline-rejections.json'
if rejection_path.exists():
    rejection_registry = read(rejection_path)
    assert rejection_registry['fixed_baseline_source'] == baseline_source
    assert sha(binary) not in {row['binary_sha256'] for row in rejection_registry['rejections']}, 'Known rejected baseline bytes are never eligible.'
    supplied = facts['cache_contamination_recovery']
    cleanup_ref, build_ref = supplied['cleanup_receipt'], supplied['build_jsonl']
    assert sha(cleanup_ref['path']) == cleanup_ref['sha256']
    assert sha(build_ref['path']) == build_ref['sha256']
    cleanup = read(cleanup_ref['path'])
    assert cleanup['status'] == 'verified derivable cache removed' and cleanup['execute'] is True
    assert cleanup['protected_after_verified'] is True
    assert Path(cleanup['profile_root']).resolve() == Path(facts['cargo_target_dir']).resolve() / 'ci-test'
    removed = set(cleanup['removed'])
    suspects = {'bald_layout_segments', 'bald_layout_builtin_segments', 'bald_layout_script_segments'}
    for rejected in rejection_registry['rejections']:
        assert sha(rejected['receipt']) == rejected['receipt_sha256']
        history = read(rejected['receipt'])
        assert history['fixed_baseline_source'] == baseline_source
        for evidence in history['artifact_reuse_evidence']:
            if evidence['crate'] in suspects:
                assert set(evidence['wrong_prefix_artifact']['filenames']) <= removed, 'Every suspect reused library file must be removed before recovery.'
    first_party, fresh_layout = [], []
    for line in Path(build_ref['path']).read_text().splitlines():
        try:
            artifact = json.loads(line)
        except json.JSONDecodeError:
            continue
        if artifact.get('reason') != 'compiler-artifact':
            continue
        package = artifact.get('package_id', '')
        if package.startswith('path+file://') and '/crates/' in package:
            assert package.startswith('path+file://' + str(producer) + '/crates/'), ('Wrong first-party producer prefix', package)
            assert Path(artifact['target']['src_path']).is_relative_to(producer), artifact['target']['src_path']
            assert artifact['fresh'] is False, ('Full clean recovery must compile each first-party artifact freshly', package)
            first_party.append(artifact)
            if artifact['target']['name'] in suspects:
                assert artifact['fresh'] is False, 'Recovered layout libraries must compile freshly from the fixed producer source.'
                fresh_layout.append(artifact)
    assert {row['target']['name'] for row in fresh_layout} == suspects and first_party
    recovery = dict(status='verified clean same-source recovery',
                    rejected_registry=dict(path=str(rejection_path), sha256=sha(rejection_path)),
                    cleanup_receipt=cleanup_ref, build_jsonl=build_ref,
                    first_party_artifact_rows_checked=len(first_party),
                    all_first_party_source_prefixes_match_producer=True,
                    all_first_party_artifacts_compiled_fresh=True,
                    freshly_compiled_layout_artifacts=fresh_layout,
                    boundary='Fixed b2 source and all performance contracts are unchanged. Prior invalid bytes/logs remain retained; this receipt binds only a new clean private CLI.')
catalog_path = records / 'baseline-source-manifest.json'
catalog = read(catalog_path)
assert catalog['baseline_source'] == baseline_source
node = next(n for n in ast.parse((records / 'prepare-candidate-build.py').read_text()).body
            if isinstance(n, ast.FunctionDef) and n.name == 'production')
namespace = {}
exec(compile(ast.Module(body=[node], type_ignores=[]), '<full production classifier>', 'exec'), namespace)
production = namespace['production']
files = catalog['full_production_file_sha256']
for tree in {producer, work}:
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=tree, text=True).strip() == baseline_source
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=tree, text=True).strip() == catalog['baseline_tree']
    tracked = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', 'HEAD'], cwd=tree, text=True).splitlines()
    assert {name for name in tracked if production(name)} == set(files)
    changed = subprocess.check_output(['git', 'diff', '--name-only', 'HEAD'], cwd=tree, text=True).splitlines()
    changed += subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard'], cwd=tree, text=True).splitlines()
    assert not [name for name in changed if production(name)], ('Baseline production source differs at binding', str(tree))
    assert all(sha(tree / name) == digest for name, digest in files.items()), str(tree)
if facts.get('built_binary'):
    assert sha(facts['built_binary']) == facts['binary_sha256']
environment = facts['build_environment']
assert environment['CARGO_PROFILE_CI_TEST_DEBUG'] == '0' and environment['CARGO_INCREMENTAL'] == '0'
assert facts['compiler'] and facts['cargo']
receipt = dict(previous, baseline_ready=True, baseline_binary=str(binary),
               baseline_binary_sha256=sha(binary), baseline_binary_bytes=binary.stat().st_size,
               baseline_worktree=str(work), baseline_worktree_production_clean=True,
               baseline_build_producer_worktree=str(producer),
               baseline_build_producer_source_verified_at_binding=baseline_source,
               baseline_build_producer_production_file_count=len(files),
               baseline_build_producer_source_catalog_sha256=sha(catalog_path),
               baseline_build_producer_reuse_policy='Historical producer prefix verified at binding. It may be reused afterward; ongoing baseline guards bind the separate immutable baseline_worktree and private baseline CLI, not the producer prefix.',
               baseline_production_file_sha256=files, baseline_source_catalog_sha256=sha(catalog_path),
               build_command=facts['build_command'], build_environment=environment,
               compiler_version=facts['compiler'], cargo_version=facts['cargo'], profile=facts['profile'],
               cargo_target_dir=facts['cargo_target_dir'], environment_script=facts['environment_script'],
               build_log=str(log), build_log_sha256=sha(log),
               root_build_facts=dict(path=str(facts_path), sha256=sha(facts_path)),
               status='Completed root optimized build bound to immutable fixed b2a585 source and private CLI bytes; fresh preflights still required.',
               recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
if recovery is not None:
    receipt['clean_rebuild_provenance'] = recovery
(records / 'baseline-build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
extension_path = records / 'baseline-build-inputs-extension.json'
extension = read(extension_path)
assert extension['baseline_source'] == baseline_source and extension['full_production_file_sha256'] == files
extension['baseline_binary_sha256'] = sha(binary)
extension_path.write_text(json.dumps(extension, indent=2) + '\n')
for name in ['incremental-performance-plan.json', 'common-archive-performance-plan.json']:
    path = records / name
    plan = read(path)
    assert plan['baseline_source'] == baseline_source
    plan['baseline_sha256'] = sha(binary)
    path.write_text(json.dumps(plan, indent=2) + '\n')
for path in [*records.glob('open53-*-input-receipt.json'), records / 'loong-input-receipt.json']:
    spec = read(path)
    spec.update(baseline=str(binary), baseline_source=baseline_source, baseline_sha256=sha(binary))
    path.write_text(json.dumps(spec, indent=2) + '\n')
plan_path = records / 'performance-plan.json'
plan = read(plan_path)
plan['baseline_binary_sha256'] = sha(binary)
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
print('Bound actual completed b2a585 build:', sha(binary), '; no build, test, link or counters executed.')
