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
