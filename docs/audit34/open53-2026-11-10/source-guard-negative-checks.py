"""Read-only tests of actual guard; --clean-fixture uses a synthetic receipt."""
from pathlib import Path
import ast
import copy
import datetime
import hashlib
import json
import subprocess
import sys

root = Path(__file__).resolve().parent
script = root / 'measure.py'
wanted = {'production_path', 'changed_production_paths', 'verify_snapshot'}
nodes = [node for node in ast.walk(ast.parse(script.read_text()))
         if isinstance(node, ast.FunctionDef) and node.name in wanted]
assert len(nodes) == 3
receipt = json.loads((root / 'candidate-build-receipt.json').read_text())
digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
fixture = '--clean-fixture' in sys.argv
path_type = Path
if fixture:
    # Never touch root's ongoing source edits or claim a new binary build.
    clean = Path('/tmp/recent100-perf-build')
    receipt = copy.deepcopy(receipt)
    receipt['qualified_source_commit'] = subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=clean, text=True).strip()
    path_type = lambda value: clean if str(value) == '/workspace/bald' else Path(value)
env = dict(Path=path_type, subprocess=subprocess, hashlib=hashlib,
           receipt=receipt, digest=digest)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(script), 'exec'), env)
if fixture:
    names = env['changed_production_paths'](clean, receipt['qualified_source_commit'])
    receipt['production_file_sha256'] = {
        name: digest(clean / name) if (clean / name).exists() else None for name in names}
env['verify_snapshot']()
results = {}
first = next(iter(receipt['production_file_sha256']))
adapter = 'crates/bald-llvm-lto/adapter/selection.h'
assert adapter in receipt['production_file_sha256']

def reject(name, mutate):
    original = {key: env[key] for key in ('receipt', 'changed_production_paths', 'digest')}
    env['receipt'] = copy.deepcopy(receipt)
    mutate()
    try:
        env['verify_snapshot']()
    except AssertionError as error:
        results[name] = {'rejected': True, 'reason': str(error)}
    else:
        raise AssertionError('guard failed to reject ' + name)
    finally:
        env.update(original)

reject('omitted_receipt_path', lambda: env['receipt']['production_file_sha256'].pop(first))
reject('omitted_compiled_adapter_header', lambda: env['receipt']['production_file_sha256'].pop(adapter))
reject('unexpected_receipt_path', lambda: env['receipt']['production_file_sha256'].update(
    {'crates/fabricated/src/lib.rs': '0' * 64}))
original_changed = env['changed_production_paths']

def extra_path(path):
    env['changed_production_paths'] = lambda tree, commit=None: (
        original_changed(tree, commit) | ({path} if commit is None else set()))

for name, path in (
    ('unexpected_rust_input', 'crates/fabricated/src/lib.rs'),
    ('unexpected_adapter_input', 'crates/bald-llvm-lto/adapter/fabricated.h'),
    ('changed_included_runtime_data', 'crates/bald-lto-runtime-symbols/runtime-data/profiles.txt'),
    ('changed_standalone_Rust_shim', 'crates/bald-run-wrapper/shim/bald-wrapper.rs'),
    ('unexpected_root_cargo_configuration', '.cargo/config.toml'),
):
    assert env['production_path'](path)
    reject(name, lambda path=path: extra_path(path))
for name, path in (('working_tree_byte_digest_change', first), ('adapter_byte_digest_change', adapter)):
    reject(name, lambda path=path: env.update(
        digest=lambda observed: '0' * 64 if str(observed).endswith(path) else digest(observed)))
report = {
    'status': 'passed', 'qualified_source_commit': receipt['qualified_source_commit'],
    'production_path_count': len(receipt['production_file_sha256']),
    'harness_sha256': digest(script), 'fixture_only_not_binary_qualification': fixture,
    'method': 'Execute actual guard AST functions read-only; mutate receipts or observations in memory.',
    'checks': results, 'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
name = 'source-guard-extension-preflight.json' if fixture else 'source-guard-negative-checks.json'
(root / name).write_text(json.dumps(report, indent=2) + '\n')
print(report['qualified_source_commit'], report['production_path_count'], len(results), 'negative checks passed')
