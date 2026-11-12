#!/usr/bin/env python3
"""Verify a documentation-only publication against the qualified build inputs."""
import ast
import datetime
import hashlib
import json
from pathlib import Path
import subprocess

records = Path(__file__).resolve().parent
root = Path('/workspace/bald')
git = lambda *args: subprocess.check_output(['git', *args], cwd=root, text=True).strip()
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
extension = json.loads((records / 'baseline-build-inputs-extension.json').read_text())
qualified = receipt['qualified_source_commit']
head = git('rev-parse', 'HEAD')
subprocess.run(['git', 'merge-base', '--is-ancestor', qualified, head], cwd=root, check=True)

# Reuse the exact expanded classifier without executing the build preparer.
tree = ast.parse((records / 'prepare-candidate-build.py').read_text())
function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'production')
namespace = {}
exec(compile(ast.Module(body=[function], type_ignores=[]), '<production classifier>', 'exec'), namespace)
production = namespace['production']

def blobs(commit):
    output = subprocess.check_output(['git', 'ls-tree', '-rz', commit], cwd=root)
    result = {}
    for row in output.split(b'\0'):
        if not row:
            continue
        metadata, raw_name = row.split(b'\t', 1)
        name = raw_name.decode()
        if production(name):
            result[name] = metadata.split()[2].decode()
    return result

expected = dict(extension['full_production_file_sha256'])
for name, digest in receipt['production_file_sha256'].items():
    if digest is None:
        expected.pop(name, None)
    else:
        expected[name] = digest
qualified_blobs, published_blobs = blobs(qualified), blobs(head)
assert set(expected) == set(qualified_blobs) == set(published_blobs)
assert qualified_blobs == published_blobs, 'publication changed a qualified production input'
assert all(sha(root / name) == digest for name, digest in expected.items())
untracked = git('ls-files', '--others', '--exclude-standard').splitlines()
assert not [name for name in untracked if production(name)], 'untracked production inputs'
assert sha(receipt['candidate_binary']) == receipt['candidate_binary_sha256']
result = {
    'status': 'passed',
    'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'qualified_source_commit': qualified,
    'checked_head_before_guard_record_commit': head,
    'observed_origin_main': git('rev-parse', 'origin/main'),
    'full_production_path_count': len(expected),
    'production_delta_path_count': len(receipt['production_file_sha256']),
    'production_delta_manifest_sha256': receipt['production_manifest_sha256'],
    'full_production_manifest_sha256': hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest(),
    'qualified_and_publication_git_blobs_identical': True,
    'workspace_file_hashes_match_qualified_inputs': True,
    'candidate_binary_sha256': receipt['candidate_binary_sha256'],
    'boundary': 'This record is added afterward under docs; it does not alter any qualified production input.',
}
(records / 'publication-guard.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2))
