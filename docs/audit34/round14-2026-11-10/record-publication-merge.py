#!/usr/bin/env python3
"""Record a docs-only publication merged with independent post-checkpoint main."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess

records = Path(__file__).resolve().parent
root = records.parents[2]
git = lambda *args: subprocess.check_output(['git', *args], cwd=root, text=True).strip()
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
qualified = receipt['qualified_source_commit']
head, upstream = git('rev-parse', 'HEAD'), git('rev-parse', 'origin/main')
for commit in [head, upstream]:
    subprocess.run(['git', 'merge-base', '--is-ancestor', qualified, commit], cwd=root, check=True)
tree = ast.parse((records / 'prepare-candidate-build.py').read_text())
function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'production')
namespace = {}
exec(compile(ast.Module(body=[function], type_ignores=[]), '<production classifier>', 'exec'), namespace)
production = namespace['production']
def blobs(commit):
    output = subprocess.check_output(['git', 'ls-tree', '-rz', commit], cwd=root)
    result = {}
    for row in output.split(b'\0'):
        if row:
            metadata, name = row.split(b'\t', 1)
            if production(name.decode()):
                result[name.decode()] = metadata.decode()
    return result
assert blobs(head) == blobs(upstream), 'documentation publication changed upstream production'
working = git('diff', '--name-only', 'HEAD').splitlines()
untracked = git('ls-files', '--others', '--exclude-standard').splitlines()
assert not any(production(name) for name in working + untracked)
delta = [name for name in git('diff', '--name-only', qualified, upstream).splitlines() if production(name)]
binary = Path(receipt['candidate_binary'])
assert hashlib.file_digest(binary.open('rb'), 'sha256').hexdigest() == receipt['candidate_binary_sha256']
record = dict(status='passed', qualified_and_already_pushed_checkpoint=qualified,
              checked_head_before_record_commit=head, observed_origin_main=upstream,
              independent_post_checkpoint_commits=git('rev-list', '--reverse', qualified + '..' + upstream).splitlines(),
              independent_post_checkpoint_production_paths=delta,
              publication_production_equals_observed_upstream=True,
              local_publication_changed_no_production=True,
              qualified_candidate_sha256=receipt['candidate_binary_sha256'],
              boundary='Functional and performance acceptance remains bound to the qualified published checkpoint. Later independent upstream commits are listed, not claimed as newly qualified. This publication adds documentation and preserves the observed upstream production byte-for-byte.')
(records / 'post-qualification-publication.json').write_text(json.dumps(record, indent=2) + '\n')
print(json.dumps(record, indent=2))
