"""Functional-only dense-GOT cache proof in a private copied-input namespace."""
from pathlib import Path
import ast
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
from loong_got_oracle import check

records = Path(__file__).resolve().parent
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
assert receipt['candidate_build_status'] == 'ready'
binary = Path(receipt['candidate_binary'])
root = Path(sys.argv[1]).resolve()
root.mkdir(exist_ok=False)
source = Path('/tmp/open53-loong-near-got-diagnostic/cross-input-section.o')
declaration = json.loads((records / 'loong-near-got-input-receipt.json').read_text())
case = next(item for item in declaration['cases'] if item['shape'] == 'cross-input-section')
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
assert sha(source) == case['input_sha256']
copied = root / 'cross-input-section.o'
shutil.copy2(source, copied)
assert not source.samefile(copied) and sha(copied) == sha(source)
driver = root / 'ld.lld'
driver.symlink_to(binary)
image = root / 'image'
command = [str(driver), '--no-fork', '--threads=1', '-static', '--no-relax',
           str(copied), '-o', str(image), '--stats']
env = dict(os.environ, BALD_CACHE=str(root / 'cache'), RAYON_NUM_THREADS='1',
           LANG='C', LC_ALL='C', TZ='UTC')
nodes = [node for node in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(node, ast.FunctionDef) and node.name in
          {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'actual-source-guard', 'exec'), namespace)

def guard():
    namespace['verify_snapshot']()
    assert sha(binary) == receipt['candidate_binary_sha256']
    assert sha(source) == sha(copied) == case['input_sha256']

guard()
phases = []
for name in ('cold link', 'unforced same-argument cache reuse'):
    process = subprocess.run(command, cwd=root, env=env, capture_output=True)
    text = (process.stdout + process.stderr).decode(errors='replace')
    assert process.returncode == 0, text
    oracle = check(image)
    assert oracle['got_size'] == 8192 and oracle['pairs'] == 1024
    phases.append({'phase': name, 'command': command, 'output_sha256': sha(image),
                   'null_link_reported': 'bald: null-link:' in text,
                   'oracle': oracle, 'stats': text})
assert not phases[0]['null_link_reported'] and phases[1]['null_link_reported']
assert phases[0]['output_sha256'] == phases[1]['output_sha256']
guard()
report = {'status': 'passed', 'instrumented': False,
          'boundary': 'Functional cache validation only; not a 44th performance workload.',
          'qualified_source_commit': receipt['qualified_source_commit'],
          'binary_sha256': receipt['candidate_binary_sha256'],
          'copied_object_sha256': sha(copied), 'original_frozen_object_unchanged': True,
          'distinct_input_inode_and_private_cache_namespace': True,
          'source_guards_verified_at_start_and_end': True, 'phases': phases,
          'script_sha256': sha(Path(__file__)),
          'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print('dense-GOT private cold/null cache proof passed')
