#!/usr/bin/env python3
"""Verify the explicit late-production boundary; preserve the original45 claim."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import datetime

ROOT = Path('/workspace/bald')
REPORT = Path(__file__).resolve().parent.parent
LATE = REPORT / 'late-main'
OLD = '28d38d8f293f5acab434b02239ec381c2983bab4'
MERGED = 'b4c10080bc8994e2cc1dd1b536575b5b09e214b4'
ALLOWED = {'Cargo.lock', 'crates/bald-elf-replace/Cargo.toml',
           'crates/bald-elf-replace/src/tables.rs'}

def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()

def read(path):
    return json.loads(Path(path).read_text())

def sha(path):
    return hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()

node = next(n for n in ast.parse((REPORT / 'prepare-candidate-build.py').read_text()).body
            if isinstance(n, ast.FunctionDef) and n.name == 'production')
namespace = {}
exec(compile(ast.Module(body=[node], type_ignores=[]), '<frozen classifier>', 'exec'), namespace)
production = namespace['production']
head = git('rev-parse', 'HEAD')
git('merge-base', '--is-ancestor', MERGED, head)
assert {p for p in git('diff', '--name-only', OLD, MERGED).splitlines() if production(p)} == ALLOWED
assert not [p for p in git('diff', '--name-only', MERGED, head).splitlines() if production(p)]
build = read(LATE / 'build-receipt.json')
assert build['source'] == MERGED and build['candidate_build_status'] == 'ready'
assert build['profile'] == 'ci-test' and build['all_first_party_source_prefixes_verified']
files = build['full_production_file_sha256']
assert {p for p in git('ls-tree', '-r', '--name-only', head).splitlines() if production(p)} == set(files)
for name, digest in files.items():
    assert sha(ROOT / name) == digest
    assert hashlib.sha256(subprocess.check_output(['git', 'show', head + ':' + name], cwd=ROOT)).hexdigest() == digest
assert not [p for p in git('ls-files', '--others', '--exclude-standard').splitlines() if production(p)]
binary = Path(build['candidate_binary'])
assert sha(binary) == build['candidate_binary_sha256'] and binary.stat().st_nlink == 1
canonical = read(REPORT / 'canonical-harness-source-manifest.json')['file_sha256']
assert len(canonical) == 52 and all(sha(ROOT / p) == digest for p, digest in canonical.items())
maintenance = read(REPORT / 'helper-fixture-maintenance-declaration.json')
assert len(maintenance) == 6 and all(sha(ROOT / p) == d['adapted_sha256'] for p, d in maintenance.items())
original = read(REPORT / 'candidate-build-receipt.json')['production_file_sha256']
preserved = {p: digest for p, digest in original.items() if p != 'Cargo.lock'}
assert len(preserved) == 49 and all(files.get(p) == digest for p, digest in preserved.items())
functional = read(LATE / 'functional43.json')
cases = functional['cases']
assert len(cases) == 43 and all(c['status'] == 'passed' and c['rc'] == 0 for c in cases)
assert functional['binary_sha256'] == build['candidate_binary_sha256']
selected = {(f['suite'], m) for f in read(REPORT / 'scope.json')['findings'] for m in f['methods']}
assert len(selected) == 31 and selected <= {(c['suite'], c['method']) for c in cases}
performance = read(LATE / 'incremental44.json')
assert performance['candidate_source'] == MERGED and performance['baseline_source'] == OLD
assert performance['status'] == 'accepted' and performance['collected_traces'] == 6
assert performance['paired_median_percent'] < 1 and performance['outputs_byte_identical']
assert performance['all_six_independent_oracles_passed']
assert performance['source_and_binary_guards_verified_before_after_every_arm']
assert performance['binary_sha256']['candidate'] == build['candidate_binary_sha256']
qualified = read(REPORT / 'qualified-28d-final-evidence/performance45-results.json')
assert qualified['status'] == 'accepted' and qualified['workload_count'] == 45
assert qualified['qualified_source_commit'] == OLD
final = read(REPORT / 'qualified-28d-final-evidence/final-evidence.json')
assert final['status'] == 'all actual qualification gates verified; publication still pending'
inputs = [LATE / n for n in ['build-receipt.json', 'functional43.json', 'incremental44.json', 'source-manifests.json']]
inputs += [REPORT / 'qualified-28d-final-evidence' / n for n in ['final-evidence.json', 'performance45-results.json']]
result = dict(status='passed', checked_head=head, production_source=MERGED,
              full45_qualified_source=OLD, full45_baseline=qualified.get('baseline_source_commit'),
              late_production_delta=sorted(ALLOWED), unchanged_task_nonlock_paths=len(preserved),
              complete_production_files=len(files), original_canonical_suites=len(canonical),
              late_exact_methods=len(cases), selected_findings=len(selected),
              late_parent_ir_increase_percent=performance['paired_median_percent'],
              late_outputs_byte_identical=True, private_binary_sha256=sha(binary),
              input_sha256={str(p.relative_to(REPORT)): sha(p) for p in inputs},
              verifier_sha256=sha(__file__), recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              boundary='Full45/173-per-profile/1126-helper evidence remains at28d. Late merged production passes separate43-method and incremental44 checks. Later publication adds tests/docs only; full production blobs and canonical52 are unchanged.',
              ci_dispatched=False)
(LATE / 'publication-boundary.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result))
