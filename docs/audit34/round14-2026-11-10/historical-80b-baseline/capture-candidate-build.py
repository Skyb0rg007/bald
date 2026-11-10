#!/usr/bin/env python3
"""Capture an already completed frozen optimized build: IMMUTABLE_BINARY_PATH."""
from pathlib import Path
import ast
import datetime
import hashlib
import json
import shutil
import subprocess
import sys

records = Path(__file__).resolve().parent
receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
work = Path(receipt['candidate_worktree'])
binary = Path(sys.argv[1])
assert not binary.exists()
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
# Use exactly the source guard executed by the measurement harness.
nodes = [n for n in ast.walk(ast.parse((records / 'measure.py').read_text()))
         if isinstance(n, ast.FunctionDef) and n.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
assert len(nodes) == 3
namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, json=json, receipt=receipt, digest=sha)
exec(compile(ast.Module(body=nodes, type_ignores=[]), str(records / 'measure.py'), 'exec'), namespace)
namespace['verify_snapshot']()
assert not subprocess.check_output(['git', 'status', '--porcelain'], cwd=work, text=True).strip()
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
assert sha(baseline['baseline_binary']) == baseline['baseline_binary_sha256']
shutil.copy2('/tmp/bald-audit34-baseline-target/ci-test/bald', binary)
binary.chmod(0o555)
receipt.update(candidate_build_status='ready', candidate_binary=str(binary), candidate_binary_sha256=sha(binary),
               candidate_binary_bytes=binary.stat().st_size,
               candidate_binary_version=subprocess.check_output([str(binary), '--version'], text=True).splitlines()[0],
               build_log_sha256=sha(receipt['build_log']),
               recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
               snapshot_matches_main_production_at_build_end=True,
               build_end_main_head=receipt['qualified_source_commit'],
               measurement_status='Immutable optimized build facts only; no performance acceptance.')
(records / 'candidate-build-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps({'source': receipt['qualified_source_commit'], 'binary': str(binary), 'sha256': receipt['candidate_binary_sha256'], 'production_paths': len(receipt['production_file_sha256']), 'full_build_end_guards': 'passed'}))
