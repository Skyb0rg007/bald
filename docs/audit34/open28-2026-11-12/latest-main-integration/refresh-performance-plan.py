#!/usr/bin/env python3
"""Refresh preparation identities only; forbidden after the counter gate freezes."""
from pathlib import Path
import hashlib
import json

records = Path(__file__).resolve().parent
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
plan_path = records / 'performance-plan.json'
plan = json.loads(plan_path.read_text())
assert plan['frozen'] is False, 'Preserve a complete frozen attempt before any preparation mutation.'
lineage = json.loads((records / 'helper-lineage.json').read_text())
helpers = sorted(str(p.relative_to(records)) for p in records.rglob('*.py'))
assert set(row['name'] for row in lineage['helpers']) <= set(helpers)
assert len(set(helpers)) == len(helpers)
plan['helper_sha256'] = {name: sha(records / name) for name in helpers}
metadata = ['scope.json', 'coff-input-timestamps.json', 'loong-input-receipt.json',
            'open53-longname-archive-diagnostic-input-receipt.json',
            'open53-cpp-archive-diagnostic-input-receipt.json', 'open53-lto512-diagnostic-input-receipt.json',
            'baseline38-preflight.json', 'supplemental-baseline-preflight.json',
            '43-matched-warm-context-preflight.json', 'cache-upgrade-fixture.json',
            'incremental-performance-plan.json', 'incremental-baseline-preflight.json',
            'common-archive-performance-plan.json', 'common-archive-baseline-preflight.json',
            'common-archive-candidate-preflight.json', 'baseline-source-manifest.json', 'canonical-harness-source-manifest.json', 'functional-plan.json', 'preservation-plan.json', 'prerequisite-evidence.json', 'functional-case-environment.json']
for name in ['incremental-performance-plan.json', 'common-archive-performance-plan.json']:
    path = records / name
    supplement = json.loads(path.read_text())
    supplement['helper_sha256'] = {helper: sha(records / helper) for helper in supplement['helper_sha256']}
    path.write_text(json.dumps(supplement, indent=2) + '\n')
for name in ['helper-maintenance/source-adapters.json','helper-maintenance/optional_imports.original.rs','helper-maintenance/optional_imports.adapted.rs', 'canonical-reference-oracle/declaration.json','canonical-reference-oracle/original-audit44-coffharness.rs','canonical-reference-oracle/corrected-audit44-coffharness.rs','canonical-reference-oracle/reference-matrix.json', 'wasm-performance-plan.json', 'wasm-candidate-preflight.json', 'baseline-rejections.json', 'rejected-baseline-cache-contamination/rejection.json']:
    if (records / name).exists():
        metadata.append(name)
plan['metadata_sha256'] = {name: sha(records / name) for name in metadata if (records / name).exists()}
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
print('Preparation identities refreshed; helpers', len(helpers), 'existing metadata', len(plan['metadata_sha256']), '; counters remain closed.')
