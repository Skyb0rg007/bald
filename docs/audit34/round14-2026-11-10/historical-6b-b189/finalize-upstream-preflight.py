#!/usr/bin/env python3
"""Finalize only after all uninstrumented declared upstream baseline packets pass."""
from pathlib import Path
import hashlib
import argparse
import json
import shutil
records = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--tag', required=True)
args = parser.parse_args()
assert args.tag and all(c.isalnum() or c in '-_.' for c in args.tag)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
baseline = json.loads((records / 'baseline-build-receipt.json').read_text())
main_path = Path('/tmp') / ('round14-baseline-' + args.tag + '-main38-preflight') / 'report.json'
main = json.loads(main_path.read_text())
assert len(main['cases']) == 38
assert all(case['baseline_links'] and case['baseline_matches_gnu_reference'] in [None, True]
           and case['baseline_matches_declared_reference'] in [None, True] for case in main['cases'].values())
assert main['binary_sha256']['baseline'] == baseline['baseline_binary_sha256']
shutil.copy2(main_path, records / 'baseline38-preflight.json')
supplement = json.loads((records / 'supplemental-baseline-preflight.json').read_text())
assert len(supplement['cases']) == 5 and supplement['baseline_binary_sha256'] == baseline['baseline_binary_sha256']
cache_path = Path('/tmp') / ('round14-cache-fixture-preflight-' + args.tag) / 'report.json'
cache = json.loads(cache_path.read_text())
assert cache['selected_finding'] == 'A34-FIXREGRESS11-02'
assert cache['baseline_source'] == baseline['baseline_source']
assert cache['baseline_binary_sha256'] == baseline['baseline_binary_sha256']
assert [phase['exit_status'] for phase in cache['phases']] == [1, 1, 1]
assert [phase['null_link_reported'] for phase in cache['phases']] == [False, False, True]
shutil.copy2(cache_path, records / 'cache-baseline-preflight.json')
fixture_path = records / 'cache-upgrade-fixture.json'
fixture = json.loads(fixture_path.read_text())
assert fixture['input_sha256'] == cache['input_sha256']
assert fixture['script_sha256'] == cache['script_sha256'] == sha(records / 'cross_version_cache.py')
assert fixture['reference_binary_sha256'] == cache['reference_binary_sha256']
for key in ['reference_sha256', 'reference_symbol_facts', 'reference_tool']:
    fixture[key] = cache[key]
fixture.update(status='Frozen native cache fixture: fresh upstream cold/seed/nullreuse1/1/1; GNUreference0; no candidate acceptance/counters',
               baseline_cold_seed_null_exit_statuses=[1, 1, 1], baseline_null_reuse=[False, False, True],
               preflight_report=str(cache_path))
fixture_path.write_text(json.dumps(fixture, indent=2) + '\n')
plan_path = records / 'performance-plan.json'
plan = json.loads(plan_path.read_text())
assert plan['main38_input_sha256'] == main['input_sha256']
assert all(sha(records / name) == digest for name, digest in plan['helper_sha256'].items())
plan.update(status='Exact43controls frozen; fresh upstream actualbaseline and all43unmeasuredlinks/oracles validated; no candidate counters')
plan['cache_upgrade_proof'].update(status='Fresh upstream baseline cold/seed/nullreuse1/1/1, actualGNUreference0; candidate acceptance pending',
                                   declaration_sha256=sha(fixture_path))
plan_path.write_text(json.dumps(plan, indent=2) + '\n')
assert sha(baseline['baseline_binary']) == baseline['baseline_binary_sha256']
print('All43upstreambaseline controls+cachefixture validated; unchanged workload/helper/budget policy; no candidate counters')
