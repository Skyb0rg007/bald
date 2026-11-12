#!/usr/bin/env python3
"""Independently verify complete reports against positive raw parent Ir traces."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('primary', type=Path)
p.add_argument('supplemental', type=Path)
p.add_argument('output', type=Path)
p.add_argument('--raw-primary', type=Path, help='Relocated directory of primary raw trace files')
p.add_argument('--raw-supplemental', type=Path, help='Relocated directory of supplemental raw trace files')
a = p.parse_args()
here = Path(__file__).resolve().parent
primary = json.loads(a.primary.read_text())
supplemental = json.loads(a.supplemental.read_text())
receipt = json.loads((here / 'candidate-build-receipt.json').read_text())
expected = set(json.loads((here / 'performance-attempt1-78a.json').read_text())['primary_cases'])
assert len(expected) == 21
assert set(primary['controls']) == set(primary['cases']) == expected
assert primary['harness_sha256'] == '2c0b2c7496099f9f392fd113d7bdc1176c9b8577cb732b428003a4af9c331974'
assert primary['policy']['instruction_increase_limit_percent'] == 1
assert primary['policy']['strict_less_than'] and primary['policy']['parent_instructions_only']
assert supplemental['policy']['strict_instruction_increase_limit_percent'] == 1
assert supplemental['policy']['child_instructions_excluded']
for report in [primary, supplemental]:
    assert report['status'] == 'passed'
    assert report['source_commits'] == {
        'baseline': '2e24b60d549a0c35e23a04d3e4854d1c3d60dc44',
        'candidate': receipt['source_commit'],
    }
    assert report['binary']['candidate']['sha256'] == receipt['sha256']
    assert report['binary']['baseline']['sha256'] == '0cb4505c1e322e54a83e0a7a50e789a25e85225b26b4d7f02a2102331f410916'
    assert report['policy']['pairs'] == ['AB', 'BA', 'AB']

seen = set()
def check(name, case, raw_root):
    counts = {}
    for arm in ['baseline', 'candidate']:
        traces = case['traces'][arm]
        assert len(traces) == 3, (name, arm)
        counts[arm] = []
        for trace in traces:
            command = trace['command']
            assert '--trace-children=no' in command
            assert '--threads=1' in command
            raw = next(arg.split('=', 1)[1] for arg in command if arg.startswith('--callgrind-out-file='))
            if raw_root:
                raw = str(raw_root / Path(raw).name)
            assert raw not in seen
            seen.add(raw)
            data = Path(raw).read_bytes()
            assert hashlib.sha256(data).hexdigest() == trace['trace_sha256']
            count = re.search(rb'^summary:\s*(\d+)\s*$', data, re.M)
            assert count and int(count[1]) > 0
            assert int(count[1]) == trace['instructions']
            counts[arm].append(int(count[1]))
    changes = [(new / old - 1) * 100 for old, new in zip(counts['baseline'], counts['candidate'])]
    assert changes == case['paired_instruction_changes_percent']
    median = statistics.median(changes)
    assert median == case['median_instruction_change_percent'] and median < 1
    return dict(paired_changes_percent=changes, median_change_percent=median, positive_traces=6)

review = {}
exceptions = {'elf-partial-symbols4000', 'gnu-pe-sections4000-no-imports',
              'gnu-pe-symbols4000-data-imports1', 'gnu-pe-symbols4000-data-imports128'}
for name, case in primary['cases'].items():
    assert case['passed'] and case['normalized_equality']
    if name not in exceptions:
        assert case['byte_equality']
    if name.startswith('gnu-pe-'):
        flags = case['allowed_idata_flags']
        assert flags['candidate'] == flags['baseline'] & ~0x80000000
    if name in {'elf-warm-static', 'elf-cached-layout256'}:
        for arm in ['baseline', 'candidate']:
            for trace in case['traces'][arm]:
                witness = trace['cache_witness']
                if name == 'elf-warm-static':
                    assert witness['null_link']
                    before, after = bytes.fromhex(witness['header_before']), bytes.fromhex(witness['header_after'])
                    assert before[:8] == after[:8] == b'BALDHCE\0'
                    assert before[44:60] == after[44:60] and any(after[44:60])
                else:
                    assert not witness['null_link'] and max(witness['reused_layout_groups']) > 0
    review[name] = check(name, case, a.raw_primary)
assert supplemental['control'] == 'gnu-partial-symbols4000'
assert supplemental['raw_byte_equality'] and supplemental['exact_defined_global_names']
review[supplemental['control']] = check(supplemental['control'], supplemental, a.raw_supplemental)
assert len(review) == 22 and len(seen) == 132
result = dict(status='passed', source=receipt['source_commit'], binary_sha256=receipt['sha256'],
              controls=22, positive_raw_traces=132, strict_median_increase_limit_percent=1,
              worst_control=max(review, key=lambda name: review[name]['median_change_percent']), cases=review)
a.output.write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps({k: v for k, v in result.items() if k != 'cases'}))
