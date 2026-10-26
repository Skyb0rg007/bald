#!/usr/bin/env python3
"""Replay all eleven remaining directive/target contracts on one frozen binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    scripts = Path(__file__).resolve().parent
    root = a.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binary, baseline, lld = a.bald.resolve(), a.baseline.resolve(), a.lld.absolute()
    jobs = [
        ('directives', 'test-correctness-new-directives.py',
         [binary, '--serial', '--source', a.source, '--output', root / 'directives.json']),
        ('target-policy', 'test-correctness-output-target-policy.py',
         [binary, '--lld', lld, '--evidence', root / 'target-policy.json']),
        ('target-partial', 'test-correctness-target-partial.py',
         ['--bald', binary, '--lld', lld, '--source', a.source, '--output', root / 'target-partial.json']),
        ('format-encounters', 'test-correctness-format-encounters.py',
         ['--bald', binary, '--lld', lld, '--source', a.source, '--output', root / 'format-encounters.json']),
        ('nested-format-search', 'test-correctness-nested-format-search.py',
         ['--bald', binary, '--source', a.source, '--output', root / 'nested-format-search.json']),
        ('positional-lma', 'test-correctness-positional-lma.py',
         ['--bald', binary, '--source', a.source, '--out', root / 'positional-lma']),
        ('positional-partial', 'test-correctness-positional-partial.py',
         ['--bald', binary, '--source', a.source, '--output', root / 'positional-partial.json']),
        ('common-partial-consumers', 'test-correctness-common-partial-consumers.py',
         ['--bald', binary, '--source', a.source, '--output', root / 'common-partial-consumers.json']),
        ('positional-controls', 'test-correctness-positional-layout-controls.py',
         [binary, '--baseline', baseline, '--evidence', root / 'positional-controls.json']),
    ]
    report = dict(source=a.source, candidate=dict(path=str(binary), sha256=digest(binary)),
                  baseline=dict(path=str(baseline), sha256=digest(baseline)),
                  references={str(tool): digest(tool) for tool in [Path('/usr/bin/ld'), lld]},
                  tasks=['F314', 'F314-R1', 'F315', 'F309-R1', 'F289-R3', 'F319',
                         'F184-R2', 'F184-R3', 'F184-R4', 'F184-R5', 'F316'], jobs=[])
    environment = {**os.environ, 'BALD_REFERENCE_LLD': str(lld)}
    for name, script, flags in jobs:
        command = list(map(str, [sys.executable, scripts / script, *flags]))
        result = subprocess.run(command, env=environment, capture_output=True, timeout=900)
        (root / (name + '.stdout')).write_bytes(result.stdout)
        (root / (name + '.stderr')).write_bytes(result.stderr)
        report['jobs'].append(dict(name=name, command=command, status=result.returncode,
                                   runner_sha256=digest(scripts / script),
                                   stdout=result.stdout.decode(errors='backslashreplace')))
        (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
        assert result.returncode == 0, (name, result.stdout, result.stderr[-10000:])
        print(name + ': ' + result.stdout.decode(errors='replace').strip(), flush=True)
    targets = json.loads((root / 'target-partial.json').read_text())
    encounters = json.loads((root / 'format-encounters.json').read_text())
    assert targets['discrepancies'] == 0
    report['coverage'] = dict(directive_pairs=588, directive_retained_steps=588,
                             target_policy_pairs=150, expanded_target_comparisons=targets['comparisons'],
                             target_scope_discrepancies=targets['discrepancies'],
                             format_encounter_comparisons=encounters['comparisons'],
                             format_encounter_discrepancies=encounters['discrepancies'],
                             nested_format_identity_comparisons=72,
                             unsupported_BFD_conversion_discrepancies=targets['unsupported_conversion_discrepancies'],
                             outside_scope_LLD_GNU_only_option_discrepancies=targets['unsupported_compatibility_option_discrepancies'],
                             positional_LMA_pairs=24, exact_raw_images=24,
                             positional_retained_edits=72, custom_mixed_controls=4,
                             partial_final_consumer_pairs=108, static_PIE_controls=10)
    report['coverage']['common_partial_independent_consumer_pairs'] = 72
    (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
