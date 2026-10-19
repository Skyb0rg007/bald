#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Compare SDK or corpus instruction/size reports; do not gate noisy wall times."""
import argparse
import json
from pathlib import Path
from wasm_measure import regressions
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('before', type=Path)
p.add_argument('after', type=Path)
p.add_argument('--instruction-ratio', type=float, default=1.03)
p.add_argument('--size-ratio', type=float, default=1.0)
p.add_argument('--before-linker', default='bald')
p.add_argument('--after-linker', default='bald')
a = p.parse_args()
def cases(path, linker):
    report = json.loads(path.read_text())
    runs = report.get('runs', report.get('cases'))
    if not runs:
        p.error('report has no cases: '+str(path))
    result = {run['case']: run['results'][linker] for run in runs}
    if len(result) != len(runs):
        p.error('duplicate case names: '+str(path))
    return result
failures = regressions(cases(a.before, a.before_linker), cases(a.after, a.after_linker), a.instruction_ratio, a.size_ratio)
for failure in failures:
    print(failure)
raise SystemExit(bool(failures))
