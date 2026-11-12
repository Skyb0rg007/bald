#!/usr/bin/env python3
"""Supplemental GNU -r symbol4000 control; does not alter the primary21 plan."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys

p = argparse.ArgumentParser(description=__doc__)
for name in ('baseline', 'candidate', 'input', 'output'):
    p.add_argument(name, type=Path)
p.add_argument('--baseline-source')
p.add_argument('--candidate-source')
a = p.parse_args()
root = a.output.resolve()
assert not root.exists(), 'Use a fresh evidence directory.'
root.mkdir(parents=True)
shutil.copyfile(__file__, root / 'measurement-harness.py')
obj = root / 'symbols.o'
shutil.copyfile(a.input, obj)
sha = lambda f: hashlib.sha256(Path(f).read_bytes()).hexdigest()
bins = dict(baseline=a.baseline.resolve(), candidate=a.candidate.resolve())
identity = {arm:dict(path=str(path), sha256=sha(path)) for arm,path in bins.items()}
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LC_ALL='C', TZ='UTC')
valgrind = shutil.which('valgrind') or '/workspace/.bald-tools/valgrind/usr/bin/valgrind'
if '/workspace/.bald-tools/valgrind/' in valgrind:
    env['VALGRIND_LIB'] = '/workspace/.bald-tools/valgrind/usr/libexec/valgrind'
report = dict(status='measuring', control='gnu-partial-symbols4000', primary_plan_unchanged=True,
              source_commits=dict(baseline=a.baseline_source,candidate=a.candidate_source),
              binary=identity, input_origin=str(a.input.resolve()), input_sha256=sha(obj),
              harness_sha256=sha(__file__), policy=dict(pairs=['AB','BA','AB'],
              strict_instruction_increase_limit_percent=1, threads=1, caches=False,
              child_instructions_excluded=True), traces=dict(baseline=[],candidate=[]))
def save():
    (root / 'results.json').write_text(json.dumps(report,indent=2)+'\n')
def failure(kind, value, trace):
    report.update(status='failed', failure=dict(type=kind.__name__,detail=str(value)))
    save()
    sys.__excepthook__(kind,value,trace)
sys.excepthook = failure
save()
expected = sorted(['_start',*[f'f{i}' for i in range(4000)]])
output_hashes = set()
for pair,order in enumerate([['baseline','candidate'],['candidate','baseline'],['baseline','candidate']]):
    for arm in order:
        assert sha(bins[arm]) == identity[arm]['sha256'] and sha(obj) == report['input_sha256']
        folder = root / arm
        folder.mkdir(exist_ok=True)
        driver = folder / 'ld'
        if not driver.exists():
            driver.symlink_to(bins[arm])
        image = root / 'image'
        image.unlink(missing_ok=True)
        trace = root / f'{pair}-{arm}.callgrind'
        cmd = [valgrind,'--tool=callgrind','--trace-children=no',f'--callgrind-out-file={trace}',
               str(driver),'--no-fork','--threads=1','-r',str(obj),'-o',str(image)]
        run = subprocess.run(cmd,cwd=root,env=env,capture_output=True,timeout=600)
        (root / f'{pair}-{arm}.stderr').write_bytes(run.stderr)
        assert run.returncode == 0, (cmd,run.returncode,run.stderr.decode(errors='replace'))
        count = re.search(r'^summary:\s*(\d+)\s*$',trace.read_text(),re.M)
        assert count and int(count[1])>0
        nm = subprocess.check_output(['llvm-nm','-g','--defined-only',str(image)],env=env,text=True)
        assert sorted(line.split()[-1] for line in nm.splitlines()) == expected
        (root / f'{pair}-{arm}.symbols').write_text(nm)
        digest = sha(image)
        output_hashes.add(digest)
        assert len(output_hashes)==1, 'GNU unchanged partial-link output differs'
        report['traces'][arm].append(dict(instructions=int(count[1]),output_sha256=digest,
             trace_sha256=sha(trace),command=cmd))
        save()
changes = [(b['instructions']/old['instructions']-1)*100
           for old,b in zip(report['traces']['baseline'],report['traces']['candidate'])]
median = statistics.median(changes)
assert all(sha(path)==identity[arm]['sha256'] for arm,path in bins.items())
report.update(status='passed' if median<1 else 'rejected', paired_instruction_changes_percent=changes,
              median_instruction_change_percent=median, raw_byte_equality=True,
              exact_defined_global_names=True, measured_trace_count=6)
save()
print(f'gnu-partial-symbols4000 {median:+.6f}%',flush=True)
raise SystemExit(0 if median<1 else 1)
