#!/usr/bin/env python3
"""Unmeasured stale whole-output rejection proof: BASELINE CANDIDATE NEW_OUTDIR."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from elf_oracles import symbol_attrs

baseline, candidate, root = (Path(arg).resolve() for arg in sys.argv[1:])
root.mkdir(parents=True, exist_ok=True)
cache = root / 'cache'
assert not cache.exists(), 'Use a fresh output directory to retain failed attempts.'
source = root / 'probe.s'
source.write_text('.text\n.globl _start\n_start: ret\n.data\n.quad _DYNAMIC, _GLOBAL_OFFSET_TABLE_\n.section .note.GNU-stack,"",@progbits\n')
obj, image, driver = root / 'probe.o', root / 'image', root / 'ld'
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')

def run(command, environment=env):
    p = subprocess.run(list(map(str, command)), cwd=root, env=environment, capture_output=True)
    assert p.returncode == 0, (command, p.stdout.decode(errors='replace'), p.stderr.decode(errors='replace'))
    return (p.stdout + p.stderr).decode(errors='replace')

def sha(path):
    return hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()

run(['clang', '-target', 'x86_64-linux-gnu', '-c', source, '-o', obj])
reference = root / 'reference'
run(['/usr/bin/ld', '-pie', obj, '-o', reference])
expected_attrs = symbol_attrs(reference, ['_DYNAMIC', '_GLOBAL_OFFSET_TABLE_'])
assert set(expected_attrs) == {'_DYNAMIC', '_GLOBAL_OFFSET_TABLE_'}
phases = []

def link(binary, cache_value, phase):
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    text = run([driver, '--no-fork', '--threads=1', '-pie', obj, '-o', image, '--stats'], dict(env, BALD_CACHE=cache_value))
    result = {'phase': phase, 'binary_sha256': sha(binary), 'output_sha256': sha(image),
              'null_link_reported': 'bald: null-link:' in text,
              'symbol_attrs': symbol_attrs(image, expected_attrs), 'stats': text}
    phases.append(result)
    return result

fresh = link(candidate, '0', 'candidate fresh, cache disabled')
assert fresh['symbol_attrs'] == expected_attrs
seed = link(baseline, str(cache), 'baseline seeds old namespace')
assert seed['symbol_attrs'] != expected_attrs, 'Fixture must expose the corrected metadata.'
old_reuse = link(baseline, str(cache), 'baseline proves old null reuse')
assert old_reuse['null_link_reported']
rebuilt = link(candidate, str(cache), 'candidate rejects old full-output proof and rebuilds unforced')
assert not rebuilt['null_link_reported']
assert rebuilt['output_sha256'] == fresh['output_sha256']
assert rebuilt['symbol_attrs'] == expected_attrs
new_reuse = link(candidate, str(cache), 'candidate proves new null reuse')
assert new_reuse['null_link_reported']
assert new_reuse['output_sha256'] == fresh['output_sha256']
report = {'status': 'passed', 'instrumented': False, 'baseline_binary_sha256': sha(baseline),
          'candidate_binary_sha256': sha(candidate), 'input_sha256': sha(obj),
          'reference_tool': run(['/usr/bin/ld', '--version']).splitlines()[0],
          'reference_symbol_attrs': expected_attrs, 'phases': phases,
          'boundary': 'Unmeasured cross-version upgrade correctness proof. Executable identity and namespace guards may both reject stale proofs; this does not isolate the namespace salt effect. Separate from matched instruction controls.'}
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print('Cross-version baseline null reuse -> candidate rebuild -> candidate null reuse passed.')
