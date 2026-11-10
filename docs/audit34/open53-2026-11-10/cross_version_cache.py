#!/usr/bin/env python3
"""Unmeasured DEFSCRIPTT02 stale-output proof: BASELINE CANDIDATE OUTDIR [--prepare-only]."""
from pathlib import Path
import ast
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
from elf_oracles import elf

records = Path(__file__).resolve().parent
baseline, candidate, root = (Path(arg).resolve() for arg in sys.argv[1:4])
prepare = '--prepare-only' in sys.argv[4:]
root.mkdir(parents=True, exist_ok=True)
assert not (root / 'cache').exists(), 'Use a fresh directory; preserve earlier attempts.'
source = root / 'probe.s'
source.write_text('''.text
.globl _start
_start:
 xorl %edi,%edi
 leaq small_data+4(%rip),%rax
 leaq _edata(%rip),%rcx
 cmpq %rcx,%rax
 jbe 1f
 orl $1,%edi
1: leaq small_bss(%rip),%rax
 leaq __bss_start(%rip),%rcx
 cmpq %rcx,%rax
 jae 2f
 orl $2,%edi
2: movl $60,%eax
 syscall
.section .rodata.tab,"a"
.long 1
.data
.quad 1
.section .sdata,"aw"
.p2align 2
small_data: .long 5
.section .sbss,"aw",@nobits
.p2align 2
small_bss: .zero 4
.bss
.p2align 4
big_bss: .zero 32
.section .note.GNU-stack,"",@progbits
''')
script = root / 'insert.ld'
script.write_text('SECTIONS { .tab : { KEEP(*(.rodata.tab)) } } INSERT AFTER .rodata;\n')
obj, image, driver = root / 'probe.o', root / 'image', root / 'ld'
reference = root / 'reference'
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')

def sha(path):
    return hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()

def run(args, environment=env):
    result = subprocess.run(list(map(str, args)), cwd=root, env=environment, capture_output=True)
    assert result.returncode == 0, (args, result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace'))
    return (result.stdout + result.stderr).decode(errors='replace')

def facts(path):
    names = {'_edata', '__bss_start', 'small_data', 'small_bss', '_end'}
    return {s['name']: {k: s[k] for k in ('value', 'section', 'bind', 'type', 'visibility')}
            for s in elf(path)['symbols'] if s['table'] == '.symtab' and s['name'] in names}

def execute(path):
    result = subprocess.run([str(path)], cwd=root, env=env, capture_output=True)
    assert not result.stdout and not result.stderr
    return result.returncode

run(['clang', '-target', 'x86_64-linux-gnu', '-c', source, '-o', obj])
run(['/usr/bin/ld', '-T', script, obj, '-o', reference])
assert execute(reference) == 0, 'Independent GNU reference must satisfy both ranges.'
input_hashes = {p.name: sha(p) for p in (source, script, obj)}
base_receipt = json.loads((records / 'baseline-build-receipt.json').read_text())
assert base_receipt['baseline_ready'] and sha(baseline) == base_receipt['baseline_binary_sha256']
phases = []

def link(binary, cache_value, phase):
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    argv = [driver, '--no-fork', '--threads=1', '-T', script, obj, '-o', image, '--stats']
    text = run(argv, dict(env, BALD_CACHE=cache_value))
    result = {'phase': phase, 'binary_sha256': sha(binary), 'argv': list(map(str, argv)),
              'output_sha256': sha(image), 'null_link_reported': 'bald: null-link:' in text,
              'exit_status': execute(image), 'symbol_facts': facts(image), 'stats': text}
    phases.append(result)
    snapshots = root / 'images'
    snapshots.mkdir(exist_ok=True)
    shutil.copy2(image, snapshots / str(len(phases)))
    return result

if prepare:
    declared = link(baseline, '0', 'baseline5a exposes selected DEFSCRIPTT02')
    assert declared['exit_status'] == 3, declared
    report = {'status': 'baseline fixture validated; no candidate or performance acceptance',
              'selected_finding': 'A34-DEFSCRIPTT-02', 'baseline_source': base_receipt['baseline_source'],
              'baseline_binary_sha256': sha(baseline), 'input_sha256': input_hashes,
              'script_sha256': sha(Path(__file__)), 'reference_exit_status': 0,
              'reference_sha256': sha(reference), 'reference_symbol_facts': facts(reference),
              'reference_tool': run(['/usr/bin/ld', '--version']).splitlines()[0], 'phases': phases,
              'instrumented': False, 'required_candidate_exit_status': 0,
              'required_qualification': 'candidate fresh, baseline seed, baseline null reuse, candidate unforced rebuild, candidate null reuse; same argv/driver/shared cache; candidate rebuild bytes equal fresh bytes',
              'recorded_utc': datetime.datetime.now(datetime.timezone.utc).isoformat()}
else:
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert sha(candidate) == receipt['candidate_binary_sha256']
    declaration = json.loads((records / 'cache-upgrade-fixture.json').read_text())
    assert input_hashes == declaration['input_sha256'] and declaration['script_sha256'] == sha(Path(__file__))
    assert declaration['baseline_source'] == base_receipt['baseline_source']
    # Execute the actual harness guard functions without creating fixtures or counters.
    nodes = [n for n in ast.walk(ast.parse((records / 'measure.py').read_text()))
             if isinstance(n, ast.FunctionDef) and n.name in {'production_path', 'changed_production_paths', 'verify_snapshot'}]
    assert len(nodes) == 3
    namespace = dict(Path=Path, subprocess=subprocess, hashlib=hashlib, receipt=receipt, digest=sha)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(records / 'measure.py'), 'exec'), namespace)
    namespace['verify_snapshot']()
    fresh = link(candidate, '0', 'candidate fresh, cache disabled')
    assert fresh['exit_status'] == 0
    cache = str(root / 'cache')
    seed = link(baseline, cache, 'baseline seeds wrong output')
    assert seed['exit_status'] == 3 and not seed['null_link_reported']
    old_reuse = link(baseline, cache, 'baseline proves old null reuse')
    assert old_reuse['null_link_reported'] and old_reuse['exit_status'] == 3
    rebuilt = link(candidate, cache, 'candidate rejects old output and rebuilds unforced')
    assert not rebuilt['null_link_reported'] and rebuilt['exit_status'] == 0
    assert rebuilt['output_sha256'] == fresh['output_sha256']
    new_reuse = link(candidate, cache, 'candidate proves corrected null reuse')
    assert new_reuse['null_link_reported'] and new_reuse['exit_status'] == 0
    assert new_reuse['output_sha256'] == fresh['output_sha256']
    namespace['verify_snapshot']()
    report = {'status': 'passed', 'selected_finding': 'A34-DEFSCRIPTT-02',
              'qualified_source_commit': receipt['qualified_source_commit'],
              'baseline_source': base_receipt['baseline_source'],
              'baseline_binary_sha256': sha(baseline), 'candidate_binary_sha256': sha(candidate),
              'input_sha256': input_hashes, 'script_sha256': sha(Path(__file__)),
              'reference_exit_status': 0, 'reference_symbol_facts': facts(reference),
              'reference_tool': run(['/usr/bin/ld', '--version']).splitlines()[0],
              'phases': phases, 'instrumented': False,
              'source_guard_verified_at_start_and_end': True,
              'boundary': 'Separate from instruction controls. Executable identity and namespace guards may both reject old proofs; no salt-only causality claim.'}
assert all(sha(root / n) == h for n, h in input_hashes.items())
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
print(report['status'])
