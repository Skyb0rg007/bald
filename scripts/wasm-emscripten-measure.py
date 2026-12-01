#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Internal Emscripten linker wrapper for matched-input instruction measurements."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import statistics
import subprocess
import tempfile
from wasm_measure import measure

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--bald', required=True)
p.add_argument('--lld', required=True)
p.add_argument('--report', type=Path, required=True)
p.add_argument('--samples', type=int, required=True)
p.add_argument('args', nargs=argparse.REMAINDER)
a = p.parse_args()
args = a.args[1:] if a.args[:1] == ['--'] else a.args
bald_flags = ['-flavor', 'wasm'] if Path(a.bald).name in ('bald', 'bald.exe') else []
expanded = []
for arg in args:
    expanded.extend(shlex.split(Path(arg[1:]).read_text()) if arg.startswith('@') else [arg])
if '-o' not in expanded or os.environ.get('BALD_EMCC_USE_REFERENCE') == '1':
    reference = os.environ.get('BALD_EMCC_USE_REFERENCE') == '1'
    tool = a.lld if reference else a.bald
    os.execv(tool, [tool, *([] if reference else bald_flags), *args])
output = Path(expanded[expanded.index('-o')+1])
report = json.loads(a.report.read_text())
results = {name: {'instructions': [], 'counter_running_percent': [], 'elapsed_seconds': []} for name in ['bald', 'lld']}
env = {**os.environ, 'LC_ALL': 'C', 'BALD_THREADS': '2'}
# Both linkers receive precisely the SDK's arguments and response files. Each
# sample removes the output; no persistent ThinLTO cache is configured here.
with tempfile.TemporaryDirectory(prefix='bald-emcc-perf-') as tmp:
    for tool, flags in [(a.bald, bald_flags), (a.lld, [])]:
        if tool == a.bald and report.get('lto') and report.get('package_llvm_version'):
            selected = subprocess.run([tool, *flags, *args, '--verbose'], check=True,
                                      env=env, text=True, capture_output=True)
            assert 'bald-wasm: using LTO backend' in selected.stderr, selected.stderr
            report['packaged_backend_verified'] = True
        else:
            subprocess.run([tool, *flags, *args], check=True, env=env)
    results = measure({'bald': [a.bald, *bald_flags, *args], 'lld': [a.lld, *args]},
                      output, a.samples, env)
    if os.environ.get('BALD_WASM_CAPTURE'):
        import shutil
        capture = Path(os.environ['BALD_WASM_CAPTURE']) / os.environ.get('BALD_EMCC_CASE', 'link')
        capture.mkdir(parents=True, exist_ok=True)
        for name, tool, flags in [('bald', a.bald, bald_flags), ('lld', a.lld, [])]:
            extra = ['--time-trace='+str(capture/'phases.json')] if name == 'bald' and os.environ.get('BALD_WASM_PHASE_TRACE') else []
            subprocess.run([tool, *flags, *args, *extra], check=True, env=env)
            shutil.copy2(output, capture/(name+'.wasm'))
        captured = []
        for index, arg in enumerate(expanded):
            path = Path(arg)
            if not arg.startswith('-') and path.is_file() and path != output:
                destination = capture/(str(index)+'-'+path.name)
                shutil.copy2(path, destination)
                captured.append({'argument': index, 'path': str(destination.resolve())})
        (capture/'invocation.json').write_text(json.dumps({'arguments': expanded, 'captured': captured}, indent=2)+'\n')
    # Emscripten must postprocess bald's output regardless of sample order.
    subprocess.run([a.bald, *bald_flags, *args], check=True, env=env)
for result in results.values():
    result['median_elapsed_seconds'] = statistics.median(result['elapsed_seconds'])
    result['median_instructions'] = statistics.median(result['instructions'])
report['bald_sha256'] = hashlib.sha256(Path(a.bald).read_bytes()).hexdigest()
report['bald_dispatch_flags'] = bald_flags
report['lld_version'] = subprocess.check_output([a.lld, '--version'], text=True).strip()
report['runs'].append({'case': os.environ.get('BALD_EMCC_CASE'), 'arguments': expanded,
                       'results': results,
                       'bald_over_lld_elapsed': results['bald']['median_elapsed_seconds']/results['lld']['median_elapsed_seconds'],
                       'bald_over_lld': results['bald']['median_instructions']/results['lld']['median_instructions']})
a.report.write_text(json.dumps(report, indent=2)+'\n')
