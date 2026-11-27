#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Compare two bald binaries on an Emscripten invocation captured by wasm-emscripten-measure.py."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
import tempfile
from wasm_measure import measure

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture', type=Path, required=True)
    p.add_argument('--before', type=Path, required=True)
    p.add_argument('--after', type=Path, required=True)
    p.add_argument('--backend', type=Path, required=True)
    p.add_argument('--samples', type=int, default=5)
    p.add_argument('--report', type=Path, required=True)
    p.add_argument('--thin-cache', choices=['cold', 'warm'], help='measure a separate persistent ThinLTO cache for each binary')
    p.add_argument('--min-worker-phases', type=int, default=0, help='verify this many LTO rounds before measuring')
    a = p.parse_args()
    if a.samples < 1: p.error('--samples must be positive')
    if a.min_worker_phases < 0: p.error('--min-worker-phases must be nonnegative')
    invocation = json.loads((a.capture/'invocation.json').read_text())
    args = invocation['arguments']
    inputs = {}
    for item in invocation['captured']:
        path = Path(item['path'])
        args[item['argument']] = str(path)
        inputs[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    binaries = {'before': a.before.resolve(), 'after': a.after.resolve()}
    with tempfile.TemporaryDirectory(prefix='bald-captured-perf-') as temporary:
        output = Path(temporary)/'out.wasm'
        args[args.index('-o')+1] = str(output)
        commands = {name: [str(binary), *args, '--lto-backend='+str(a.backend.resolve())] for name, binary in binaries.items()}
        env = {**os.environ, 'BALD_THREADS': '2'}
        caches = {name: Path(temporary)/(name+'-cache') for name in commands}
        if a.thin_cache:
            if any(arg.startswith('--thinlto-cache-dir') for arg in args):
                p.error('capture already specifies a ThinLTO cache')
            for name, command in commands.items():
                command.append('--thinlto-cache-dir='+str(caches[name]))
        phases = {}
        if a.min_worker_phases:
            for name, command in commands.items():
                trace = Path(temporary)/(name+'-phases.json')
                subprocess.run(command+['--time-trace='+str(trace)], check=True, env=env)
                phases[name] = json.loads(trace.read_text())
                count = sum(e.get('name') == 'wasm-lto-adapter' for e in phases[name]['traceEvents'])
                assert count >= a.min_worker_phases, (name, count)
        def snapshot():
            return {name: {x.name: {'sha256': hashlib.sha256(x.read_bytes()).hexdigest(),
                                  'mtime_ns': x.stat().st_mtime_ns}
                           for x in cache.glob('llvmcache-*')} for name, cache in caches.items()}
        if a.thin_cache == 'warm':
            for command in commands.values():
                subprocess.run(command, check=True, env=env)
        cache_before = snapshot()
        def prepare(name, metric, sample):
            if a.thin_cache == 'cold':
                shutil.rmtree(caches[name], ignore_errors=True)
        results = measure(commands, output, a.samples, env, rss_samples=a.samples, prepare=prepare)
        cache_after = snapshot()
        if a.thin_cache == 'warm':
            assert all(cache_before.values()), 'warm run did not populate object caches'
            assert cache_before == cache_after, 'warm links rewrote cached objects'
        if a.thin_cache == 'cold':
            assert all(cache_after.values()), 'cold run did not populate object caches'

    assert results['before']['output_sha256'] == results['after']['output_sha256'], 'link output changed'
    report = {'scope': 'identical captured inputs; warm filesystem; fresh outputs; separate counters, time and RSS',
              'backend': str(a.backend.resolve()),
              'thin_cache': a.thin_cache, 'cache_before': cache_before, 'cache_after': cache_after,
              'phase_validation': phases, 'min_worker_phases': a.min_worker_phases,
              'samples': a.samples, 'cpu_affinity': sorted(os.sched_getaffinity(0)),
              'binary_sha256': {name: hashlib.sha256(binary.read_bytes()).hexdigest() for name, binary in binaries.items()},
              'captured_input_sha256': inputs, 'arguments': args, 'results': results}
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(report, indent=2)+'\n')
    for name, result in results.items():
        print(name, {key: value for key, value in result.items() if key.startswith('median')}, flush=True)


if __name__ == '__main__': main()
