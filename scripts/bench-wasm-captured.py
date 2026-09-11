#!/usr/bin/env python3
"""Compare two bald binaries on an Emscripten invocation captured by wasm-emscripten-measure.py."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
from wasm_measure import measure


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture', type=Path, required=True)
    p.add_argument('--before', type=Path, required=True)
    p.add_argument('--after', type=Path, required=True)
    p.add_argument('--backend', type=Path, required=True)
    p.add_argument('--samples', type=int, default=5)
    p.add_argument('--report', type=Path, required=True)
    a = p.parse_args()
    if a.samples < 1: p.error('--samples must be positive')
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
        results = measure(commands, output, a.samples, {**os.environ, 'RAYON_NUM_THREADS': '2'}, rss_samples=a.samples)
    assert results['before']['output_sha256'] == results['after']['output_sha256'], 'link output changed'
    report = {'scope': 'identical captured inputs; warm filesystem; fresh outputs; separate counters, time and RSS',
              'samples': a.samples, 'cpu_affinity': sorted(os.sched_getaffinity(0)),
              'binary_sha256': {name: hashlib.sha256(binary.read_bytes()).hexdigest() for name, binary in binaries.items()},
              'captured_input_sha256': inputs, 'arguments': args, 'results': results}
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(json.dumps(report, indent=2)+'\n')
    for name, result in results.items():
        print(name, {key: value for key, value in result.items() if key.startswith('median')}, flush=True)


if __name__ == '__main__': main()
