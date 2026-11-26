#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Synthetic element, instruction or recursive-type pipeline benchmark; reuses the GC object fixtures."""
import argparse
import hashlib
import json
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path
import os

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")

from script_support import load_script


def objects(gc, fixture, count, workload):
    if workload == 'types':
        for name in ['struct-types', 'recursive-types', 'subtypes']:
            types = []
            for i in range(count):
                if name == 'struct-types':
                    types.append(gc.STRUCT)
                elif name == 'recursive-types':
                    types.append(b'\x4e\x02\x5f\x01' + gc.ref(2*i+1) + b'\x00\x5f\x01' + gc.ref(2*i) + b'\x00')
                else:
                    parent = b'\x00' if i % 32 == 0 else b'\x01' + gc.leb(i-1)
                    types.append(b'\x50' + parent + gc.STRUCT)
            index = count * (2 if name == 'recursive-types' else 1)
            types.append(gc.func(results=[gc.I32]))
            body = gc.Body().op(b'\x41\x2a').end()
            yield name, fixture.object(name, types, [('result', index, body)])
        return
    if workload == 'instructions':
        patterns = {
            'scalar-body': b'\x41\x01\x41\x02\x6a\x1a',
            'control-body': b'\x02\x40\x41\x00\x0d\x00\x0b',
            'simd-body': b'\xfd\x0c' + bytes(16) + b'\x1a',
        }
        for name, pattern in patterns.items():
            body = gc.Body().op(b'\x41\x00\xfb\x00').index(6, 0).op(b'\x1a')
            body.op(pattern * count).op(b'\x41\x2a').end()
            yield name, fixture.object(name, [gc.STRUCT, gc.func(results=[gc.I32])], [('result', 1, body)])
        return
    for nested in [False, True]:
        name = 'arrays' if nested else 'structs'
        body = gc.Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1)
        if nested:
            body.op(b'\x41\x00\xfb\x0b').index(6, 0).end()
            ty = gc.ARRAY
            expr = b'\x41\x28\x41\x02\x6a\xfb\x08\x00\x01\x0b'
        else:
            body.op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
            ty = gc.STRUCT
            expr = b'\x41\x2a\xfb\x00\x00\x0b'
        obj = fixture.object(name, [ty, b'\x5e' + gc.ref(0) + b'\x01', gc.func(results=[gc.I32])], [('result', 2, body)], elements=[b'\x05' + gc.ref(0) + gc.leb(count) + expr * count])
        yield name, obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', type=Path, required=True)
    parser.add_argument('--after', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--count', type=int, default=100_000)
    parser.add_argument('--samples', type=int, default=31)
    parser.add_argument('--workload', choices=['elements', 'instructions', 'types'], default='elements')
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    # This fixture module takes its linker argument from argv on import.
    argv = sys.argv
    sys.argv = [argv[0], str(args.after)]
    gc = load_script('test-wasm-gc.py', 'gc_fixtures')
    sys.argv = argv
    fixture = gc.GcTests()
    fixture.dir = args.directory
    rows = []
    for name, obj in objects(gc, fixture, args.count, args.workload):
        commands = {}
        hashes = {}
        rss = {}
        samples = {label: [] for label in ['before', 'after', 'control']}
        for label, binary in [('before', args.before), ('after', args.after), ('control', args.before)]:
            output = args.directory / label / f'{name}.wasm'
            output.parent.mkdir(exist_ok=True)
            cmd = [str(binary.resolve()), '--threads=1', '--no-entry', '--export=result', str(obj), '-o', str(output)]
            commands[label] = cmd
            subprocess.run(cmd, check=True, capture_output=True)
            hashes[label] = hashlib.sha256(output.read_bytes()).hexdigest()
            fixture.execute(output)
        assert len(set(hashes.values())) == 1, hashes
        rng = random.Random(417)
        for _ in range(args.samples):
            labels = list(samples)
            rng.shuffle(labels)
            for label in labels:
                Path(commands[label][-1]).unlink(missing_ok=True)
                start = time.perf_counter_ns()
                subprocess.run(commands[label], check=True, capture_output=True)
                samples[label].append((time.perf_counter_ns() - start) / 1e9)
        for label in samples:
            rss[label] = []
            for _ in range(3):
                run = subprocess.run(['/usr/bin/time', '-f', '%M', *commands[label]], check=True, capture_output=True, text=True)
                rss[label].append(int(run.stderr.strip().splitlines()[-1]))
        medians = {key: statistics.median(value) for key, value in samples.items()}
        rows.append(dict(case=name, workload=args.workload, count=args.count, commands=commands, sha256=hashes, elapsed_samples=samples, medians=medians, rss_kib=rss, runtime='result() == 42 for all three outputs'))
        print(name, medians, flush=True)
    (args.directory / 'results.json').write_text(json.dumps(rows, indent=2) + '\n')


if __name__ == '__main__':
    main()
