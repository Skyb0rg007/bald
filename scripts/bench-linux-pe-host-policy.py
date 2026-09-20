#!/usr/bin/env python3
"""Screen PE host policies on Linux using generated COFF/CodeView workloads.

Provide baseline/routing/overlap/read release binaries in --work-dir. This
harness never executes target images. Every sample must reproduce both the
baseline image and PDB bytes. Inputs are warm and output artifacts are fresh.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import statistics
import subprocess

import bench_env
import bench_exec


def run(command):
    return subprocess.run(list(map(str, command)), check=True, capture_output=True, text=True).stdout


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def prepare(work, clang, ar):
    cases = []
    for arch, target in [('x64', 'x86_64-pc-windows-msvc'), ('arm64', 'aarch64-pc-windows-msvc')]:
        d = work / arch
        d.mkdir(exist_ok=True)
        sources = []
        for i in range(160):
            source = d / f'part{i}.c'
            source.write_text(f'volatile unsigned char data{i}[1048576] = {{{i+1}}};\n' +
                '\n'.join(f'__declspec(dllexport) int f{i}_{j}(int x) {{ return data{i}[(x+{j})&1023]+{j}; }}'
                          for j in range(80)))
            sources.append(source)
        def compile_source(src):
            run([clang, '-target', target, '-O1', '-g', '-gcodeview', '-ffreestanding',
                 '-c', src, '-o', src.with_suffix('.obj')])
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(compile_source, sources))
        for count, label in [(8, 'small'), (64, 'medium'), (160, 'large')]:
            objects = [src.with_suffix('.obj') for src in sources[:count]]
            archive = d / f'{label}.lib'
            archive.unlink(missing_ok=True)
            run([ar, 'rcs', archive, *objects])
            cases.append({'name': f'{arch}-{label}-archive', 'arch': arch,
                          'inputs': [str(archive)], 'roots': [f'f{i}_0' for i in range(count)],
                          'expected_exports': count * 80, 'minimum_image_bytes': count * 1048576, 'debug': True,
                          'input_bytes': archive.stat().st_size})
            if count in (8, 64):
                cases.append({'name': f'{arch}-{label}-direct', 'arch': arch,
                              'inputs': list(map(str, objects)), 'debug': True,
                              'expected_exports': count * 80, 'minimum_image_bytes': count * 1048576,
                              'input_bytes': sum(o.stat().st_size for o in objects)})
        tiny = d / 'tiny.c'
        tiny.write_text('__declspec(dllexport) int tiny(int x) { return x+1; }\n')
        run([clang, '-target', target, '-O1', '-c', tiny, '-o', tiny.with_suffix('.obj')])
        cases.append({'name': f'{arch}-tiny-direct', 'arch': arch,
                      'inputs': [str(tiny.with_suffix('.obj'))], 'debug': False,
                      'expected_exports': 1, 'minimum_image_bytes': 1,
                      'input_bytes': tiny.with_suffix('.obj').stat().st_size})
        print('Prepared', arch, flush=True)
    for case in cases:
        case['input_sha256'] = {p: sha(Path(p)) for p in case['inputs']}
    (work / 'cases.json').write_text(json.dumps(cases, indent=2) + '\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--work-dir', type=Path, required=True)
    p.add_argument('--prepare', action='store_true')
    p.add_argument('--runs', type=int, default=12)
    p.add_argument('--arms', nargs='+', default=['baseline', 'routing', 'overlap', 'read'])
    p.add_argument('--cases', nargs='*')
    p.add_argument('--result', type=Path)
    p.add_argument('--clang', default='/usr/lib/llvm-18/bin/clang')
    p.add_argument('--ar', default='/usr/lib/llvm-18/bin/llvm-ar')
    args = p.parse_args()
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    if args.prepare:
        prepare(work, args.clang, args.ar)
        return
    if (args.result is None or args.runs < 4 or args.runs % 4
            or len(args.arms) not in (2, 4) or args.arms[0] != 'baseline'):
        p.error('require --result, runs divisible by four, and two or four arms with baseline first')
    env = bench_env.controlled_environment()
    env['BALD_CACHE'] = '0'
    cases = json.loads((work / 'cases.json').read_text())
    if args.cases:
        cases = [case for case in cases if case['name'] in args.cases]
    result = {'host': platform.platform(), 'affinity': sorted(os.sched_getaffinity(0)),
              'load_start': os.getloadavg(), 'regime': 'fresh image/PDB, warm inputs, BALD_CACHE=0',
              'builds': {arm: {'path': str(work / arm), 'sha256': sha(work / arm)} for arm in args.arms},
              'cases': []}
    for case in cases:
        outputs = work / 'outputs' / case['name']
        outputs.mkdir(parents=True, exist_ok=True)
        image, pdb = outputs / 'image.dll', outputs / 'image.pdb'
        common = ['/dll', '/nodefaultlib', '/machine:' + case['arch'], '/out:' + str(image)]
        if case['debug']:
            common.extend(['/debug:full', '/pdb:' + str(pdb)])
        common.extend('/include:' + name for name in case.get('roots', []))
        common.extend(case['inputs'])
        paths = [image, pdb] if case['debug'] else [image]
        expected = None
        samples = {arm: [] for arm in args.arms}
        orders = []
        def sample(arm):
            nonlocal expected
            for path in paths:
                path.unlink(missing_ok=True)
            elapsed, code, drained, diagnostic = bench_exec.run(
                [str(work / arm), *common], cwd=work, environment=env)
            if code or not drained:
                raise RuntimeError(f"{case['name']}/{arm}: {diagnostic}")
            if image.stat().st_size < case['minimum_image_bytes']:
                raise RuntimeError(f"{case['name']}/{arm}: linked image omitted expected data")
            hashes = [sha(path) for path in paths]
            if expected is None:
                expected = hashes
                parsed = run(['llvm-readobj', '--file-headers', '--coff-exports', image])
                exports = re.findall(r'Name: (?:f[0-9]+_[0-9]+|tiny)\b', parsed)
                if len(exports) != case['expected_exports']:
                    raise RuntimeError(f"{case['name']}: incorrect export count {len(exports)}")
                if case['debug']:
                    run(['llvm-pdbutil', 'dump', '-summary', pdb])
            if hashes != expected:
                raise RuntimeError(f"{case['name']}/{arm}: output bytes differ")
            return elapsed
        for arm in args.arms:
            sample(arm)
        for round_index in range(args.runs):
            # Cyclic rotations plus reverse order balance position in blocks.
            offset = round_index % len(args.arms)
            order = args.arms[offset:] + args.arms[:offset]
            if (round_index // len(args.arms)) % 2:
                order = list(reversed(order))
            orders.append(order)
            for arm in order:
                samples[arm].append(sample(arm))
        row = dict(case, command_args=common, samples_ms=samples, schedule=orders,
                   median_ms={k: statistics.median(v) for k,v in samples.items()},
                   outputs={p.name: {'size': p.stat().st_size, 'sha256': sha(p)} for p in paths},
                   identical_outputs=True, comparisons={})
        for arm in args.arms[1:]:
            ratios = [b/a for b,a in zip(samples['baseline'], samples[arm])]
            rng = random.Random(0)
            boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
            row['comparisons'][arm] = {'paired_speedup': statistics.median(ratios),
                                       'interval_95pct': [boot[125], boot[4874]]}
        result['cases'].append(row)
        print(case['name'], {k: round(v, 2) for k,v in row['median_ms'].items()},
              row['comparisons'], flush=True)
        result['load_end'] = os.getloadavg()
        args.result.parent.mkdir(parents=True, exist_ok=True)
        args.result.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
