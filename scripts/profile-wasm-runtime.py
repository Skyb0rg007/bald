#!/usr/bin/env python3
"""Profile captured Wasm final links; keep runtime checks outside measurements.

Uses the manifests consumed by the Wasm scorecard. Requires Linux perf and
llvm-cxxfilt. Wall timings are separate from cycle sampling. Raw profiles stay
in the new output directory, while results.json contains compact summaries.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time

from bench_env import controlled_environment, thread_command


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, env, **kwargs):
    return subprocess.run(command, env=env, check=True, **kwargs)


def samples(path, binary):
    """Period-weighted user cycles, with disjoint attribution by stack frame.

Only function owners are matched, not names appearing in generic arguments.
Unwinding/inlining can hide owners; these are approximate CPU shares, not wall
fractions. Broad input parsing includes Bald's relocation/metadata decoding.
"""
    groups = [
        ('validation', ('bald_wasm_validate', 'wasmparser::validator')),
        ('input_parsing', ('bald_wasm_parse::', 'bald_wasm_input_relocs::')),
        ('names_metadata', ('cpp_demangle::', 'bald_wasm_function_names::',
                            'bald_wasm_metadata::')),
        ('reachability', ('bald_wasm_reachability::', 'bald_wasm_gc::')),
        ('layout_emission', ('bald_wasm_image', 'bald_wasm_patch::',
                             'bald_wasm_memory::', 'bald_wasm_emit::')),
        ('resolution', ('bald_wasm_resolution::', 'bald_wasm_select::',
                        'bald_wasm_archive_resolve::', 'bald_wasm_definitions::')),
    ]
    totals, top = Counter(), Counter()
    count = total = parser_self = parser_stack = unknown = 0
    for block in path.read_text().split('\n\n'):
        lines = block.splitlines()
        if not lines or not lines[0].startswith(binary.name[:15] + ' '):
            continue
        period = int(lines[0].split()[2])
        frames = [re.sub(r'^\s*[a-f0-9]+\s+', '', line).rsplit(' (', 1)[0]
                  for line in lines[1:]]
        owners = [frame.lstrip('<') for frame in frames]
        count += 1
        total += period
        if not owners or owners[0] == '[unknown]':
            unknown += period
        if owners:
            top[frames[0]] += period
            parser_self += period * owners[0].startswith('wasmparser::')
        parser_stack += period * any(f.startswith('wasmparser::') for f in owners)
        for group, prefixes in groups:
            if any(f.startswith(prefixes) for f in owners):
                totals[group] += period
                break
        else:
            totals['other'] += period
    if not count or not total:
        raise ValueError('no linker samples; inspect perf logs and thread names')
    percent = lambda value: round(100 * value / total, 3)
    return {'samples': count, 'sampled_cycles': total,
            'cpu_percent': {name: percent(value) for name, value in totals.items()},
            'wasmparser_self_percent': percent(parser_self),
            'wasmparser_stack_percent': percent(parser_stack),
            'unknown_leaf_percent': percent(unknown),
            'top_self': [{'symbol': name, 'percent': percent(value)}
                         for name, value in top.most_common(20)]}


def checks(case, output, env):
    for check in case.get('checks', []):
        command = [arg.replace('{output}', str(output)) for arg in check['command']]
        result = subprocess.run(command, env=env, input=check.get('stdin'),
                                text=True, capture_output=True)
        if result.returncode != check.get('returncode', 0):
            raise RuntimeError(f'runtime check failed: {command}: {result.stderr}')
        if 'stdout' in check and result.stdout != check['stdout']:
            raise RuntimeError(f'runtime stdout mismatch: {command}')
        if any(part not in result.stdout for part in check.get('contains', [])):
            raise RuntimeError(f'runtime output missing required text: {command}')


def snapshot(arguments):
    paths = {Path(arg) for arg in arguments if not arg.startswith('-') and Path(arg).is_file()}
    directories = [Path(arg[2:]) for arg in arguments if arg.startswith('-L') and len(arg) > 2]
    directories += [Path(arguments[i + 1]) for i, arg in enumerate(arguments[:-1]) if arg == '-L']
    for directory in directories:
        paths.update(p for p in directory.iterdir() if p.is_file() and p.suffix in ('.a', '.so'))
    return {str(path.resolve()): digest(path) for path in sorted(paths)}


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--replay':
        job = json.loads(Path(sys.argv[2]).read_text())
        for _ in range(job['repetitions']):
            Path(job['output']).unlink(missing_ok=True)
            run(job['command'], job['environment'], stdout=subprocess.DEVNULL)
        return
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--binary', type=Path, required=True)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--case', action='append', required=True)
    p.add_argument('--threads', default='auto,1', help='comma-separated counts or auto')
    p.add_argument('--samples', type=int, default=31)
    p.add_argument('--profile-seconds', type=float, default=3)
    a = p.parse_args()
    if a.samples < 3 or a.profile_seconds <= 0:
        p.error('need at least 3 samples and a positive profile duration')
    modes = [0 if t == 'auto' else int(t) for t in a.threads.split(',')]
    if any(t < 0 for t in modes):
        p.error('thread counts cannot be negative')
    manifest = json.loads(a.manifest.read_text())
    cases = [c for c in manifest['cases'] if c['name'] in a.case]
    if {c['name'] for c in cases} != set(a.case):
        p.error('requested case missing from manifest')
    binary = a.binary.resolve()
    env = controlled_environment()
    env.update(manifest.get('environment', {}))
    directory = a.directory.resolve()
    directory.mkdir()  # Refuse to overwrite earlier measurements.
    hashes = {str(binary): digest(binary), str(a.manifest.resolve()): digest(a.manifest)}
    report = {'binary': str(binary), 'profiler_sha256': digest(__file__),
              'commit': subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], text=True).strip(), 'environment': {
        k: v for k, v in env.items() if k.startswith(('BALD_', 'RAYON_')) or k == 'LC_ALL'},
        'affinity': sorted(os.sched_getaffinity(0)), 'uname': list(os.uname()),
        'scope': 'warm filesystem; fresh process/output; native captured inputs; '
                 'compiler and runtime checks excluded',
        'perf': {'event': 'cycles:u', 'period': 2000000, 'dwarf_stack_bytes': 16384},
        'cases': []}
    for case in cases:
        for threads in modes:
            label = str(threads) if threads else 'auto'
            work = directory / f'{case["name"]}-{label}'
            work.mkdir()
            output = work / 'out.wasm'
            arguments = thread_command(case['arguments']['bald'], threads)
            if '-o' in arguments:
                p.error('manifest arguments must omit the output path')
            hashes.update(snapshot(arguments))
            command = [str(binary), *arguments, '-o', str(output)]
            for _ in range(3):
                output.unlink(missing_ok=True)
                run(command, env, stdout=subprocess.DEVNULL)
            checks(case, output, env)
            expected = digest(output)
            elapsed = []
            for _ in range(a.samples):
                output.unlink()
                started = time.perf_counter_ns()
                run(command, env, stdout=subprocess.DEVNULL)
                elapsed.append((time.perf_counter_ns() - started) / 1e6)
                if digest(output) != expected:
                    raise RuntimeError('output changed between timed runs')
            trace = work / 'trace.json'
            run([*command, '--time-trace=' + str(trace)], env, stdout=subprocess.DEVNULL)
            phases = {e['name']: e['dur'] / 1000 for e in json.loads(trace.read_text())['traceEvents']
                      if e.get('ph') == 'X'}
            job = work / 'job.json'
            repetitions = max(10, round(a.profile_seconds * 1000 / statistics.median(elapsed)))
            job.write_text(json.dumps({'command': command, 'environment': env,
                                       'repetitions': repetitions, 'output': str(output)}))
            data = work / 'perf.data'
            with (work / 'perf.log').open('w') as log:
                run(['perf', 'record', '-q', '-e', 'cycles:u', '-c', '2000000',
                     '--call-graph', 'dwarf,16384', '-o', str(data), '--', sys.executable,
                     str(Path(__file__).resolve()), '--replay', str(job)], env, stderr=log)
            raw = work / 'stacks.raw'
            with raw.open('w') as out, (work / 'decode.log').open('w') as log:
                run(['perf', 'script', '--no-inline', '-i', str(data), '-F',
                     'comm,pid,period,event,ip,sym,dso'], env, stdout=out, stderr=log)
            stacks = work / 'stacks.txt'
            with raw.open() as inp, stacks.open('w') as out:
                run(['llvm-cxxfilt'], env, stdin=inp, stdout=out)
            if digest(output) != expected:
                raise RuntimeError('profile run changed output')
            row = {'name': case['name'], 'threads': label, 'command': command,
                   'wall_ms': {'median': statistics.median(elapsed), 'min': min(elapsed),
                               'max': max(elapsed), 'samples': elapsed},
                   'trace_phase_ms': phases, 'output_bytes': output.stat().st_size,
                   'output_sha256': expected, 'runtime_checks': len(case.get('checks', [])),
                   'profile_repetitions': repetitions, **samples(stacks, binary)}
            report['cases'].append(row)
            print(case['name'], label, round(row['wall_ms']['median'], 2),
                  row['cpu_percent'], flush=True)
            (directory / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    for path, expected in hashes.items():
        if digest(path) != expected:
            raise RuntimeError('input or binary changed during profiling: ' + path)
    report['input_sha256'] = hashes
    report['status'] = 'passed'
    (directory / 'results.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
