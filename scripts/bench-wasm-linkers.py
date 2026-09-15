#!/usr/bin/env python3
"""Replay an explicit multi-linker Wasm manifest, checking outputs before timing.

No flag guessing: each case supplies exact per-linker arguments and runtime
checks. Unsupported commands and invalid outputs are recorded, never timed as
wins. Reuses wasm_measure's alternating whole-process measurements. Compile or
capture inputs separately; see results/wasm-2026-09-13/wild-coverage.md.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import subprocess

import bench_env
import bench_manifest
from wasm_measure import measure


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_files(files):
    for path, expected in files.items():
        if digest(path) != expected:
            raise RuntimeError(f'input or tool changed: {path}')


def expand(command, output, threads):
    return [arg.replace('{output}', str(output)).replace('{threads}', str(threads))
            for arg in command if threads or arg != '--threads={threads}']


def checked_run(command, env, **kwargs):
    try:
        result = subprocess.run(command, env=env, capture_output=True, text=True,
                                timeout=120, **kwargs)
        return {'returncode': result.returncode, 'stdout': result.stdout,
                'stderr': result.stderr}
    except subprocess.TimeoutExpired:
        return {'returncode': None, 'stdout': '', 'stderr': 'timeout after 120 seconds'}


def warmup(command, output, env, count):
    for _ in range(count):
        output.unlink(missing_ok=True)
        subprocess.run(command, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def preflight(command, checks, output, threads, env, readobj, max_data_segments=None, debug_policy="forbid"):
    output.unlink(missing_ok=True)
    result = {'link': checked_run(command, env), 'checks': []}
    if result['link']['returncode'] != 0:
        return {**result, 'status': 'link-failed'}
    sections = checked_run([str(readobj), '--sections', str(output)], env)
    result['sections'] = {**sections, 'stdout': '\n'.join(re.findall(
        r'^    (?:Type|Size|Offset|Name):.*$', sections['stdout'], re.MULTILINE))}
    has_debug = '.debug_' in sections['stdout']
    if (sections['returncode'] != 0 or (debug_policy == 'forbid' and has_debug)
            or (debug_policy == 'require' and not has_debug)):
        return {**result, 'status': 'output-policy-failed'}
    segment_bytes = [int(n) for n in re.findall(
        r'Segment \{\s*Size: (\d+)', sections['stdout'])]
    result['data_segments'] = len(segment_bytes)
    result['data_bytes'] = sum(segment_bytes)
    if max_data_segments is not None and len(segment_bytes) > max_data_segments:
        return {**result, 'status': 'output-policy-failed'}
    for check in checks:
        actual = checked_run(expand(check['command'], output, threads), env,
                             input=check.get('stdin'))
        actual['passed'] = (actual['returncode'] == check.get('returncode', 0)
                            and ('stdout' not in check or actual['stdout'] == check['stdout'])
                            and all(s in actual['stdout'] for s in check.get('contains', [])))
        if len(actual['stdout']) > 2048:
            actual['stdout_sha256'] = hashlib.sha256(actual['stdout'].encode()).hexdigest()
            actual['stdout_prefix'] = actual.pop('stdout')[:1024]
        result['checks'].append(actual)
        if not actual['passed']:
            return {**result, 'status': 'runtime-failed'}
    return {**result, 'status': 'passed', 'output_sha256': digest(output),
            'output_bytes': output.stat().st_size}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--readobj', type=Path, required=True)
    p.add_argument('--threads', type=int, nargs='+', default=[1, 2, 8, 0],
                   help='0 removes the explicit thread flag and Rayon environment')
    p.add_argument('--samples', type=int, default=8)
    p.add_argument('--rss-samples', type=int, default=2)
    p.add_argument('--sample-warmups', type=int, default=0,
                   help='untimed fresh-output links of the same arm before each elapsed sample')
    p.add_argument('--preflight-only', action='store_true')
    p.add_argument('--scorecard', action='store_true',
                   help='ELF direct-exec timing, balanced multi-arm orders, controlled environment and host provenance')
    p.add_argument('--order-key', default='wasm-scorecard')
    p.add_argument('--trace-inputs', action='store_true', help='fingerprint resolved inputs via untimed strace')
    p.add_argument('--case', action='append')
    p.add_argument('--arm', action='append')
    a = p.parse_args()
    if a.samples < 1 or a.rss_samples < 0 or a.sample_warmups < 0 or any(t < 0 for t in a.threads):
        p.error('invalid sample or thread count')
    manifest = json.loads(a.manifest.read_text())
    cases = [c for c in manifest['cases'] if not a.case or c['name'] in a.case]
    if not cases or (a.case and set(a.case) != {c['name'] for c in cases}):
        p.error('empty or unknown case selection')
    arms = {k: v for k, v in manifest['arms'].items() if not a.arm or k in a.arm}
    if not arms or (a.arm and set(a.arm) != set(arms)):
        p.error('empty or unknown arm selection')
    if any(c.get('debug_policy', 'forbid') not in ('forbid', 'allow', 'require') for c in cases):
        p.error('invalid debug policy')
    if len({c['name'] for c in cases}) != len(cases) or len(set(a.threads)) != len(a.threads):
        p.error('duplicate cases or thread counts')
    if any(not c.get('checks') for c in cases):
        p.error('every case requires runtime checks')
    directory = a.directory.resolve()
    directory.mkdir()  # Never overwrite a prior campaign.
    fingerprints = {**manifest['input_sha256'], str(a.manifest.resolve()): digest(a.manifest),
                    str(Path(__file__).resolve()): digest(__file__),
                    str(a.readobj.resolve()): digest(a.readobj),
                    str(Path(__file__).with_name('wasm_measure.py').resolve()):
                    digest(Path(__file__).with_name('wasm_measure.py'))}
    for arm in arms.values():
        for path in arm.get('fingerprint_files', []) + [arm['command'][0]]:
            fingerprints[path] = digest(path)
    for helper in ('bench_exec.py', 'bench_stats.py', 'bench_env.py', 'bench_manifest.py'):
        path = Path(__file__).with_name(helper).resolve()
        fingerprints[str(path)] = digest(path)
    if a.scorecard:
        fingerprint_tools = [sys.executable] + ([] if a.preflight_only else ['perf', '/usr/bin/time'])
        for tool in fingerprint_tools:
            path = shutil.which(tool)
            if path is None:
                p.error(f'missing measurement tool: {tool}')
            fingerprints[path] = digest(path)
    verify_files(fingerprints)
    cpu_info = Path('/proc/cpuinfo').read_text() if Path('/proc/cpuinfo').exists() else ''
    cpu_model = next((line.partition(':')[2].strip() for line in cpu_info.splitlines()
                      if line.startswith('model name')), platform.processor())
    report = {'cpu_model': cpu_model, 'logical_cpu_count': os.cpu_count(), 'scope': manifest['scope'], 'manifest': str(a.manifest.resolve()),
              'samples_per_metric': a.samples, 'rss_samples': a.rss_samples,
              'warmups': 2, 'affinity': sorted(os.sched_getaffinity(0)),
              'elapsed_sample_warmups': a.sample_warmups,
              'host': list(platform.uname()), 'fingerprints': fingerprints, 'cases': [],
              'measurement_contract': 'direct-exec-v1' if a.scorecard else 'subprocess-v1',
              'order_key': a.order_key if a.scorecard else None,
              'resource_scope': 'GNU time waited-child CPU (0.01s resolution) and maximum individual-process RSS; not cgroup aggregate',
              'host_controls_before': bench_manifest.linux_host_controls() if a.scorecard else None}
    def save():
        pending = directory/'results.pending.json'
        pending.write_text(json.dumps(report, indent=2)+'\n')
        pending.replace(directory/'results.json')
    save()
    for case in cases:
        for threads in a.threads:
            output = directory/'out.wasm'
            env = bench_env.controlled_environment() if a.scorecard else os.environ.copy()
            for key in ('RAYON_NUM_THREADS', 'BALD_THREADS', 'BALD_LTO_WORKER',
                        'BALD_LTO_BACKEND', 'BALD_REAL_LINKER', 'LD_PRELOAD'):
                env.pop(key, None)
            if a.scorecard:
                for key in ('EM_LLVM_ROOT', 'EMCC_CFLAGS', 'EMCC_CORES', 'BINARYEN_CORES'):
                    env.pop(key, None)
                env['BALD_CACHE'] = '0'
            env.update(manifest.get('environment', {}))
            if threads:
                env['RAYON_NUM_THREADS'] = str(threads)
            commands = {name: expand([*arm['command'], *case['arguments'][name],
                                      '-o', '{output}'], output, threads)
                        for name, arm in arms.items() if name in case['arguments']}
            environments = {name: {**env, **arms[name].get('environment', {})}
                            for name in commands}
            row = {'name': case['name'], 'threads': threads, 'commands': commands,
                   'environment': {k: env.get(k) for k in
                                   ('RAYON_NUM_THREADS', 'BALD_THREADS', 'LC_ALL')},
                   'arm_environment': {k: arms[k].get('environment', {}) for k in commands},
                   'environment_fingerprints': {k: bench_manifest.environment_fingerprint(v) for k, v in environments.items()} if a.scorecard else {},
                   'metadata': case.get('metadata', {}), 'preflight': {}, 'results': {}}
            report['cases'].append(row)
            for name, command in commands.items():
                row['preflight'][name] = preflight(command, case['checks'], output,
                                                   threads, environments[name], a.readobj,
                                                   case.get('max_data_segments'), case.get('debug_policy', 'forbid'))
                if a.trace_inputs and row['preflight'][name]['status'] == 'passed':
                    trace = directory / f'trace-{len(report["cases"])}-{list(commands).index(name)}.txt'
                    code, error, opened = bench_manifest.trace_command_inputs(
                        command, cwd=Path.cwd(), environment=environments[name], trace=trace, excluded=[output])
                    if code:
                        raise RuntimeError(f'{name}: input trace failed: {error}')
                    discovered = {str(path): digest(path) for path in opened}
                    # Never replace an earlier fingerprint with a changed input.
                    verify_files({path: fingerprints[path] for path in discovered if path in fingerprints})
                    fingerprints.update(discovered)
                    row.setdefault('resolved_inputs', {})[name] = discovered
            valid = {k: v for k, v in commands.items()
                     if row['preflight'][k]['status'] == 'passed'}
            save()
            if not a.preflight_only and len(valid) > 1:
                for name, command in valid.items():
                    warmup(command, output, environments[name], 2)
                # measure accepts one mutable environment. Its per-arm callback
                # selects the explicitly recorded environment before each run.
                measured_env = {}
                def prepare(name, metric, sample):
                    measured_env.clear()
                    measured_env.update(environments[name])
                    if metric == 'elapsed_seconds':
                        # Reset cross-linker CPU placement/frequency carryover
                        # outside the timer. measure removes this output before
                        # timing the next fresh-output process.
                        warmup(valid[name], output, measured_env, a.sample_warmups)
                row['results'] = measure(valid, output, a.samples, measured_env,
                                         rss_samples=a.rss_samples, prepare=prepare,
                                         order_key=f'{a.order_key}:{case["name"]}:{threads}' if a.scorecard else None,
                                         direct_exec=a.scorecard)
                for name, result in row['results'].items():
                    if result['output_sha256'] != row['preflight'][name]['output_sha256']:
                        raise RuntimeError(f'{name}: measured output differs from validated output')
                    if any(not math.isfinite(n) or n < 99 for n in result['counter_running_percent']):
                        raise RuntimeError('incomplete instruction counters')
            save()
            print(case['name'], threads, {k: (round(row['results'][k]['median_elapsed_seconds']*1000, 3)
                  if k in row['results'] else v['status']) for k, v in row['preflight'].items()}, flush=True)
    verify_files(fingerprints)
    if a.scorecard:
        report['host_controls_after'] = bench_manifest.linux_host_controls()
    report['status'] = 'completed'
    save()


if __name__ == '__main__':
    main()
