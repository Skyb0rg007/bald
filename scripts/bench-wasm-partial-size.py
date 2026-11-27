#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Measure partial-data merge policy or direct links on acceptance applications.

Compiler drivers run once, outside measurements, to capture both linker stages.
Only the production linker is timed. No application inputs/outputs are modified.
The old policy is reproduced with --merge-data-segments on the same binary
(or an optional baseline binary when evaluating an implementation change).
With --direct, compare identical final-link arguments across the two binaries.
"""
import argparse
import csv
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
import time

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")

from script_support import expand_response_files, sha256_file as digest


def capture():
    """Internal shim called by wasm-partial-driver.py, not a timed process."""
    args = list(expand_response_files(sys.argv[1:]))
    real = os.environ['BALD_SIZE_REAL']
    if '-o' in args:
        directory = Path(os.environ['BALD_SIZE_CAPTURE'])
        stage = 'partial' if '-r' in args else 'final'
        output_index = args.index('-o') + 1
        combined = None
        if stage == 'final' and not os.environ.get('BALD_SIZE_DIRECT'):
            combined = json.loads((directory/'partial.json').read_text())['original_output']
        saved = args.copy()
        inputs = {}
        for index, arg in enumerate(args):
            if index == output_index:
                saved[index] = '{output}'
            elif arg == combined:
                saved[index] = '{combined}'
            elif not arg.startswith('-') and Path(arg).is_file():
                dest = directory/f'{stage}-{index}-{Path(arg).name}'
                shutil.copy2(arg, dest)
                saved[index] = str(dest)
                inputs[str(dest)] = digest(dest)
        (directory/(stage+'.json')).write_text(json.dumps({
            'arguments': saved, 'inputs': inputs, 'original_output': args[output_index],
        }, indent=2)+'\n')
    os.execv(real, [real, *args])


def summary(values):
    ordered = sorted(values)
    return {'median': statistics.median(values), 'min': min(values), 'max': max(values),
            'p10': ordered[int((len(values)-1)*.1)],
            'p90': ordered[int((len(values)-1)*.9)]}


def library_snapshot(stages):
    """Hash all candidate libraries in explicit search directories, untimed."""
    directories = set()
    for stage in stages.values():
        args = stage['arguments']
        for index, arg in enumerate(args):
            if arg == '-L': directories.add(Path(args[index+1]))
            elif arg.startswith('-L'): directories.add(Path(arg[2:]))
    return {str(path): digest(path) for directory in sorted(directories)
            for path in sorted(directory.iterdir()) if path.suffix in ('.a', '.so') and path.is_file()}


def measure(stages, linker, directory, env, samples, counters, before=None):
    policies = {'before': ['--merge-data-segments'],
                'control': ['--merge-data-segments'], 'after': []}
    commands = {}
    outputs = {}
    for name, flags in policies.items():
        # Use common basenames so output/name metadata cannot affect comparisons.
        work = directory/name
        work.mkdir()
        outputs[name] = {'partial': work/'combined.o', 'final': work/'out.wasm'}
        commands[name] = {}
        for stage in stages:
            replacements = {'{output}': str(outputs[name][stage]),
                            '{combined}': str(outputs[name]['partial'])}
            args = [replacements.get(arg, arg) for arg in stages[stage]['arguments']]
            binary = before if before is not None and name != 'after' else linker
            commands[name][stage] = [str(binary), *args, *(flags if stage == 'partial' else [])]
    results = {name: {stage: {'elapsed_seconds': [], 'instructions': [],
                             'counter_running_percent': []}
                     for stage in (*stages, 'combined')} for name in policies}
    rng = random.Random(0)
    for metric, count in [('warmup', 3), ('instructions', counters), ('elapsed_seconds', samples)]:
        for sample in range(count):
            order = list(policies)
            rng.shuffle(order)
            for name in order:
                total = 0
                for stage in stages:
                    output = outputs[name][stage]
                    output.unlink(missing_ok=True)
                    command = commands[name][stage]
                    if metric == 'instructions':
                        counter_file = directory/'perf.csv'
                        subprocess.run(['perf', 'stat', '--no-big-num', '-x', ',', '-o',
                                        str(counter_file), '-e', 'instructions:u', '--', *command],
                                       env=env, check=True, stdout=subprocess.DEVNULL)
                        event = next(row for row in csv.reader(counter_file.read_text().splitlines())
                                     if len(row) > 4 and row[2] == 'instructions:u')
                        value, running = int(event[0]), float(event[4])
                        if running < 99: raise RuntimeError('incomplete/multiplexed perf counters')
                        results[name][stage]['counter_running_percent'].append(running)
                    else:
                        start = time.perf_counter()
                        subprocess.run(command, env=env, check=True, stdout=subprocess.DEVNULL)
                        value = time.perf_counter() - start
                    if metric != 'warmup':
                        results[name][stage][metric].append(value)
                        total += value
                    sha = digest(output)
                    previous = results[name][stage].setdefault('output_sha256', sha)
                    if previous != sha: raise RuntimeError(f'{name}/{stage}: unstable output')
                    results[name][stage]['output_bytes'] = output.stat().st_size
                if metric != 'warmup': results[name]['combined'][metric].append(total)
    for stage in stages:
        if results['before'][stage]['output_sha256'] != results['control'][stage]['output_sha256']:
            raise RuntimeError('A/A control output mismatch')
    for result in results.values():
        for stage in result.values():
            for metric in ('elapsed_seconds', 'instructions'):
                stage[metric+'_summary'] = summary(stage[metric])
    ratios = {name: {stage: {metric: results[name][stage][metric+'_summary']['median'] /
                            results['before'][stage][metric+'_summary']['median']
                            for metric in ('elapsed_seconds', 'instructions')}
                     for stage in (*stages, 'combined')}
              for name in ('control', 'after')}
    # Any implementation optimization must preserve each policy's exact bytes.
    # Run the baseline with the new policy too, outside the measured samples.
    if before is not None:
        for stage in stages:
            command = [str(before), *commands['after'][stage][1:]]
            subprocess.run(command, env=env, check=True, stdout=subprocess.DEVNULL)
            if digest(outputs['after'][stage]) != results['after'][stage]['output_sha256']:
                raise RuntimeError(f'{stage}: optimization changed bytes for the same policy')
    return {'commands': commands, 'results': results, 'ratios_over_before': ratios,
            'same_policy_output_verified': before is not None}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--applications', type=Path, required=True)
    p.add_argument('--linker', type=Path, required=True)
    p.add_argument('--before', type=Path, help='optional baseline binary; otherwise isolate policy on the same binary')
    p.add_argument('--direct', action='store_true', help='compare ordinary direct links instead of partial/final pairs')
    p.add_argument('--directory', type=Path, required=True, help='new scratch directory')
    p.add_argument('--report', type=Path, required=True)
    p.add_argument('--samples', type=int, default=31)
    p.add_argument('--counters', type=int, default=7)
    p.add_argument('--case', action='append', help='exact acceptance case name (repeatable)')
    a = p.parse_args()
    if a.samples < 3 or a.counters < 3: p.error('at least three samples/counters required')
    manifest_path = a.applications.resolve()/'acceptance.json'
    manifest = json.loads(manifest_path.read_text())
    if manifest.get('status') != 'passed' or not manifest.get('runs') or len(manifest['runs']) != manifest.get('expected_runs'):
        p.error('acceptance must be complete and passed')
    linker = a.linker.resolve()
    before = a.before.resolve() if a.before else linker
    directory = a.directory.resolve()
    directory.mkdir(exist_ok=False)
    env = {**os.environ, 'BALD_THREADS': '2', 'EMCC_CORES': '2',
           'BINARYEN_CORES': '2', 'EMCC_SKIP_SANITY_CHECK': '1', 'LC_ALL': 'C'}
    report = {'status': 'running', 'direct': a.direct,
              'scope': ('native O2; unchanged direct-link arguments; ' if a.direct else
                        'native O2; old explicit merge policy versus new default; ') +
              'warm filesystem; fresh outputs; randomized A/B/A-control order; '
              'compiler/Binaryen/runtime excluded; combined is sum of consecutive linker stages',
              'linker': str(linker), 'linker_sha256': digest(linker),
              'before': str(before), 'before_sha256': digest(before),
              'acceptance_sha256': digest(manifest_path), 'acceptance': manifest,
              'samples': a.samples, 'counter_samples': a.counters, 'warmups': 3,
              'cpu_affinity': sorted(os.sched_getaffinity(0)), 'uname': list(os.uname()),
              'cpu_model': next(line.split(':', 1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines()
                                if line.startswith('model name')),
              'thread_environment': {key: env[key] for key in ('BALD_THREADS', 'EMCC_CORES', 'BINARYEN_CORES')},
              'cases': []}
    driver = Path(__file__).resolve().with_name('wasm-partial-driver.py')
    route = 'direct' if a.direct else 'partial'
    logs = sorted(a.applications.resolve().glob(f'*/0-bald-wasm-{route}-link.log'))
    if a.case:
        logs = [log for log in logs if log.parent.name in a.case]
        if {log.parent.name for log in logs} != set(a.case): p.error('missing requested case')
    if not logs: p.error('no acceptance logs found')
    for log in logs:
        case = log.parent.name
        if not case.endswith('-native'): p.error('only native O2 cases supported')
        work = directory/case
        work.mkdir()
        command = json.loads(log.read_text().splitlines()[0])
        command[command.index('-o')+1] = str(work/('app.js' if case.startswith('emscripten') else 'app.wasm'))
        link_env = {**env, 'BALD_REAL_LINKER': str(Path(__file__).resolve()),
                    'BALD_SIZE_REAL': str(linker), 'BALD_SIZE_CAPTURE': str(work)}
        selected_driver = Path(__file__).resolve() if a.direct else driver
        if a.direct: link_env['BALD_SIZE_DIRECT'] = '1'
        if case.startswith('emscripten'):
            tool_root = Path(command[0]).resolve().parent.parent/'bin'
            tool_dir = work/'tools'
            tool_dir.mkdir()
            for tool in tool_root.iterdir():
                (tool_dir/tool.name).symlink_to(selected_driver if tool.name == 'wasm-ld' else tool)
            link_env['EM_LLVM_ROOT'] = str(tool_dir)
        else:
            command = ['-fuse-ld='+str(selected_driver) if arg.startswith('-fuse-ld=') else arg for arg in command]
        with (work/'capture.log').open('w') as capture_log:
            subprocess.run(command, check=True, env=link_env, stdout=capture_log, stderr=subprocess.STDOUT)
        stages = {stage: json.loads((work/(stage+'.json')).read_text())
                  for stage in (('final',) if a.direct else ('partial', 'final'))}
        if not a.direct and '{combined}' not in stages['final']['arguments']:
            raise RuntimeError('missing partial input')
        libraries = library_snapshot(stages)
        result = measure(stages, linker, work, env, a.samples, a.counters, before)
        if library_snapshot(stages) != libraries: raise RuntimeError('libraries changed during benchmark')
        for stage in stages.values():
            if any(digest(path) != sha for path, sha in stage['inputs'].items()):
                raise RuntimeError('captured input changed during benchmark')
        report['cases'].append({'case': case, 'capture': stages, 'library_search_path_sha256': libraries, **result})
        a.report.parent.mkdir(parents=True, exist_ok=True)
        a.report.write_text(json.dumps(report, indent=2)+'\n')
        print(case, json.dumps(result['ratios_over_before']), flush=True)
    if digest(linker) != report['linker_sha256']: raise RuntimeError('binary changed during benchmark')
    if digest(before) != report['before_sha256']: raise RuntimeError('baseline changed during benchmark')
    report['status'] = 'passed'
    a.report.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    if os.environ.get('BALD_SIZE_CAPTURE'):
        capture()
    else:
        main()
