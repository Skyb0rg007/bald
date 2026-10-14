#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Measure linked-program ordering on SQLite and Lua, with raw paired samples.

Uses existing sources without modifying them. Temporal training uses separately
instrumented binaries; every measured arm links the same uninstrumented objects.
Runtime measurements include exec and process exit, with warm file caches.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import statistics
import subprocess

import bench_env
import bench_exec
import bench_stats
from reference_lld import linker_version, reference_lld
from script_support import sha256_file as digest


def checked(argv, env, cwd):
    result = subprocess.run(list(map(str, argv)), env=env, cwd=cwd,
                            capture_output=True, text=True, timeout=300)
    if result.returncode:
        raise RuntimeError(f"{shlex.join(list(map(str, argv)))}\n{result.stderr}")
    return result.stdout


def sqlite_query(n):
    return (
        "BEGIN; CREATE TABLE t(k INTEGER PRIMARY KEY,v INTEGER,s TEXT);"
        f"WITH RECURSIVE x(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM x WHERE i<{n}) "
        "INSERT INTO t SELECT i,(i*37)%1009,printf('row-%08d',i) FROM x; COMMIT;"
        "CREATE INDEX tv ON t(v);"
        f"SELECT sum(a.k*b.v)%1000000007 FROM t a JOIN t b ON b.k=(a.k*17)%{n}+1;"
        "SELECT sum(n) FROM (SELECT v,count(*) n FROM t GROUP BY v);"
        "UPDATE t SET v=(v+17)%1009 WHERE k%7=0;"
        "SELECT sum(v),sum(length(s)) FROM t;"
    )


LUA_WORK = """local n=tonumber(arg[1]); local t={}
for i=1,n do t[i]={k=(i*7919)%104729,s=string.format('row-%08d',i)} end
table.sort(t,function(a,b) return a.k<b.k end)
local sum=0
for i=1,n*20 do local v=t[(i*17)%n+1]; sum=(sum+v.k+#v.s)%1000000007 end
assert(#t==n); print(n,sum,t[1].k,t[n].k)
"""


def compile_app(name, source, work, cc, env, lld):
    directory = work / name
    directory.mkdir(parents=True, exist_ok=True)
    sources = ([source / 'sqlite3.c', source / 'shell.c'] if name == 'sqlite'
               else sorted(p for p in source.glob('*.c') if p.name != 'luac.c'))
    flags = ['-O3', '-ffunction-sections', '-fdata-sections', '-fno-omit-frame-pointer',
             '-I', str(source)]
    flags += (['-DSQLITE_THREADSAFE=1', '-DSQLITE_OMIT_LOAD_EXTENSION'] if name == 'sqlite'
              else ['-DLUA_USE_LINUX'])
    commands = []
    objects = {}
    for kind in ['plain', 'instrumented']:
        folder = directory / kind
        folder.mkdir(exist_ok=True)
        objects[kind] = [folder / (p.stem + '.o') for p in sources]
        instrumentation = ([] if kind == 'plain' else
                           ['-fprofile-generate', '-mllvm', '-pgo-temporal-instrumentation'])
        for src, obj in zip(sources, objects[kind]):
            commands.append([cc, *flags, *instrumentation, '-c', str(src), '-o', str(obj)])
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda cmd: checked(cmd, env, work), commands))
    collector = directory / 'collector'
    checked([cc, '-fprofile-generate', *objects['instrumented'], '-lm', '-ldl', '-pthread',
             '-o', collector], env, work)
    lua_script = directory / 'work.lua'
    lua_script.write_text(LUA_WORK)
    if name == 'sqlite':
        training = [['-batch', '-noheader', ':memory:', sqlite_query(1000)],
                    ['-batch', '-noheader', ':memory:', 'SELECT sqlite_version();']]
        workloads = {'startup': ['-batch', '-noheader', ':memory:', 'SELECT sum(x) FROM (SELECT 1 x UNION ALL SELECT 2);'],
                     'compute': ['-batch', '-noheader', ':memory:', sqlite_query(50000)]}
    else:
        training = [[str(lua_script), '1000'], ['-e', 'print(_VERSION)']]
        workloads = {'startup': ['-e', 'local t={1,2,3}; print(table.concat(t,","))'],
                     'compute': [str(lua_script), '50000']}
    profiles = []
    for i, args in enumerate(training):
        profile = directory / f'train-{i}.profraw'
        checked([collector, *args], dict(env, LLVM_PROFILE_FILE=str(profile)), work)
        profiles.append(profile)
    merged = directory / 'startup.profdata'
    checked([str(Path(cc).with_name('llvm-profdata')), 'merge', *profiles, '-o', merged], env, work)
    reference = directory / 'reference'
    checked([cc, '--ld-path=' + str(lld), *objects['plain'],
             '-Wl,--gc-sections', '-lm', '-ldl', '-pthread', '-o', reference], env, work)
    expected = {key: checked([reference, *args], env, work) for key, args in workloads.items()}
    return dict(directory=directory, objects=objects['plain'], profile=merged,
                workloads=workloads, expected=expected, compile_commands=commands,
                training=training, source_hashes={str(p): digest(p) for p in sorted(source.glob('*'))
                                                 if p.suffix in ('.c', '.h')})


def linker_command(cc, bald, app, output, env, work):
    command = [cc, '-###', '--ld-path=' + str(bald), *map(str, app['objects']),
               '-Wl,--gc-sections', '-lm', '-ldl', '-pthread', '-o', str(output)]
    result = subprocess.run(command, env=env, cwd=work, capture_output=True, text=True, check=True)
    for line in result.stderr.splitlines():
        argv = shlex.split(line)
        if argv and argv[0] == str(bald):
            return argv + ['--no-fork', '--threads=8']
    raise RuntimeError('compiler did not emit the expected linker command: ' + result.stderr)


def measured(command, env, work):
    elapsed, code, drained, error = bench_exec.run(command, cwd=work, environment=env, timeout=300)
    if code or not drained:
        raise RuntimeError(f'benchmark failed ({code}, drained={drained}): {error}')
    return elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sqlite-source', type=Path, required=True)
    parser.add_argument('--lua-source', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--bald', type=Path, default=Path('target/release/bald'))
    parser.add_argument('--clang', default='/usr/lib/llvm-18/bin/clang')
    parser.add_argument('--cpu', type=int, default=24)
    parser.add_argument('--link-rounds', type=int, default=8)
    parser.add_argument('--startup-rounds', type=int, default=160)
    parser.add_argument('--compute-rounds', type=int, default=32)
    parser.add_argument('--perf-rounds', type=int, default=0)
    parser.add_argument('--reference-lld', default=None,
                        help='ld.lld linking the reference outputs (default: the pinned '
                        'toolchain\'s, scripts/reference_lld.py)')
    args = parser.parse_args()
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    cc = str(Path(args.clang).absolute())
    lld = args.reference_lld or reference_lld('ld.lld')
    env = bench_env.controlled_environment()
    link_cpus = list(range(args.cpu, args.cpu+8))
    os.sched_setaffinity(0, link_cpus)
    result = {'commit': checked(['git', 'rev-parse', 'HEAD'], env, Path.cwd()).strip(),
              'bald_sha256': digest(bald), 'clang': checked([cc, '--version'], env, work),
              'reference_lld': {'path': str(lld), 'version': linker_version(lld)},
              'python': platform.python_version(), 'host': platform.platform(), 'cpuinfo': Path('/proc/cpuinfo').read_text().split('\n\n')[0],
              'harness_sha256': digest(__file__), 'arguments': {k: str(v) if isinstance(v, Path) else v for k,v in vars(args).items()},
              'link_cpus': link_cpus, 'runtime_cpu': args.cpu,
              'policy': 'fresh full links; warm input caches; warm application startup includes exec-to-exit; no global cache drops',
              'applications': {}}
    arms = ['baseline', 'startup', 'compression', 'combined']
    # Prepare all applications before timing, avoiding concurrent compiler load.
    apps = {}
    for name, source in [('sqlite', args.sqlite_source.resolve()), ('lua', args.lua_source.resolve())]:
        print(f'Preparing {name}', flush=True)
        apps[name] = compile_app(name, source, work, cc, env, lld)
    for name, app in apps.items():
        profile_flags = ['--bp-startup-sort=function', '--irpgo-profile=' + str(app['profile'])]
        options = {'baseline': [], 'startup': profile_flags,
                   'compression': ['--bp-compression-sort=both'],
                   'combined': [*profile_flags, '--bp-compression-sort=both', '--bp-compression-sort-startup-functions']}
        paths = {arm: app['directory'] / arm for arm in arms}
        commands = {arm: linker_command(cc, bald, app, paths[arm], env, work) + options[arm] for arm in arms}
        report = {'compile_commands': app['compile_commands'], 'sources': app['source_hashes'],
                  'objects': {str(p): digest(p) for p in app['objects']},
                  'profile_sha256': digest(app['profile']), 'training': app['training'],
                  'commands': commands, 'workloads': app['workloads'], 'expected': app['expected'],
                  'samples_ms': {}, 'summaries': {}, 'sizes': {}}
        result['applications'][name] = report
        os.sched_setaffinity(0, link_cpus)
        for arm in arms:
            print(f'Warmup {name}/{arm}', flush=True)
            checked(commands[arm], env, work)
        for metric, rounds in [('link', args.link_rounds), ('startup', args.startup_rounds), ('compute', args.compute_rounds)]:
            os.sched_setaffinity(0, link_cpus if metric == 'link' else [args.cpu])
            schedule = bench_stats.balanced_arm_orders(arms, rounds, f'ordering:{name}:{metric}')
            samples = {arm: [] for arm in arms}
            report['samples_ms'][metric] = {'schedule': schedule, 'arms': samples}
            if metric != 'link':
                for arm in arms:
                    actual = checked([paths[arm], *app['workloads'][metric]], env, work)
                    if actual != app['expected'][metric]:
                        raise RuntimeError(f'{name}/{arm}/{metric}: output differs from LLD reference')
            for order in schedule:
                for arm in order:
                    if metric == 'link':
                        bench_exec.remove_output(paths[arm])
                        command = commands[arm]
                    else:
                        command = [str(paths[arm]), *app['workloads'][metric]]
                    samples[arm].append(measured(command, env, work))
            report['summaries'][metric] = {
                arm: {'median_ms': statistics.median(samples[arm]),
                      'paired_ratio_to_baseline_and_95ci': bench_stats.paired_ratio(samples['baseline'], samples[arm], f'{name}:{metric}:{arm}')}
                for arm in arms}
            print(name, metric, json.dumps(report['summaries'][metric]), flush=True)
        if args.perf_rounds:
            report['perf'] = {}
            for metric in ['startup', 'compute']:
                samples = {arm: [] for arm in arms}
                report['perf'][metric] = samples
                counter_file = app['directory'] / 'perf.csv'
                for order in bench_stats.balanced_arm_orders(arms, args.perf_rounds, f'perf:{name}:{metric}'):
                    for arm in order:
                        actual = checked(['perf', 'stat', '-x,', '-e', 'instructions:u,cycles:u,minor-faults',
                                          '-o', counter_file, '--', paths[arm], *app['workloads'][metric]], env, work)
                        if actual != app['expected'][metric]:
                            raise RuntimeError('perf output differs from the reference')
                        counters = {}
                        for line in counter_file.read_text().splitlines():
                            fields = line.split(',')
                            if len(fields) >= 3 and fields[2] in ['instructions:u', 'cycles:u', 'minor-faults']:
                                counters[fields[2]] = int(fields[0])
                                # Keep perf's running percentage so multiplexing is visible.
                                counters[fields[2] + ':running_percent'] = fields[4] if len(fields)>4 else None
                        if len(counters) != 6:
                            raise RuntimeError('missing perf counters: ' + counter_file.read_text())
                        samples[arm].append(counters)
                print(name, metric, 'perf collected', flush=True)
        for arm, path in paths.items():
            stripped = Path(str(path)+'.stripped')
            shutil.copyfile(path, stripped)
            checked([str(Path(cc).with_name('llvm-strip')), '--strip-all', stripped], env, work)
            payload = stripped.read_bytes()
            report['sizes'][arm] = {'file_bytes': path.stat().st_size, 'stripped_bytes': len(payload),
                                    'gzip9_stripped_bytes': len(gzip.compress(payload, compresslevel=9, mtime=0)),
                                    'sha256': digest(path)}
        print(name, 'sizes', json.dumps(report['sizes']), flush=True)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        report['profile_artifact'] = f'{args.output.stem}-{name}.profdata'
        shutil.copyfile(app['profile'], args.output.parent / report['profile_artifact'])
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
