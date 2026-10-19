#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""RISC-V ELF scorecard: fixed corpus, 1/8/16 workers, 12/24 paired samples.

Validate every arm under QEMU before timing. Warm inputs, fresh outputs,
no linker cache or fork, direct-exec wall time, user and total instructions and
RSS. Reuse the existing isolated-link measurement and paired statistics.
The host runs the linkers natively; QEMU only validates their RISC-V outputs.
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys

import bench_env
from bench_env import thread_command, thread_environment
import bench_manifest
import bench_stats
from wasm_measure import measure, regressions


REQUIRED_CASES = (
    'gp-pairs-512', 'gp-pairs-16384', 'gp-pairs-no-relax', 'gp-pairs-no-relax-gp',
    'archive-64-100pct', 'c-64-debug', 'c-64-release', 'c-64-gc',
    'archive-256-1pct', 'archive-256-25pct', 'archive-256-100pct',
    'c-256-debug', 'c-256-release', 'c-256-gc', 'glibc-static', 'glibc-pie', 'cpp-static', 'cpp-pie',
)


def require_cases(cases):
    names = [case['name'] for case in cases]
    if len(names) != len(REQUIRED_CASES) or set(names) != set(REQUIRED_CASES):
        raise ValueError('incomplete, duplicate or undeclared RISC-V workloads')


def require_no_fork(arms, cases=()):
    for name, command in arms.items():
        if name.split('-', 1)[0] not in ('bald', 'before', 'wild', 'mold'):
            continue
        for case in cases or ({'arguments': []},):
            choices = [arg.lstrip('-') for arg in [*command, *case['arguments']]
                       if arg.lstrip('-') in ('fork', 'no-fork')]
            if not choices or choices[-1] != 'no-fork':
                raise ValueError(f'{name}: explicitly disable forking with --no-fork before measuring latency')


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2)+'\n')


def preflight(command, output, runtime, environment):
    output.unlink(missing_ok=True)
    linked = subprocess.run(command, capture_output=True, text=True, env=environment, timeout=120)
    if linked.returncode:
        return dict(status='link-failed', exit_code=linked.returncode, stderr=linked.stderr)
    header = output.read_bytes()[:20]
    if header[:5] != b'\x7fELF\x02' or int.from_bytes(header[18:20], 'little') != 243:
        return dict(status='invalid-output', stderr='not ELF64 RISC-V')
    executed = subprocess.run([*runtime, str(output)], capture_output=True, text=True,
                              env=environment, timeout=30)
    if executed.returncode or executed.stdout:
        return dict(status='runtime-failed', exit_code=executed.returncode,
                    stdout=executed.stdout, stderr=executed.stderr)
    return dict(status='passed', output_sha256=bench_manifest.sha256(output, fresh=True),
                output_bytes=output.stat().st_size)


def summarize(passes, arm_names):
    comparisons = {}
    for stage, report in passes.items():
        rows = []
        for cell in report['cells']:
            for arm in arm_names:
                if arm == 'bald':
                    continue
                key = (cell['case'], cell['threads'])
                results = cell['results']
                row = dict(case=key[0], threads=key[1], competitor=arm, classification='unavailable')
                if arm in results:
                    old, new = results[arm], results['bald']
                    point, low, high = bench_stats.paired_ratio(old['elapsed_seconds'], new['elapsed_seconds'],
                                                               f'{stage}:{key}:{arm}', 4000)
                    row.update(ratio=point, ci95=[low, high],
                               classification='win' if high < 1 else 'loss' if low > 1 else 'inconclusive',
                               bald_ms=new['median_elapsed_seconds']*1000,
                               competitor_ms=old['median_elapsed_seconds']*1000)
                rows.append(row)
        comparisons[stage] = rows
    result = []
    for a, b in zip(comparisons['primary'], comparisons['confirmation'], strict=True):
        assert (a['case'],a['threads'],a['competitor']) == (b['case'],b['threads'],b['competitor'])
        result.append(dict(case=a['case'], threads=a['threads'], competitor=a['competitor'],
                           classification=a['classification'] if a['classification']==b['classification'] else 'inconclusive',
                           primary=a, confirmation=b))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--arms', type=Path, required=True, help='explicit commands with {threads} placeholders')
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--preflight-only', action='store_true', help='validate configuration before a campaign')
    parser.add_argument('--threads', type=int, nargs='+', help='explicit scaling diagnostic; 0 means automatic')
    parser.add_argument('--samples', type=int, default=12)
    parser.add_argument('--confirmation-samples', type=int, default=24)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    assert manifest['schema']=='bald.riscv.performance' and manifest['threads']==[1,8,16]
    require_cases(manifest['cases'])
    threads_grid = args.threads if args.threads is not None else manifest['threads']
    if not threads_grid or min(threads_grid) < 0 or len(set(threads_grid)) != len(threads_grid):
        parser.error('invalid or duplicate thread counts')
    if max(threads_grid) > len(os.sched_getaffinity(0)):
        parser.error('requested workers exceed available CPUs')
    if args.samples < 12 or args.confirmation_samples < 24:
        parser.error('at least 12 primary and 24 confirmation samples are required')
    arms = json.loads(args.arms.read_text())
    assert {'bald','wild','mold','lld'} <= arms.keys()
    try:
        require_no_fork(arms, manifest['cases'])
    except ValueError as error:
        parser.error(str(error))
    args.directory.mkdir(parents=True, exist_ok=False)
    directory = args.directory.resolve();output = directory/'output.elf'
    env = bench_env.cold_link_environment()
    env['WILD_EXPERIMENTAL_PLATFORMS'] = '1'
    host = bench_manifest.linux_host_controls()
    if not args.preflight_only:
        if args.threads is None:
            assert len(os.sched_getaffinity(0))==16, 'pin the standard campaign to 16 physical CPUs'
        for cpu in os.sched_getaffinity(0):
            assert Path(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor').read_text().strip()=='performance'
    identities = bench_manifest.file_identities([args.manifest,args.arms,Path(__file__),
        *[Path(p) for p in manifest['generated_files']],
        *[Path(shutil.which(arm[0]) or arm[0]) for arm in arms.values()],
        *[Path(shutil.which(p)) for p in ['perf','strace','qemu-riscv64-static','riscv64-linux-gnu-gcc']],
        Path('/usr/bin/time'), Path(sys.executable),
        *[Path(__file__).with_name(name) for name in ['bench_env.py','bench_manifest.py','bench_stats.py','bench_exec.py','wasm_measure.py']]])
    for path, expected in manifest['generated_files'].items():
        assert identities[str(Path(path).resolve())]['sha256']==expected
    report = dict(status='running', manifest=manifest, arms=arms, environment_fingerprint=bench_manifest.environment_fingerprint(env),
                  host_before=host, identities=identities, preflight=[], passes={}, failures=[],
                  requested_threads=threads_grid, affinity=sorted(os.sched_getaffinity(0)),
                  campaign_scope='standard' if args.threads is None else 'scaling-diagnostic')
    write_json(directory/'report.json',report)
    for case in manifest['cases']:
        for threads in threads_grid:
            env = thread_environment(env, threads)
            cell = dict(case=case['name'], threads=threads, commands={}, arms={})
            for name, base in arms.items():
                command=thread_command(base, threads)+case['arguments']+['-o',str(output)]
                cell['commands'][name]=command
                check=preflight(command,output,manifest['runtime'],env)
                cell['arms'][name]=check
                if name in ('bald','before') and check['status']!='passed':
                    write_json(directory/'failed-preflight.json',cell)
                    raise RuntimeError(f'{case["name"]}/{threads}/{name}: {check}')
                if check['status']=='passed' and threads==threads_grid[0]:
                    trace=directory/f'trace-{case["name"]}-{name}.txt'
                    code,error,opened=bench_manifest.trace_command_inputs(command,cwd=Path.cwd(),environment=env,
                                                                          trace=trace,excluded=[output])
                    assert code==0,error
                    discovered=bench_manifest.file_identities(opened)
                    for path,identity in discovered.items():
                        assert path not in identities or identities[path]==identity
                        identities[path]=identity
                    check['resolved_inputs']=list(discovered)
            if 'before' in arms:
                assert cell['arms']['bald']['output_sha256']==cell['arms']['before']['output_sha256'],cell
            report['preflight'].append(cell)
            write_json(directory/'report.json',report)
            print('preflight',case['name'],threads,{k:v['status'] for k,v in cell['arms'].items()},flush=True)
    if args.preflight_only:
        report['status']='preflight-completed'
        write_json(directory/'report.json',report)
        return
    # Fix and record a shuffled cell order once; both passes cover every cell.
    order=list(range(len(report['preflight'])));random.Random(731902).shuffle(order)
    report['cell_order']=order
    for stage,samples in [('primary',args.samples),('confirmation',args.confirmation_samples)]:
        stage_report=dict(samples=samples,rss_samples=3,cells=[])
        report['passes'][stage]=stage_report
        for index in order:
            cell=report['preflight'][index];env=thread_environment(env, cell['threads'])
            commands={k:v for k,v in cell['commands'].items() if cell['arms'][k]['status']=='passed'}
            for command in commands.values():
                for _ in range(2):
                    output.unlink(missing_ok=True)
                    subprocess.run(command,check=True,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=120)
            results=measure(commands,output,samples,env,rss_samples=3,
                            order_key=f'riscv:{stage}:{cell["case"]}:{cell["threads"]}')
            for name,value in results.items():
                assert value['output_sha256']==cell['arms'][name]['output_sha256']
                assert all(math.isfinite(x) and x>=99 for x in value['counter_running_percent'])
            failures=regressions({'cell':results['before']},{'cell':results['bald']}) if 'before' in results else []
            report['failures'].extend(f'{stage}:{cell["case"]}:{cell["threads"]}:{f}' for f in failures)
            stage_report['cells'].append(dict(case=cell['case'],threads=cell['threads'],results=results))
            write_json(directory/'report.json',report)
            print(stage,cell['case'],cell['threads'],{k:round(v['median_elapsed_seconds']*1000,3) for k,v in results.items()},flush=True)
    assert not bench_manifest.changed_file_identities(identities), 'inputs or tools changed during the campaign'
    report['host_after']=bench_manifest.linux_host_controls()
    report['comparisons']=summarize(report['passes'],list(arms))
    report['counts']={arm:dict(collections.Counter(c['classification'] for c in report['comparisons'] if c['competitor']==arm))
                      for arm in arms if arm!='bald'}
    report['status']='failed' if report['failures'] else 'completed'
    output.unlink(missing_ok=True)
    write_json(directory/'report.json',report)
    print(json.dumps(dict(status=report['status'],counts=report['counts'],failures=report['failures']),indent=2),flush=True)
    if report['failures']:
        raise SystemExit(1)


if __name__=='__main__':
    main()
