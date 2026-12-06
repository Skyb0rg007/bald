#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay pinned native Windows application links, preserving and validating every output."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import platform
import subprocess
import time

import windows_app_common as common
from script_support import load_script, save_json

ARMS = ('bald', 'rad', 'rad-large-pages', 'lld')


# Each eight-round block balances both position and the immediately preceding
# linker, including round boundaries and consecutive runs of the same linker.
# Merely rotating one order leaves most samples with the same predecessor.
ORDER_BLOCK = (
    (0, 1, 2, 3), (3, 0, 1, 2), (2, 0, 3, 1), (1, 3, 0, 2),
    (2, 1, 0, 3), (3, 2, 1, 0), (0, 2, 3, 1), (1, 3, 2, 0),
)


def comparison_orders(rounds: int) -> list[list[str]]:
    if rounds < 0 or rounds % 8:
        raise ValueError('Balanced comparisons require a multiple of eight rounds')
    # The warmup ends with arm zero, matching the preceding block's last arm.
    return [list(ARMS[1:] + ARMS[:1])] + [
        [ARMS[i] for i in ORDER_BLOCK[r % 8]] for r in range(rounds)
    ]


def summarize(samples: list[dict], rounds: int) -> dict:
    result = {}
    for arm in ARMS:
        rows = [s for s in samples if s['arm'] == arm and s['round'] >= 0]
        valid = (rounds > 0 and len(rows) == rounds and
                 {s['round'] for s in rows} == set(range(rounds)) and
                 all(s.get('validation', {}).get('passed') for s in rows))
        result[arm] = {'eligible': valid, 'validated_rounds': sum(bool(s.get('validation', {}).get('passed')) for s in rows)}
        if valid:
            times = [s['seconds'] for s in rows]
            result[arm].update(median_seconds=statistics.median(times),
                               mean_seconds=statistics.mean(times),
                               min_seconds=min(times), max_seconds=max(times),
                               sample_stdev_seconds=statistics.stdev(times) if len(times) > 1 else 0.0)
    if not result['bald']['eligible']:
        return result
    bald = {s['round']: s['seconds'] for s in samples if s['arm'] == 'bald' and s['round'] >= 0}
    for arm in ARMS[1:]:
        if result[arm]['eligible']:
            ratios = [s['seconds'] / bald[s['round']] for s in sorted(samples, key=lambda s: s['round'])
                      if s['arm'] == arm and s['round'] >= 0]
            rng = random.Random(1785646800)
            draws = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(10000))
            result[arm].update(paired_competitor_over_bald=statistics.median(ratios),
                               paired_ratio_bootstrap_95_percent=[draws[249], draws[9749]])
    return result


def run_sample(manifest, arm, binary, directory, round_index, probe, lldb, python_home, runtime_cache=None):
    directory.mkdir(parents=True, exist_ok=False)
    # A DLL keeps the name its host imports; the host is copied beside it.
    executable = directory / manifest.get('output_name', 'app.exe')
    if 'host' in manifest:
        host = Path(manifest['host']['executable'])
        shutil.copyfile(host, directory / host.name)
    rsp = directory / 'link.rsp'
    common.response(rsp, common.replay_arguments(manifest['arguments'], executable, arm))
    command = [str(binary), '@' + str(rsp)]
    sample = {'arm': arm, 'round': round_index, 'command': command, 'directory': str(directory),
              'timings_seconds': {}}
    save_json(directory / 'sample.json', sample)
    try:
        start = time.perf_counter()
        if manifest['name'] == 'blender':
            # Blender's supported clang-cl build uses an external application
            # manifest. Its pinned bytes must accompany each independent image.
            shutil.copyfile(Path(manifest['runtime_directory']) / 'blender.exe.manifest',
                            Path(str(executable) + '.manifest'))
            sample['runtime_support'] = blender_runtime(manifest, directory, runtime_cache)
        env = dict(os.environ)
        env['LIB'] = ''  # Every search path is explicit in the captured response.
        env['BALD_CACHE'] = '0'  # Time full links, not reuse of earlier samples.
        # Cold links leave no slack for relinks, as the other linkers' links have
        # none: a /DEBUG link without /OPT:REF would otherwise be incremental.
        env['BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL'] = '0'
        sample['timings_seconds']['setup'] = time.perf_counter() - start
        with (directory / 'link.log').open('wb') as log:
            start = time.perf_counter()
            try:
                process = subprocess.run(command, cwd=manifest['cwd'], stdout=log, stderr=subprocess.STDOUT,
                                         env=env, timeout=600)
            finally:
                sample['seconds'] = time.perf_counter() - start
                sample['timings_seconds']['link'] = sample['seconds']
            sample['exit_code'] = process.returncode
        if process.returncode:
            raise ValueError(f'Link failed with exit code {process.returncode}; see {directory / "link.log"}')
        start = time.perf_counter()
        sample['artifacts'] = common.output_artifacts(executable)
        sample['timings_seconds']['output_hash'] = time.perf_counter() - start
        start = time.perf_counter()
        sample['validation'] = probe.validate(manifest, executable, directory, lldb, python_home,
                                               artifacts=sample['artifacts'])
        sample['timings_seconds']['validation'] = time.perf_counter() - start
        start = time.perf_counter()
        if [common.record(Path(r['path'])) for r in sample.get('runtime_support', [])] != sample.get('runtime_support', []):
            raise ValueError('Runtime support changed during validation')
        sample['timings_seconds']['runtime_support_rehash'] = time.perf_counter() - start
    except (ValueError, OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
        sample['failure'] = str(error)
    save_json(directory / 'sample.json', sample)
    return sample


def blender_runtime(manifest: dict, directory: Path, cache: Path | None = None) -> list[dict]:
    # Windows activation contexts reject directory junctions across volumes.
    # Cache a verified copy on the output volume, then use ordinary hardlinked
    # files in real private-assembly directories for each independent image.
    source = Path(manifest['runtime_directory'])
    expected = {item['path']: item for item in manifest['inputs']}
    cache = cache if cache is not None else directory.parent / '.runtime'
    records = []
    for name in ('blender.crt', 'blender.shared'):
        for path in sorted((source / name).rglob('*')):
            if not path.is_file():
                continue
            relative = path.relative_to(source)
            cached = cache / relative
            copied = directory / relative
            cached.parent.mkdir(parents=True, exist_ok=True)
            copied.parent.mkdir(parents=True, exist_ok=True)
            if not cached.exists():
                shutil.copyfile(path, cached)
            record = common.record(cached)
            if any(record[key] != expected[str(path)][key] for key in ('bytes', 'sha256')):
                raise ValueError(f'Blender runtime cache differs from pinned input: {path}')
            os.link(cached, copied)
            records.append({'path': str(copied), 'bytes': record['bytes'], 'sha256': record['sha256']})
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'D:\bald-workloads'))
    parser.add_argument('--only', nargs='+', choices=['godot', 'ripgrep', 'sqlite', 'clang', 'lld', 'blender', 'zstd', 'cpython', 'curl', 'uv', 'cmake', 'duckdb'],
                        default=['sqlite', 'ripgrep', 'godot', 'clang', 'lld', 'blender'])
    parser.add_argument('--rounds', type=int, default=8)
    parser.add_argument('--diagnostic', action='store_true', help='One untimed-claim warmup per arm; allows an explicit existing Bald binary')
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--rad', type=Path, default=Path(r'C:\bald-tools\radlink-0.9.28-alpha\radlink.exe'))
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Run on native Windows after loading windows-env.ps1')
    if not args.diagnostic and (args.rounds < 8 or args.rounds % 8 or args.bald):
        parser.error('Comparisons require a multiple of eight balanced rounds and a fresh Bald build')
    rounds = 0 if args.diagnostic else args.rounds
    repo = Path(__file__).resolve().parent.parent
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain'], cwd=repo, text=True)
    if dirty and not args.diagnostic:
        raise ValueError('Comparison requires a clean Windows checkout')
    directory = args.output or Path.home() / 'bald-results/windows-applications' / datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    report_path = directory / 'comparison.json'
    report = {'schema': 'bald.windows-application-comparison', 'head': head, 'dirty': dirty,
              'diagnostic': args.diagnostic, 'rounds': rounds, 'complete': False, 'workloads': {},
              'started_utc': datetime.now(timezone.utc).isoformat(), 'directory': str(directory),
              'allocator_environment': {'BALD_LARGE_PAGES': os.environ.get('BALD_LARGE_PAGES')},
              'worker_environment': {'BALD_THREADS': os.environ.get('BALD_THREADS')}}
    save_json(report_path, report)
    try:
        chromium = load_script('bench-chromium-windows.py', 'chromium_bench')
        probe = load_script('probe-windows-app.py', 'application_probe')
        with ExitStack() as locks:
            # Serialize with other application runs and the established Chromium corpus.
            locks.enter_context(chromium.exclusive_build(args.root))
            chrome = Path(r'D:\chromium\src\out\BaldPerf')
            if chrome.is_dir():
                locks.enter_context(chromium.exclusive_build(chrome))
            if args.bald:
                bald = args.bald.resolve()
            else:
                command = ['cargo', 'build', '--locked', '--release', '-p', 'bald', '--target-dir', str(directory / 'candidate-build')]
                report['build_command'] = command
                with (directory / 'build.log').open('wb') as log:
                    subprocess.run(command, cwd=repo, stdout=log, stderr=subprocess.STDOUT, check=True)
                bald = directory / 'candidate-build/release/bald.exe'
            binaries = {'bald': bald, 'rad': args.rad, 'rad-large-pages': args.rad,
                        'lld': args.llvm / 'bin/lld-link.exe'}
            lldb = args.llvm / 'bin/lldb.exe'
            # LLDB 22.1.8 loads Python 3.11; a fresh host has none until the
            # debug probe would install it, after this lookup.
            subprocess.run(['uv', 'python', 'install', '3.11.16'], check=True)
            python_home = Path(subprocess.check_output(['uv', 'python', 'find', '--managed-python', '3.11'], text=True).strip()).parent
            tools = [common.record(p) for p in sorted(set([*binaries.values(), lldb]))]
            script_paths = [Path(__file__).resolve(), Path(common.__file__).resolve(),
                            Path(probe.__file__).resolve(), Path(chromium.__file__).resolve()]
            scripts = [common.record(p) for p in script_paths]
            report.update(tools=tools, scripts=scripts, python_home=str(python_home),
                          host={'platform': platform.platform(), 'processor': platform.processor(), 'logical_cpus': os.cpu_count()},
                          tool_versions={arm: subprocess.run([str(binary), '--version' if arm == 'lld' else '/version' if arm.startswith('rad') else '--version'], capture_output=True, text=True).stdout.strip() for arm, binary in binaries.items()},
                          power_plan=subprocess.check_output(['powercfg', '/getactivescheme'], text=True).strip())
            lp = subprocess.run(['powershell', '-NoProfile', '-File', str(repo / 'scripts/test-large-pages-windows.ps1')],
                                capture_output=True, text=True, check=True)
            report['large_pages_preflight'] = lp.stdout
            report['large_pages_preflight_stderr'] = lp.stderr
            for name in args.only:
                manifest_path = args.root / f'{name}-capture/capture.json'
                manifest = json.loads(manifest_path.read_text())
                common.verify_inputs(manifest)
                paths = [Path(item['path']) for item in manifest['inputs']] + [manifest_path, *script_paths, *binaries.values(), lldb]
                initial = common.snapshot(paths)
                workload = {'manifest': manifest, 'manifest_file': common.record(manifest_path), 'samples': [], 'disabled': {}}
                report['workloads'][name] = workload
                save_json(report_path, report)
                orders = comparison_orders(rounds)
                workload['execution_order'] = orders
                workload['order_design'] = 'position-and-predecessor-balanced-eight-round-blocks'
                for round_index, order in enumerate(orders, start=-1):
                    for arm in order:
                        if arm in workload['disabled']:
                            continue
                        if common.snapshot(paths) != initial:
                            raise ValueError('Inputs or benchmark tools changed during comparison')
                        idle = chromium.quiet_cpu()
                        sample_dir = directory / name / f'{round_index + 1:02}-{arm}'
                        sample = run_sample(manifest, arm, binaries[arm], sample_dir, round_index, probe, lldb, python_home)
                        sample['pre_sample_cpu_percent'] = idle
                        workload['samples'].append(sample)
                        if 'failure' in sample:
                            workload['disabled'][arm] = sample['failure']
                        workload['summary'] = summarize(workload['samples'], rounds)
                        save_json(report_path, report)
                        print(name, arm, round_index, sample.get('seconds'), sample.get('failure', 'VALIDATED'), flush=True)
                    if round_index == -1:
                        bytes_per_round = sum(sum(a['bytes'] for a in s.get('artifacts', [])) for s in workload['samples'])
                        if shutil.disk_usage(directory).free < bytes_per_round * rounds + 20 * 1024**3:
                            raise ValueError('Insufficient disk space to retain every measured artifact')
                common.verify_inputs(manifest)
                if common.snapshot(paths) != initial:
                    raise ValueError('Inputs or tools changed by the end of the workload')
            if tools != [common.record(Path(p['path'])) for p in tools] or scripts != [common.record(p) for p in script_paths]:
                raise ValueError('Tool content changed during comparison')
            for workload in report['workloads'].values():
                common.verify_inputs(workload['manifest'])
                if common.record(Path(workload['manifest_file']['path'])) != workload['manifest_file']:
                    raise ValueError('Manifest changed during comparison')
            if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip() != head:
                raise ValueError('Checkout revision changed during comparison')
            report['complete'] = True
    except Exception as error:
        report['failure'] = str(error)
        # No comparison claim survives an interrupted or contaminated experiment.
        for workload in report['workloads'].values():
            for summary in workload.get('summary', {}).values():
                summary.clear()
                summary.update(eligible=False, reason='Experiment interrupted or contaminated')
        raise
    finally:
        report['finished_utc'] = datetime.now(timezone.utc).isoformat()
        save_json(report_path, report)
        print('REPORT', report_path, flush=True)


if __name__ == '__main__':
    main()
