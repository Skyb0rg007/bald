#!/usr/bin/env python3
"""Fast native application diagnostic; use bench-windows-apps.py for scored comparisons.

One candidate link per selected application, incremental builds, cached input
verification, and fresh runtime/debugger checks. Reports and tool snapshots stay
local. Validated temporary outputs are rehashed before reclamation.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import windows_app_common as common

spec = importlib.util.spec_from_file_location('applications', Path(__file__).with_name('bench-windows-apps.py'))
applications = importlib.util.module_from_spec(spec)
spec.loader.exec_module(applications)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def read_state(path):
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}


@contextmanager
def stage(report, name):
    start = time.perf_counter()
    try:
        yield
    finally:
        seconds = time.perf_counter() - start
        report.setdefault('timings_seconds', {})[name] = seconds
        print(f'{name}: {seconds:.3f}s', flush=True)


def inventory(paths):
    result = []
    for path in paths:
        stat = path.stat()
        result.append((str(path), stat.st_size, stat.st_mtime_ns,
                       stat.st_ctime_ns, stat.st_dev, stat.st_ino))
    return result


def check_inputs(manifest, state_path, fresh=False):
    # Diagnostic shortcut only. Metadata cannot detect every same-size edit with
    # restored timestamps. Full scored comparisons always hash the pinned corpus.
    paths = [Path(item['path']) for item in manifest['inputs']]
    before = inventory(paths)
    key = digest({'manifest': manifest, 'inventory': before})
    cached = read_state(state_path)
    mode = 'metadata-cache'
    if fresh or cached.get('verified_key') != key:
        common.verify_inputs(manifest)
        if inventory(paths) != before:
            raise ValueError('Inputs changed during verification')
        common.save(state_path, {'verified_key': key})
        mode = 'full-content'
    return {'mode': mode, 'identity': key}, paths, before


def source_inventory(repo):
    names = subprocess.check_output([
        'git', '-C', str(repo), 'ls-files', '-z', '--cached', '--others', '--exclude-standard',
        '--', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain*', '.cargo', 'crates', 'third-party',
    ]).decode().split('\0')
    return {name: common.sha256(repo / name) if (repo / name).is_file() else None
            for name in sorted(set(filter(None, names)))}


def affected_packages(before, after, packages, repo):
    """Invalidate only changed local packages, including deletions and old mtimes."""
    changed = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
    roots = sorted([(Path(p['manifest_path']).parent.resolve(), p['name'])
                    for p in packages if p['source'] is None], key=lambda p: len(p[0].parts), reverse=True)
    all_local = sorted({name for _, name in roots})
    selected = set()
    for name in changed:
        path = (repo / name).resolve()
        # Root/build configuration can affect any local package. Cargo handles
        # external dependency changes through its own configuration fingerprints.
        if path.name in ('Cargo.toml', 'Cargo.lock') or name.startswith(('.cargo/', 'rust-toolchain')):
            return all_local
        owner = next((package for root, package in roots if path.is_relative_to(root)), None)
        if owner is None:
            return all_local
        selected.add(owner)
    return sorted(selected)


def build(repo, state, directory, report):
    target = state / 'build'
    state_path = target / 'iteration-state.json'
    before = read_state(state_path)
    sources = source_inventory(repo)
    configuration = {'rustc': subprocess.check_output(['rustc', '-vV'], text=True),
                     'environment': {k: v for k, v in os.environ.items()
                                     if k.startswith(('CARGO_', 'RUST', 'CC', 'CXX', 'AR'))}}
    metadata = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--locked', '--format-version', '1'], cwd=repo))
    local = sorted({p['name'] for p in metadata['packages'] if p['source'] is None})
    invalidated = (local if before.get('configuration') != digest(configuration) else
                   affected_packages(before.get('sources', {}), sources, metadata['packages'], repo))
    report['build'] = {'source_content_sha256': digest(sources), 'configuration': digest(configuration),
                       'invalidated_packages': invalidated, 'target': str(target)}
    common.save(directory / 'source-inventory.json', sources)
    # Retain tracked patches plus new source bytes locally, so an uncommitted
    # candidate remains reconstructible after the next edit/build.
    (directory / 'source.patch').write_bytes(subprocess.check_output(['git', 'diff', 'HEAD', '--binary'], cwd=repo))
    untracked = subprocess.check_output(['git', 'ls-files', '-z', '--others', '--exclude-standard'], cwd=repo).decode().split('\0')
    for name in filter(None, untracked):
        if name in sources and sources[name] is not None:
            destination = directory / 'new-source' / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / name, destination)
    with (directory / 'build.log').open('wb') as log:
        # A failed/interrupted build must not leave a previous successful key
        # eligible for reuse after source is reverted with preserved timestamps.
        state_path.unlink(missing_ok=True)
        if invalidated and target.exists():
            command = ['cargo', 'clean', '--release', '--target-dir', str(target)]
            for package in invalidated:
                command.extend(['-p', package])
            subprocess.run(command, cwd=repo, stdout=log, stderr=subprocess.STDOUT, check=True)
        subprocess.run(['cargo', 'build', '--locked', '--release', '-p', 'bald', '--target-dir', str(target)],
                       cwd=repo, stdout=log, stderr=subprocess.STDOUT, check=True)
    if source_inventory(repo) != sources:
        raise ValueError('Source changed during build')
    common.save(state_path, {'configuration': digest(configuration), 'sources': sources})
    return target / 'release/bald.exe'


def reclaim(sample, executable, report_path, report):
    proof = sample.get('validation', {})
    expected = sample.get('artifacts')
    if (sample.get('failure') or sample.get('exit_code') != 0 or not expected
            or not proof.get('passed') or not proof.get('debug', {}).get('passed')
            or not proof.get('runtime') or proof.get('artifacts') != expected):
        raise ValueError('Refusing to reclaim unvalidated output')
    actual = common.output_artifacts(executable)
    if actual != expected:
        raise ValueError('Output changed before reclamation; retaining files')
    # Audit is durable before deletion. Only the known artifacts in this unique
    # diagnostic sample directory can be reclaimed; never follow report paths.
    owned = {str(executable), *(str(executable) + s for s in ('.pdb', '.lib', '.manifest'))}
    if any(item['path'] not in owned for item in actual):
        raise ValueError('Output is outside this diagnostic')
    sample['reclamation'] = {'independently_verified': actual, 'removed': []}
    common.save(report_path, report)
    for item in actual:
        Path(item['path']).unlink()
        sample['reclamation']['removed'].append(item['path'])
    common.save(report_path, report)


def run(args):
    started = time.perf_counter()
    repo = Path(__file__).resolve().parent.parent
    state = args.state.resolve()
    state.mkdir(parents=True, exist_ok=True)
    directory = state / 'runs' / datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S-%f')
    directory.mkdir(parents=True, exist_ok=False)
    report_path = directory / 'iteration.json'
    report = {'schema': 'bald.windows-application-iteration.v1', 'complete': False,
              'performance_claim_allowed': False, 'cache': 'as-is; diagnostic only',
              'head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
              'samples': [], 'started_utc': datetime.now(timezone.utc).isoformat()}
    common.save(report_path, report)
    print('REPORT', report_path, flush=True)
    chromium = applications.module('chromium_iteration', 'bench-chromium-windows.py')
    probe = applications.module('application_probe', 'probe-windows-app.py')
    try:
        with ExitStack() as locks:
            for root in dict.fromkeys([args.root.resolve(), state, Path(r'D:\chromium\src\out\BaldPerf')]):
                if root.is_dir():
                    locks.enter_context(chromium.exclusive_build(root))
            with stage(report, 'build'):
                supplied = args.bald.resolve() if args.bald else build(repo, state, directory, report)
                record = common.record(supplied)
                binary = state / 'tools' / record['sha256'] / 'bald.exe'
                binary.parent.mkdir(parents=True, exist_ok=True)
                if not binary.exists():
                    shutil.copyfile(supplied, binary)
                report['tool'] = common.record(binary)
                if report['tool']['sha256'] != record['sha256']:
                    raise ValueError('Immutable tool snapshot differs from built binary')
                report['externally_supplied_tool'] = bool(args.bald)
            with stage(report, 'setup'):
                lldb = args.llvm / 'bin/lldb.exe'
                python_home = Path(subprocess.check_output(['uv', 'python', 'find', '3.11'], text=True).strip()).parent
                scripts = [Path(__file__), Path(common.__file__), Path(applications.__file__), Path(probe.__file__), Path(chromium.__file__)]
                report['harness'] = [common.record(p) for p in scripts]
                report['debugger'] = common.record(lldb)
                report['environment'] = {k: os.environ.get(k) for k in ('BALD_LARGE_PAGES', 'RAYON_NUM_THREADS')}
            for name in args.only:
                manifest_path = args.root / f'{name}-capture/capture.json'
                manifest = json.loads(common.read_text(manifest_path))
                with stage(report, name + '.inputs'):
                    verification, paths, initial = check_inputs(manifest, state / f'{name}-inputs.json', args.fresh_inputs)
                watched = inventory([manifest_path, binary, lldb, *scripts])
                # The existing probe always executes functional and LLDB checks;
                # fast mode never turns mere successful linking into validation.
                with stage(report, name + '.idle'):
                    idle = chromium.quiet_cpu()
                for index in range(args.repeat):
                    if inventory(paths) != initial:
                        raise ValueError('Inputs changed before linking')
                    sample_dir = directory / name / str(index)
                    with stage(report, f'{name}.{index}.link-and-validation'):
                        sample = applications.run_sample(manifest, 'bald', binary, sample_dir, index, probe, lldb, python_home,
                                                         runtime_cache=state / 'runtime' / name)
                    sample['input_verification'] = verification
                    sample['pre_batch_cpu_percent'] = idle
                    report['samples'].append(sample)
                    common.save(report_path, report)
                    if sample.get('failure'):
                        raise ValueError(sample['failure'])
                    if inventory(paths) != initial or inventory([manifest_path, binary, lldb, *scripts]) != watched:
                        raise ValueError('Inputs, manifest or tools changed during sample')
                    if not args.keep_outputs:
                        with stage(report, f'{name}.{index}.reclaim'):
                            reclaim(sample, sample_dir / 'app.exe', report_path, report)
                    print(f'{name}: link {sample["seconds"]:.3f}s; native runtime + debugger passed', flush=True)
            report['complete'] = True
    except Exception as error:
        report['failure'] = str(error)
        raise
    finally:
        report['total_seconds'] = time.perf_counter() - started
        report['finished_utc'] = datetime.now(timezone.utc).isoformat()
        common.save(report_path, report)
        print(f'TOTAL {report["total_seconds"]:.3f}s; REPORT {report_path}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'D:\bald-workloads'))
    parser.add_argument('--state', type=Path, default=Path(r'D:\bald-workloads\.bald-iteration'))
    parser.add_argument('--only', nargs='+', required=True, choices=['sqlite', 'ripgrep', 'godot', 'clang', 'lld', 'blender'])
    parser.add_argument('--repeat', type=int, default=1)
    parser.add_argument('--bald', type=Path, help='Use an existing immutable native tool instead of building')
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--fresh-inputs', action='store_true', help='Force full pinned-input hashes; default reuses unchanged metadata')
    parser.add_argument('--keep-outputs', action='store_true', help='Keep successful diagnostic EXE/PDBs as well as reports and tools')
    args = parser.parse_args()
    if os.name != 'nt' or args.repeat < 1:
        parser.error('Run on native Windows with --repeat >= 1 after loading windows-env.ps1')
    run(args)


if __name__ == '__main__':
    main()
