#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Time links of generate-cross-elf-corpus.py workloads across linkers.

    scripts/bench-cross-elf.py CORPUS [CORPUS...] --linker bald='target/release/bald --no-fork' \\
        --linker mold='/path/to/mold --no-fork' [--kinds static,pie,shared,dyn] [--runs 7] [--verify]

Each --linker is NAME=COMMAND; the corpus arguments, -o and a fresh output
path are appended. The first linker also links CORPUS/libbig.so for the dyn
kind, outside timing. After one discarded warm-up round, every round runs
each linker once in a seeded order-balanced sequence (bench_stats), with
BALD_CACHE=0 and a removed output. The report gives median and minimum wall
time, median child CPU time, and each later linker's paired wall-time ratio
to the first with a round-resampling bootstrap 95% interval;
pass --no-fork to linkers that fork (bald, mold) so their CPU time is the
waited process's. Cross targets need no -m: the arguments carry it.

--verify links each linker's own libbig.so, then runs its static, pie and
dyn outputs of a hosted corpus (natively or under the corpus's qemu). Each
must print the checksum and exit 0 or 1, the same as the first linker. It
links separately from the timed rounds.

This is a screening harness. Confirm a small difference with
`bald-bench confirm` and its A/A control before relying on it.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import resource
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")

import bench_stats


def link_arguments(corpus: Path, kind: str) -> list[str]:
    return [line for line in (corpus / 'links' / f'{kind}.args').read_text().splitlines() if line]


def link(command: list[str], corpus: Path, kind: str, output: Path, environment: dict) -> subprocess.CompletedProcess:
    output.unlink(missing_ok=True)
    return subprocess.run([*command, *link_arguments(corpus, kind), '-o', str(output)],
                          env=environment, capture_output=True, text=True)


def run_output(manifest: dict, program: Path, library_directory: Path) -> tuple[int, str]:
    command = [str(program)]
    if manifest.get('qemu'):
        cpu = ['-cpu', manifest['qemu_cpu']] if manifest.get('qemu_cpu') else []
        command = [manifest['qemu'], *cpu, '-L', manifest['sysroot'], *command]
    result = subprocess.run(command, capture_output=True, text=True, timeout=300,
                            env=dict(os.environ, LD_LIBRARY_PATH=str(library_directory)))
    return result.returncode, result.stdout


def plausible(observed: tuple) -> bool:
    # main prints its checksum and exits with its low bit.
    return len(observed) == 2 and observed[0] in (0, 1) and observed[1].strip().isdigit()


def ensure_library(corpus: Path, manifest: dict, command: list[str], environment: dict) -> None:
    library = Path(manifest['library'])
    if library.exists():
        return
    result = link(command, corpus, 'shared', library, environment)
    if result.returncode:
        sys.exit(f'{corpus}: building {library} failed:\n{result.stderr[-2000:]}')


def verify(corpus: Path, manifest: dict, linkers: list, scratch: Path, environment: dict) -> bool:
    if not manifest['hosted']:
        print(f'{corpus.name}: freestanding corpus, nothing to run')
        return True
    ok = True
    libraries = {}
    for name, command in linkers:
        libraries[name] = scratch / f'lib-{name}'
        libraries[name].mkdir(exist_ok=True)
        result = link(command, corpus, 'shared', libraries[name] / 'libbig.so', environment)
        if result.returncode:
            print(f'{corpus.name:14} shared  {name:12} link failed: {result.stderr[-400:]}')
            ok = False
    for kind in ('static', 'pie', 'dyn'):
        results = {}
        for name, command in linkers:
            output = scratch / f'verify-{kind}-{name}'
            result = link(command, corpus, kind, output, environment)
            results[name] = (f'link failed: {result.stderr[-400:]}',) if result.returncode \
                else run_output(manifest, output, libraries[name])
        expected = results[linkers[0][0]]
        for name, observed in results.items():
            good = observed == expected and plausible(observed)
            ok &= good
            print(f'{corpus.name:14} {kind:7} {name:12} {"ok" if good else "MISMATCH"} {observed}')
    return ok


def bench(corpus: Path, kinds: list[str], linkers: list, runs: int, scratch: Path, environment: dict) -> None:
    commands = dict(linkers)
    names = [name for name, _ in linkers]
    for kind in kinds:
        if not (corpus / 'links' / f'{kind}.args').exists():
            continue
        wall, cpu, failed = {}, {}, set()
        key = f'{corpus.name}-{kind}'
        # One discarded warm-up round, then seeded order-balanced rounds.
        orders = [tuple(names)] + (bench_stats.balanced_arm_orders(names, runs, key) if len(names) > 1
                                   else [tuple(names)] * runs)
        for round_index, order in enumerate(orders):
            for name in order:
                if name in failed:
                    continue
                before = resource.getrusage(resource.RUSAGE_CHILDREN)
                started = time.perf_counter()
                result = link(commands[name], corpus, kind, scratch / f'{kind}-{name}', environment)
                elapsed = (time.perf_counter() - started) * 1000
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                if result.returncode:
                    print(f'{corpus.name} {kind} {name}: FAILED {result.stderr[-600:]}')
                    failed.add(name)
                elif round_index:
                    wall.setdefault(name, []).append(elapsed)
                    cpu.setdefault(name, []).append(
                        (after.ru_utime - before.ru_utime + after.ru_stime - before.ru_stime) * 1000)
        row = f'{corpus.name:14} {kind:7}'
        for name in names:
            samples = wall.get(name)
            row += f'  {name}: ' + (f'{statistics.median(samples):7.1f} ms (min {min(samples):7.1f}, '
                                    f'cpu {statistics.median(cpu[name]):7.0f})' if samples else 'FAIL')
        # Each later linker against the first, paired by round.
        first = wall.get(names[0])
        for name in names[1:]:
            samples = wall.get(name)
            if first and samples and len(first) == len(samples):
                point, low, high = bench_stats.paired_ratio(first, samples, f'{key}-{name}')
                row += f'  {name}/{names[0]} {point:.3f} [{low:.3f}, {high:.3f}]'
        print(row, flush=True)


def parse_linker(text: str) -> tuple[str, list[str]]:
    name, separator, command = text.partition('=')
    if not separator or not command:
        raise argparse.ArgumentTypeError('expected NAME=COMMAND')
    return name, shlex.split(command)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('corpora', nargs='+', type=Path)
    parser.add_argument('--linker', action='append', type=parse_linker, required=True)
    parser.add_argument('--kinds', default='static,pie,shared,dyn')
    parser.add_argument('--runs', type=int, default=7)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--scratch', type=Path, help='output directory (default: a temporary one, on /dev/shm when present)')
    a = parser.parse_args(argv)
    environment = dict(os.environ, BALD_CACHE='0')
    base = a.scratch or Path(tempfile.mkdtemp(prefix='bench-cross-elf-', dir='/dev/shm' if os.path.isdir('/dev/shm') else None))
    base.mkdir(parents=True, exist_ok=True)
    ok = True
    try:
        for corpus in a.corpora:
            manifest = json.loads((corpus / 'corpus.json').read_text())
            ensure_library(corpus, manifest, a.linker[0][1], environment)
            if a.verify:
                ok &= verify(corpus, manifest, a.linker, base, environment)
            else:
                bench(corpus, a.kinds.split(','), a.linker, a.runs, base, environment)
    finally:
        if not a.scratch:
            shutil.rmtree(base, ignore_errors=True)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
