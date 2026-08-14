#!/usr/bin/env python3
"""Interleaved worker-width sweep for one direct Bald link invocation.

The linked output is always temporary. Workload records go to the explicitly
selected directory and are never copied into the repository by this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bench_env


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def widths(text: str) -> list[int | None]:
    values = []
    for part in text.split(","):
        value = None if part == "default" else positive_int(part)
        if value not in values:
            values.append(value)
    if not values:
        raise argparse.ArgumentTypeError(
            "expected at least one worker width or 'default'"
        )
    return values


def arm_name(width: int | None) -> str:
    return "default" if width is None else str(width)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_record(record_dir: Path, before: set[Path], workload_id: str) -> dict:
    candidates = set(record_dir.glob("route-*.json")) - before
    matches = []
    for path in candidates:
        with path.open(encoding="utf-8") as source:
            record = json.load(source)
        if record.get("workload_id") == workload_id:
            matches.append((path, record))
    if len(matches) != 1:
        raise RuntimeError(
            f"expected one record for {workload_id}, found {len(matches)}"
        )
    return matches[0][1]


def verify_output(
    path: Path,
    mode: str,
    verify_args: list[str],
    verify_argv0: str | None,
    expected_exit: int,
    timeout: float,
) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise RuntimeError("linker did not produce a non-empty output")
    if mode != "run":
        return
    command = [verify_argv0 or str(path), *verify_args]
    completed = subprocess.run(
        command,
        executable=str(path) if verify_argv0 else None,
        env=bench_env.controlled_environment(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != expected_exit:
        raise RuntimeError(
            f"linked output returned {completed.returncode}, expected {expected_exit}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--record-dir",
        type=Path,
        required=True,
        help="external or ignored directory for per-link JSON records",
    )
    parser.add_argument(
        "--threads",
        type=widths,
        default=widths("1,2,4,8"),
        help="comma-separated worker widths; 'default' selects Bald's policy",
    )
    parser.add_argument(
        "--bootstrap-threads",
        type=positive_int,
        help=(
            "fix expansion to this local-pool width and sweep independent "
            "post-expand pools (requires schema v3 or newer Bald)"
        ),
    )
    parser.add_argument(
        "--pool-lifecycle",
        choices=("fresh", "prewarmed", "precreated"),
        help=(
            "post-expand pool lifecycle for a two-stage sweep (default: "
            "fresh); requires --bootstrap-threads"
        ),
    )
    parser.add_argument("--runs", type=positive_int, default=7)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--objective",
        choices=("post-expand", "post-pool", "total"),
        default="post-expand",
        help=(
            "rank pool transition plus post-expand work (default), post-pool "
            "work only, or the complete link"
        ),
    )
    parser.add_argument(
        "--verify",
        choices=("run", "exists"),
        default="run",
        help="run each output (default), or only require a non-empty artifact",
    )
    parser.add_argument("--expected-exit", type=int, default=0)
    parser.add_argument(
        "--verify-arg",
        action="append",
        default=[],
        help="argument passed to the linked output; repeat as needed",
    )
    parser.add_argument(
        "--verify-argv0",
        help="override argv[0] when executing a multi-call output",
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument(
        "--output-root",
        type=Path,
        default=None,
        help="filesystem for temporary outputs (default: Python/TMPDIR choice)",
    )
    parser.add_argument(
        "--compiler-driver",
        action="store_true",
        help=(
            "the command is a compiler-driver link (for example clang "
            "--ld-path=/path/to/bald); pass Bald controls through -Wl,"
        ),
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="direct Bald command and link arguments, after --",
    )
    args = parser.parse_args()
    if args.command and args.command[0] == "--":
        args.command.pop(0)
    if not args.command:
        parser.error("a direct Bald command is required after --")
    if args.objective == "post-pool" and args.bootstrap_threads is None:
        parser.error("--objective post-pool requires --bootstrap-threads")
    if args.pool_lifecycle is not None and args.bootstrap_threads is None:
        parser.error("--pool-lifecycle requires --bootstrap-threads")
    return args


def main() -> int:
    args = parse_args()
    args.record_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    run_token = f"sweep-{time.time_ns()}-{os.getpid()}"
    samples: dict[int | None, list[int]] = {width: [] for width in args.threads}
    actual_workers: dict[int | None, set[int]] = {
        width: set() for width in args.threads
    }
    output_hashes: set[str] = set()

    if args.output_root is not None:
        args.output_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="bald-route-sweep-", dir=args.output_root
    ) as temporary:
        temporary = Path(temporary)
        for round_index in range(args.runs):
            order = args.threads.copy()
            rng.shuffle(order)
            for width in order:
                arm = arm_name(width)
                output = temporary / f"out-r{round_index}-t{arm}"
                workload_id = f"{run_token}-r{round_index}-t{arm}"
                before = set(args.record_dir.glob("route-*.json"))
                environment = bench_env.controlled_environment()
                environment.update(
                    BALD_CACHE="0",
                    BALD_NULL="0",
                    BALD_ROUTE_DIR=str(args.record_dir.resolve()),
                    BALD_ROUTE_WORKLOAD_ID=workload_id,
                )
                if args.bootstrap_threads is not None:
                    environment["BALD_ROUTE_BOOTSTRAP_THREADS"] = str(
                        args.bootstrap_threads
                    )
                    environment["BALD_ROUTE_POOL_LIFECYCLE"] = (
                        args.pool_lifecycle or "fresh"
                    )
                if args.compiler_driver:
                    controls = ["-Wl,--no-fork"]
                    if width is not None:
                        controls.append(f"-Wl,--threads={width}")
                else:
                    controls = ["--no-fork"]
                    if width is not None:
                        controls.append(f"--threads={width}")
                controls.extend(["-o", str(output)])
                command = args.command + controls
                completed = subprocess.run(
                    command,
                    env=environment,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=args.timeout,
                    check=False,
                )
                if completed.returncode != 0:
                    sys.stderr.write(completed.stderr)
                    raise RuntimeError(
                        f"link failed at round {round_index}, width {width}: "
                        f"exit {completed.returncode}"
                    )
                verify_output(
                    output,
                    args.verify,
                    args.verify_arg,
                    args.verify_argv0,
                    args.expected_exit,
                    args.timeout,
                )
                output_hashes.add(sha256(output))
                record = load_record(args.record_dir, before, workload_id)
                route = record.get("route", {})
                workers = int(route.get("workers", 0))
                if workers <= 0 or (width is not None and workers != width):
                    raise RuntimeError(
                        f"record for {workload_id} reports {workers} workers"
                    )
                bootstrap_workers = int(route.get("bootstrap_workers", workers))
                if (
                    args.bootstrap_threads is not None
                    and bootstrap_workers != args.bootstrap_threads
                ):
                    raise RuntimeError(
                        f"record for {workload_id} reports bootstrap width "
                        f"{bootstrap_workers}, expected {args.bootstrap_threads}"
                    )
                expected_lifecycle = "single"
                if args.bootstrap_threads is not None:
                    expected_lifecycle = args.pool_lifecycle or "fresh"
                lifecycle = route.get("pool_lifecycle", expected_lifecycle)
                if lifecycle != expected_lifecycle:
                    raise RuntimeError(
                        f"record for {workload_id} reports lifecycle "
                        f"{lifecycle!r}, expected {expected_lifecycle!r}"
                    )
                actual_workers[width].add(workers)
                phases = record.get("phases", [])
                terminal_names = (
                    {"write", "lto-cleanup"}
                    if int(record.get("version", 0)) >= 7
                    else {"write"}
                )
                if not phases or phases[-1].get("name") not in terminal_names:
                    raise RuntimeError(f"record for {workload_id} is incomplete")
                elapsed = int(phases[-1]["total_wall_ns"])
                boundary_name = {
                    "post-expand": "expand",
                    "post-pool": "route-pool",
                }.get(args.objective)
                if boundary_name is not None:
                    boundary = next(
                        (
                            phase
                            for phase in phases
                            if phase.get("name") == boundary_name
                        ),
                        None,
                    )
                    if boundary is None:
                        raise RuntimeError(
                            f"record for {workload_id} has no {boundary_name} phase"
                        )
                    elapsed -= int(boundary["total_wall_ns"])
                samples[width].append(elapsed)
                print(
                    f"round {round_index + 1:>2}/{args.runs}  "
                    f"route {arm:>7}  workers {workers:>3}  "
                    f"{elapsed / 1e6:>9.3f} ms",
                    flush=True,
                )

    if len(output_hashes) != 1:
        raise RuntimeError(
            f"worker widths produced {len(output_hashes)} distinct output hashes"
        )

    print(f"\nobjective: {args.objective}")
    if args.bootstrap_threads is not None:
        print(f"bootstrap workers: {args.bootstrap_threads}")
        print(f"pool lifecycle: {args.pool_lifecycle or 'fresh'}")
    print("  route  workers   median ms   minimum ms")
    ranked = []
    for index, width in enumerate(args.threads):
        median = statistics.median(samples[width])
        minimum = min(samples[width])
        workers = actual_workers[width]
        if len(workers) != 1:
            raise RuntimeError(
                f"route {arm_name(width)} used inconsistent workers: {sorted(workers)}"
            )
        actual = next(iter(workers))
        ranked.append((median, index, width, actual))
        print(
            f"{arm_name(width):>7} {actual:>8} {median / 1e6:>11.3f} "
            f"{minimum / 1e6:>12.3f}"
        )
    best_median, _, best_width, best_actual = min(ranked)
    print(
        f"\nmeasured route: {arm_name(best_width)} ({best_actual} workers, "
        f"{best_median / 1e6:.3f} ms median)"
    )
    print(f"records: {args.record_dir.resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"route-sweep: {error}", file=sys.stderr)
        raise SystemExit(1)
