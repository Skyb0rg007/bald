#!/usr/bin/env python3
"""Interleaved production-router audit for one Bald link invocation.

The action classes are the normal automatic policy, one or more explicit
single-pool controls, and one or more forced precreated two-stage routes.
Bald's schema-v3 internal total is the objective, so compiler-driver startup
is not part of the comparison. Every output is executed (unless
--verify=exists) and must be byte-identical across actions.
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


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def worker_list(text: str) -> list[int]:
    result: list[int] = []
    for part in text.split(","):
        value = positive_int(part)
        if value not in result:
            result.append(value)
    if not result:
        raise argparse.ArgumentTypeError("expected at least one worker width")
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_record(record_dir: Path, before: set[Path], workload_id: str) -> dict:
    matches = []
    for path in set(record_dir.glob("route-*.json")) - before:
        with path.open(encoding="utf-8") as source:
            record = json.load(source)
        if record.get("workload_id") == workload_id:
            matches.append(record)
    if len(matches) != 1:
        raise RuntimeError(
            f"expected one record for {workload_id}, found {len(matches)}"
        )
    return matches[0]


def verify_output(args: argparse.Namespace, output: Path) -> None:
    if not output.is_file() or output.stat().st_size == 0:
        raise RuntimeError("linker did not produce a non-empty output")
    if args.verify == "exists":
        return
    command = [args.verify_argv0 or str(output), *args.verify_arg]
    completed = subprocess.run(
        command,
        executable=str(output) if args.verify_argv0 else None,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=args.timeout,
        check=False,
    )
    if completed.returncode != args.expected_exit:
        raise RuntimeError(
            f"linked output returned {completed.returncode}, "
            f"expected {args.expected_exit}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record-dir", type=Path, required=True)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--runs", type=positive_int, default=31)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--single-workers", type=worker_list, required=True)
    parser.add_argument(
        "--route-workers", type=worker_list, default=worker_list("8,12")
    )
    parser.add_argument("--bootstrap-workers", type=positive_int, default=4)
    parser.add_argument("--verify", choices=("run", "exists"), default="run")
    parser.add_argument("--verify-arg", action="append", default=[])
    parser.add_argument("--verify-argv0")
    parser.add_argument("--expected-exit", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--compiler-driver", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command and args.command[0] == "--":
        args.command.pop(0)
    if not args.command:
        parser.error("a link command is required after --")
    return args


def main() -> int:
    args = parse_args()
    args.record_dir.mkdir(parents=True, exist_ok=True)
    if args.summary is not None:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
    if args.output_root is not None:
        args.output_root.mkdir(parents=True, exist_ok=True)

    actions: list[tuple[str, str, int | None]] = [
        ("automatic", "automatic", None),
    ]
    actions.extend((f"single-{n}", "single", n) for n in args.single_workers)
    actions.extend((f"route-{n}", "route", n) for n in args.route_workers)
    samples: dict[str, list[int]] = {name: [] for name, _, _ in actions}
    routes: dict[str, set[tuple[str, int, int]]] = {
        name: set() for name, _, _ in actions
    }
    output_hashes: set[str] = set()
    rng = random.Random(args.seed)
    run_token = f"production-{time.time_ns()}-{os.getpid()}"

    with tempfile.TemporaryDirectory(
        prefix="bald-route-production-", dir=args.output_root
    ) as temporary_text:
        temporary = Path(temporary_text)
        for round_index in range(args.runs):
            order = actions.copy()
            rng.shuffle(order)
            for name, kind, workers in order:
                output = temporary / f"out-r{round_index}-{name}"
                workload_id = f"{run_token}-r{round_index}-{name}"
                before = set(args.record_dir.glob("route-*.json"))
                environment = os.environ.copy()
                for variable in (
                    "RAYON_NUM_THREADS",
                    "BALD_ROUTE_BOOTSTRAP_THREADS",
                    "BALD_ROUTE_POOL_LIFECYCLE",
                ):
                    environment.pop(variable, None)
                environment.update(
                    BALD_CACHE="0",
                    BALD_NULL="0",
                    BALD_ROUTE_DIR=str(args.record_dir.resolve()),
                    BALD_ROUTE_WORKLOAD_ID=workload_id,
                )

                bald_controls = ["--no-fork"]
                if kind == "single":
                    environment["RAYON_NUM_THREADS"] = str(workers)
                elif kind == "route":
                    environment["BALD_ROUTE_BOOTSTRAP_THREADS"] = str(
                        args.bootstrap_workers
                    )
                    environment["BALD_ROUTE_POOL_LIFECYCLE"] = "precreated"
                    bald_controls.append(f"--threads={workers}")
                if args.compiler_driver:
                    controls = [f"-Wl,{control}" for control in bald_controls]
                else:
                    controls = bald_controls
                command = [*args.command, *controls, "-o", str(output)]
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
                        f"{name} failed in round {round_index + 1}: "
                        f"exit {completed.returncode}"
                    )
                verify_output(args, output)
                output_hashes.add(sha256(output))

                record = load_record(args.record_dir, before, workload_id)
                route = record.get("route", {})
                lifecycle = str(route.get("pool_lifecycle", ""))
                actual_bootstrap = int(route.get("bootstrap_workers", 0))
                actual_workers = int(route.get("workers", 0))
                if kind == "single" and (
                    lifecycle != "single"
                    or actual_bootstrap != workers
                    or actual_workers != workers
                ):
                    raise RuntimeError(f"{name} recorded an unexpected route: {route}")
                if kind == "route" and (
                    lifecycle != "precreated"
                    or actual_bootstrap != args.bootstrap_workers
                    or actual_workers != workers
                ):
                    raise RuntimeError(f"{name} recorded an unexpected route: {route}")
                if kind == "automatic" and lifecycle not in ("single", "precreated"):
                    raise RuntimeError(f"automatic recorded an unexpected route: {route}")
                routes[name].add((lifecycle, actual_bootstrap, actual_workers))

                phases = record.get("phases", [])
                if not phases or phases[-1].get("name") != "write":
                    raise RuntimeError(f"{name} produced an incomplete record")
                elapsed = int(phases[-1]["total_wall_ns"])
                samples[name].append(elapsed)
                print(
                    f"round {round_index + 1:>2}/{args.runs}  "
                    f"{name:>10}  {lifecycle:>10} "
                    f"{actual_bootstrap:>2}->{actual_workers:<2}  "
                    f"{elapsed / 1e6:>9.3f} ms",
                    flush=True,
                )

    if len(output_hashes) != 1:
        raise RuntimeError(
            f"actions produced {len(output_hashes)} distinct output hashes"
        )
    for name, observed in routes.items():
        if len(observed) != 1:
            raise RuntimeError(f"{name} used inconsistent routes: {sorted(observed)}")

    medians = {name: statistics.median(values) for name, values in samples.items()}
    baseline_name = min(
        (f"single-{n}" for n in args.single_workers), key=medians.__getitem__
    )
    baseline = medians[baseline_name]
    best = min(medians.values())
    result = {
        "runs": args.runs,
        "seed": args.seed,
        "output_sha256": next(iter(output_hashes)),
        "single_baseline": baseline_name,
        "actions": {
            name: {
                "route": list(next(iter(routes[name]))),
                "median_total_wall_ns": medians[name],
                "minimum_total_wall_ns": min(samples[name]),
                "ratio_to_single": medians[name] / baseline,
                "regret": medians[name] / best - 1.0,
            }
            for name, _, _ in actions
        },
    }
    if args.summary is not None:
        with args.summary.open("x", encoding="utf-8") as destination:
            json.dump(result, destination, indent=2, sort_keys=True)
            destination.write("\n")

    print("\n  action       route       median ms   minimum ms   vs single   regret")
    if len(args.single_workers) > 1:
        print(f"  best explicit single-pool baseline: {baseline_name}")
    for name, _, _ in actions:
        route = next(iter(routes[name]))
        print(
            f"{name:>10}  {route[0]:>10} {route[1]:>2}->{route[2]:<2}  "
            f"{medians[name] / 1e6:>9.3f}  {min(samples[name]) / 1e6:>10.3f}  "
            f"{medians[name] / baseline:>9.3f}  {medians[name] / best - 1:>7.3f}"
        )
    print(f"output sha256: {next(iter(output_hashes))}")
    print(f"records: {args.record_dir.resolve()}")
    if args.summary is not None:
        print(f"summary: {args.summary.resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"route-production-sweep: {error}", file=sys.stderr)
        raise SystemExit(1)
