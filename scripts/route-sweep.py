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


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def widths(text: str) -> list[int]:
    values = list(dict.fromkeys(positive_int(part) for part in text.split(",")))
    if not values:
        raise argparse.ArgumentTypeError("expected at least one worker width")
    return values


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
    expected_exit: int,
    timeout: float,
) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise RuntimeError("linker did not produce a non-empty output")
    if mode != "run":
        return
    completed = subprocess.run(
        [str(path), *verify_args],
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
    parser.add_argument("--threads", type=widths, default=widths("1,2,4,8"))
    parser.add_argument("--runs", type=positive_int, default=7)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--objective",
        choices=("post-expand", "total"),
        default="post-expand",
        help="rank the residual after expansion (default), or the complete link",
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
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument(
        "--output-root",
        type=Path,
        default=None,
        help="filesystem for temporary outputs (default: Python/TMPDIR choice)",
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
    return args


def main() -> int:
    args = parse_args()
    args.record_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    run_token = f"sweep-{time.time_ns()}-{os.getpid()}"
    samples: dict[int, list[int]] = {width: [] for width in args.threads}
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
                output = temporary / f"out-r{round_index}-t{width}"
                workload_id = f"{run_token}-r{round_index}-t{width}"
                before = set(args.record_dir.glob("route-*.json"))
                environment = os.environ.copy()
                environment.pop("RAYON_NUM_THREADS", None)
                environment.update(
                    BALD_CACHE="0",
                    BALD_NULL="0",
                    BALD_ROUTE_DIR=str(args.record_dir.resolve()),
                    BALD_ROUTE_WORKLOAD_ID=workload_id,
                )
                command = args.command + [
                    "--no-fork",
                    f"--threads={width}",
                    "-o",
                    str(output),
                ]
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
                    args.expected_exit,
                    args.timeout,
                )
                output_hashes.add(sha256(output))
                record = load_record(args.record_dir, before, workload_id)
                phases = record.get("phases", [])
                if not phases or phases[-1].get("name") != "write":
                    raise RuntimeError(f"record for {workload_id} is incomplete")
                elapsed = int(phases[-1]["total_wall_ns"])
                if args.objective == "post-expand":
                    expanded = next(
                        (phase for phase in phases if phase.get("name") == "expand"),
                        None,
                    )
                    if expanded is None:
                        raise RuntimeError(f"record for {workload_id} has no expand phase")
                    elapsed -= int(expanded["total_wall_ns"])
                samples[width].append(elapsed)
                print(
                    f"round {round_index + 1:>2}/{args.runs}  "
                    f"workers {width:>3}  {elapsed / 1e6:>9.3f} ms",
                    flush=True,
                )

    if len(output_hashes) != 1:
        raise RuntimeError(
            f"worker widths produced {len(output_hashes)} distinct output hashes"
        )

    print(f"\nobjective: {args.objective}")
    print("workers   median ms   minimum ms")
    ranked = []
    for width in args.threads:
        median = statistics.median(samples[width])
        minimum = min(samples[width])
        ranked.append((median, width))
        print(f"{width:>7} {median / 1e6:>11.3f} {minimum / 1e6:>12.3f}")
    best_median, best_width = min(ranked)
    print(f"\nmeasured route: {best_width} workers ({best_median / 1e6:.3f} ms median)")
    print(f"records: {args.record_dir.resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"route-sweep: {error}", file=sys.stderr)
        raise SystemExit(1)
