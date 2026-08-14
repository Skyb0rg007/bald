#!/usr/bin/env python3
"""Interleaved production-router audit for one Bald link invocation.

The action classes are the normal automatic policy, one or more explicit
single-pool controls, and one or more forced two-stage routes using one
selected post-pool lifecycle.
Bald's workload-record internal total is the objective, so compiler-driver
startup is not part of the comparison. Every output is executed (unless
--verify=exists) and must be byte-identical across actions.

When --paired-single or --paired-route is supplied, automatic and that
predeclared control run next to each other in balanced order. The median of
their per-round ratios is then the primary production-policy statistic. Other
actions remain shuffled oracle probes, but cannot separate or systematically
precede the primary pair.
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


def worker_list(text: str) -> list[int]:
    result: list[int] = []
    for part in text.split(","):
        value = positive_int(part)
        if value not in result:
            result.append(value)
    if not result:
        raise argparse.ArgumentTypeError("expected at least one worker width")
    return result


def optional_worker_list(text: str) -> list[int]:
    if text == "none":
        return []
    return worker_list(text)


def route_action_name(lifecycle: str, workers: int) -> str:
    """Keep historical names stable while labelling non-production routes."""
    if lifecycle == "precreated":
        return f"route-{workers}"
    return f"{lifecycle}-{workers}"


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
        env=bench_env.controlled_environment(),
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
    paired = parser.add_mutually_exclusive_group()
    paired.add_argument(
        "--paired-single",
        type=positive_int,
        help=(
            "single-pool worker width to pair adjacently with automatic; "
            "must also appear in --single-workers"
        ),
    )
    paired.add_argument(
        "--paired-route",
        type=positive_int,
        help=(
            "forced post-pool worker width to pair adjacently with automatic; "
            "uses --route-lifecycle and must also appear in --route-workers"
        ),
    )
    parser.add_argument(
        "--route-workers",
        type=optional_worker_list,
        default=worker_list("8,12"),
        help="comma-separated post-pool widths, or 'none'",
    )
    parser.add_argument(
        "--route-lifecycle",
        choices=("fresh", "prewarmed", "precreated"),
        default="precreated",
        help=(
            "post-pool lifecycle for every forced two-stage route "
            "(default: precreated)"
        ),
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
    if (
        args.paired_single is not None
        and args.paired_single not in args.single_workers
    ):
        parser.error("--paired-single must also appear in --single-workers")
    if args.paired_route is not None and args.paired_route not in args.route_workers:
        parser.error("--paired-route must also appear in --route-workers")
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
    actions.extend(
        (route_action_name(args.route_lifecycle, n), "route", n)
        for n in args.route_workers
    )
    actions_by_name = {action[0]: action for action in actions}
    if args.paired_single is not None:
        paired_control = f"single-{args.paired_single}"
    elif args.paired_route is not None:
        paired_control = route_action_name(args.route_lifecycle, args.paired_route)
    else:
        paired_control = None
    samples: dict[str, list[int]] = {name: [] for name, _, _ in actions}
    routes: dict[str, set[tuple[str, int, int]]] = {
        name: set() for name, _, _ in actions
    }
    speculative_workers: dict[str, set[int | None]] = {
        name: set() for name, _, _ in actions
    }
    intermediate_workers: dict[str, set[int | None]] = {
        name: set() for name, _, _ in actions
    }
    refinement_phases: dict[str, set[str | None]] = {
        name: set() for name, _, _ in actions
    }
    schema_versions: dict[str, set[int]] = {name: set() for name, _, _ in actions}
    output_hashes: set[str] = set()
    rng = random.Random(args.seed)
    run_token = f"production-{time.time_ns()}-{os.getpid()}"

    with tempfile.TemporaryDirectory(
        prefix="bald-route-production-", dir=args.output_root
    ) as temporary_text:
        temporary = Path(temporary_text)
        for round_index in range(args.runs):
            if paired_control is None:
                order = actions.copy()
                rng.shuffle(order)
            else:
                pair = [
                    actions_by_name["automatic"],
                    actions_by_name[paired_control],
                ]
                if (round_index + args.seed) % 2:
                    pair.reverse()
                blocks = [
                    [action]
                    for action in actions
                    if action[0] not in ("automatic", paired_control)
                ]
                blocks.append(pair)
                rng.shuffle(blocks)
                order = [action for block in blocks for action in block]
            for name, kind, workers in order:
                output = temporary / f"out-r{round_index}-{name}"
                workload_id = f"{run_token}-r{round_index}-{name}"
                before = set(args.record_dir.glob("route-*.json"))
                environment = bench_env.controlled_environment()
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
                    environment["BALD_ROUTE_POOL_LIFECYCLE"] = args.route_lifecycle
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
                # Large debug executables can be hundreds of MiB. Keeping one
                # output per action and round until the end of a long sweep
                # can exhaust even a generously sized tmpfs, although only
                # the verified content hash is needed after this point.
                output.unlink()

                record = load_record(args.record_dir, before, workload_id)
                route = record.get("route", {})
                schema_version = int(record.get("version", 0))
                if (
                    record.get("schema") != "bald.workload-shape"
                    or schema_version not in range(1, 8)
                ):
                    raise RuntimeError(
                        f"{name} recorded an unsupported schema: "
                        f"{record.get('schema')!r} version {schema_version}"
                    )
                lifecycle = str(route.get("pool_lifecycle", ""))
                actual_bootstrap = int(route.get("bootstrap_workers", 0))
                actual_workers = int(route.get("workers", 0))
                actual_speculative = route.get("speculative_workers")
                actual_intermediate = route.get("intermediate_workers")
                actual_refinement = route.get("refinement_phase")
                if actual_speculative is not None and (
                    not isinstance(actual_speculative, int)
                    or actual_speculative <= 0
                ):
                    raise RuntimeError(
                        f"{name} recorded invalid speculative workers: {route}"
                    )
                if actual_intermediate is not None and (
                    not isinstance(actual_intermediate, int)
                    or actual_intermediate <= 0
                ):
                    raise RuntimeError(
                        f"{name} recorded invalid intermediate workers: {route}"
                    )
                if actual_refinement not in (None, "extraction", "expanded"):
                    raise RuntimeError(
                        f"{name} recorded invalid refinement phase: {route}"
                    )
                if schema_version == 4 and "speculative_workers" not in route:
                    raise RuntimeError(f"{name} schema v4 lacks speculation: {route}")
                if schema_version >= 5 and (
                    "speculative_workers" in route
                    or "intermediate_workers" not in route
                    or "refinement_phase" not in route
                    or (actual_intermediate is None) != (actual_refinement is None)
                ):
                    raise RuntimeError(f"{name} schema v5+ route is invalid: {route}")
                if kind == "single" and (
                    lifecycle != "single"
                    or actual_bootstrap != workers
                    or actual_workers != workers
                    or actual_speculative is not None
                    or actual_intermediate is not None
                    or actual_refinement is not None
                ):
                    raise RuntimeError(f"{name} recorded an unexpected route: {route}")
                if kind == "route" and (
                    lifecycle != args.route_lifecycle
                    or actual_bootstrap != args.bootstrap_workers
                    or actual_workers != workers
                    or actual_speculative is not None
                    or actual_intermediate is not None
                    or actual_refinement is not None
                ):
                    raise RuntimeError(f"{name} recorded an unexpected route: {route}")
                if kind == "automatic" and lifecycle not in (
                    "single",
                    "fresh",
                    "precreated",
                ):
                    raise RuntimeError(f"automatic recorded an unexpected route: {route}")
                if kind == "automatic" and schema_version == 4 and (
                    (lifecycle == "fresh") != (actual_speculative is not None)
                ):
                    raise RuntimeError(
                        "automatic fresh routes must report a speculative pool, "
                        f"and other automatic routes must not: {route}"
                    )
                if kind == "automatic" and schema_version >= 5 and (
                    actual_speculative is not None
                    or (
                        lifecycle == "fresh"
                        and (
                            actual_intermediate is None
                            or actual_refinement not in ("extraction", "expanded")
                        )
                    )
                ):
                    raise RuntimeError(
                        "automatic v5 fresh routes require an extraction "
                        f"intermediate and no speculative pool: {route}"
                    )
                routes[name].add((lifecycle, actual_bootstrap, actual_workers))
                speculative_workers[name].add(actual_speculative)
                intermediate_workers[name].add(actual_intermediate)
                refinement_phases[name].add(actual_refinement)
                schema_versions[name].add(schema_version)

                phases = record.get("phases", [])
                terminal_names = (
                    {"write", "lto-cleanup"}
                    if schema_version >= 7
                    else {"write"}
                )
                if not phases or phases[-1].get("name") not in terminal_names:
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
    for name, observed in speculative_workers.items():
        if len(observed) != 1:
            raise RuntimeError(
                f"{name} used inconsistent speculative widths: {list(observed)}"
            )
    for name, observed in intermediate_workers.items():
        if len(observed) != 1:
            raise RuntimeError(
                f"{name} used inconsistent intermediate widths: {list(observed)}"
            )
    for name, observed in refinement_phases.items():
        if len(observed) != 1:
            raise RuntimeError(
                f"{name} used inconsistent refinement phases: {list(observed)}"
            )
    for name, observed in schema_versions.items():
        if len(observed) != 1:
            raise RuntimeError(
                f"{name} used inconsistent schema versions: {sorted(observed)}"
            )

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
                "schema_version": next(iter(schema_versions[name])),
                "speculative_workers": next(iter(speculative_workers[name])),
                "intermediate_workers": next(iter(intermediate_workers[name])),
                "refinement_phase": next(iter(refinement_phases[name])),
                "median_total_wall_ns": medians[name],
                "minimum_total_wall_ns": min(samples[name]),
                "ratio_to_single": medians[name] / baseline,
                "regret": medians[name] / best - 1.0,
            }
            for name, _, _ in actions
        },
    }
    if paired_control is not None:
        pair_ratios = [
            automatic / control
            for automatic, control in zip(
                samples["automatic"], samples[paired_control], strict=True
            )
        ]
        result["automatic_paired_control"] = {
            "control": paired_control,
            "pairs": len(pair_ratios),
            "median_ratio": statistics.median(pair_ratios),
            "mean_ratio": statistics.mean(pair_ratios),
            "automatic_wins": sum(ratio < 1.0 for ratio in pair_ratios),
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
    if paired_control is not None:
        paired = result["automatic_paired_control"]
        print(
            f"automatic/{paired_control} paired median: "
            f"{paired['median_ratio']:.3f} "
            f"({paired['automatic_wins']}/{paired['pairs']} automatic wins)"
        )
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
