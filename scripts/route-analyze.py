#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Summarize workload-routing sweeps and price fixed-width regret.

Each positional input is one workload session: either a directory containing
route-*.json records or a packed .jsonl.gz/.jsonl batch. Workloads are kept
separate deliberately; callers should split and hold out whole repositories,
not individual link invocations.
"""

from __future__ import annotations

import argparse
import gzip
import json
import statistics
import sys
from pathlib import Path
from typing import Iterator


SCHEMA = "bald.workload-shape"
VERSIONS = {1, 2, 3, 4, 5, 6, 7}
VARIABLE_GROUPS = {"pid", "recorded_unix_ns", "workload_id", "route", "phases"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--objective",
        choices=("post-expand", "post-pool", "total"),
        default="post-expand",
    )
    parser.add_argument(
        "--json",
        type=Path,
        help="also write the machine-readable report here (refuses overwrite)",
    )
    parser.add_argument(
        "inputs",
        type=Path,
        nargs="+",
        help="one raw record directory or packed JSON Lines file per workload",
    )
    return parser.parse_args()


def label(path: Path) -> str:
    name = path.name
    for suffix in (".jsonl.gz", ".jsonl", ".gz"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def records(path: Path) -> Iterator[dict]:
    if path.is_dir():
        paths = sorted(path.glob("route-*.json"))
        if not paths:
            raise ValueError(f"{path}: no route-*.json records")
        for record_path in paths:
            with record_path.open(encoding="utf-8") as source:
                yield json.load(source)
        return

    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}:{line_number}: {error}") from error


def validate(record: dict, source: Path) -> None:
    version = record.get("version")
    if record.get("schema") != SCHEMA or version not in VERSIONS:
        raise ValueError(
            f"{source}: expected {SCHEMA!r} version in {sorted(VERSIONS)}, got "
            f"{record.get('schema')!r} version {version!r}"
        )
    route = record.get("route", {})
    if not isinstance(route.get("workers"), int) or route["workers"] <= 0:
        raise ValueError(f"{source}: missing positive route.workers")
    if version == 4:
        if "speculative_workers" not in route:
            raise ValueError(f"{source}: schema v4 route lacks speculative_workers")
        speculative = route["speculative_workers"]
        if speculative is not None and (
            not isinstance(speculative, int) or speculative <= 0
        ):
            raise ValueError(
                f"{source}: route.speculative_workers must be null or positive"
            )
    if version >= 5:
        if "speculative_workers" in route:
            raise ValueError(f"{source}: schema v5+ route retains speculative_workers")
        if "intermediate_workers" not in route or "refinement_phase" not in route:
            raise ValueError(f"{source}: schema v5+ route lacks refinement fields")
        intermediate = route["intermediate_workers"]
        phase = route["refinement_phase"]
        if intermediate is not None and (
            not isinstance(intermediate, int) or intermediate <= 0
        ):
            raise ValueError(
                f"{source}: route.intermediate_workers must be null or positive"
            )
        if phase not in (None, "extraction"):
            raise ValueError(f"{source}: invalid route.refinement_phase {phase!r}")
        if (intermediate is None) != (phase is None):
            raise ValueError(
                f"{source}: intermediate workers and refinement phase must agree"
            )
    if version == 6:
        if record.get("measurement", {}) != {
            "cpu_scope": "process-tree",
            "minor_fault_scope": "process-tree",
        }:
            raise ValueError(f"{source}: schema v6 has invalid measurement scope")
    if version >= 7:
        if record.get("measurement", {}) != {
            "wall_scope": "main-entry-through-output-completion-and-plugin-cleanup",
            "cpu_scope": "link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot",
            "minor_fault_scope": "link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot",
            "excluded_work": [
                "route-observation-probes",
                "route-record-serialization",
                "success-notification",
                "post-notify-teardown",
            ],
            "excluded_resources": [
                "fork-coordinator-after-prefork-snapshot",
                "unreaped-descendants",
            ],
        }:
            raise ValueError(f"{source}: schema v7 has invalid measurement scope")
    if version >= 6:
        if any(
            "child_cpu_ns" not in sample or "child_minor_faults" not in sample
            for sample in record.get("phases", [])
        ):
            raise ValueError(f"{source}: schema v6 lacks child resource counters")


def elapsed_ns(record: dict, objective: str) -> int:
    phases = record.get("phases")
    terminal_names = (
        {"write", "lto-cleanup"}
        if int(record.get("version", 0)) >= 7
        else {"write"}
    )
    if not phases or phases[-1].get("name") not in terminal_names:
        raise ValueError("record has no terminal write phase")
    elapsed = int(phases[-1]["total_wall_ns"])
    boundary_name = {
        "post-expand": "expand",
        "post-pool": "route-pool",
    }.get(objective)
    if boundary_name is not None:
        boundary = next(
            (phase for phase in phases if phase.get("name") == boundary_name), None
        )
        if boundary is None:
            raise ValueError(f"record has no {boundary_name} phase")
        elapsed -= int(boundary["total_wall_ns"])
    if elapsed < 0:
        raise ValueError(f"record has negative {objective} elapsed time")
    return elapsed


def stable_shape(record: dict) -> dict:
    return {key: value for key, value in record.items() if key not in VARIABLE_GROUPS}


def median_absolute_deviation(values: list[int], median: float) -> float:
    return statistics.median(abs(value - median) for value in values)


def feature_summary(shape: dict) -> dict:
    command = shape["command"]
    expanded = shape["expanded"]
    extraction = shape["extraction"]
    live = shape["live"]
    return {
        "command_inputs": command["inputs"],
        "estimated_input_bytes": command["estimated_input_bytes"],
        "expanded_units": expanded["units"],
        "expanded_archive_members": expanded["archive_members"],
        "selected_archive_members": extraction["archive_members_selected"],
        "live_objects": live["objects"],
        "live_sections": live["sections"],
        "live_symbols": live["symbols"],
        "live_relocations": live["relocations"],
        "debug_bytes": live["debug_section_bytes"],
        "output_bytes": shape["result"]["output_bytes"],
        "gc_sections": shape["semantics"]["gc_sections"],
    }


def analyze_one(path: Path, objective: str) -> dict:
    by_width: dict[int, list[int]] = {}
    route_pool_by_width: dict[int, list[int]] = {}
    startup_wall_by_width: dict[int, list[int]] = {}
    bootstrap_pool_wall_by_width: dict[int, list[int]] = {}
    expand_work_wall_by_width: dict[int, list[int]] = {}
    expand_work_cpu_by_width: dict[int, list[int]] = {}
    expand_wall_by_width: dict[int, list[int]] = {}
    expand_cpu_by_width: dict[int, list[int]] = {}
    bootstrap_by_width: dict[int, set[int]] = {}
    lifecycle_by_width: dict[int, set[str]] = {}
    speculative_by_width: dict[int, set[int | None]] = {}
    intermediate_by_width: dict[int, set[int | None]] = {}
    refinement_by_width: dict[int, set[str | None]] = {}
    shape = None
    count = 0
    for record in records(path):
        validate(record, path)
        current_shape = stable_shape(record)
        if shape is None:
            shape = current_shape
        elif current_shape != shape:
            raise ValueError(f"{path}: workload shape changed between records")
        width = record["route"]["workers"]
        by_width.setdefault(width, []).append(elapsed_ns(record, objective))
        route_pool = next(
            (
                phase
                for phase in record.get("phases", [])
                if phase.get("name") == "route-pool"
            ),
            None,
        )
        if route_pool is not None:
            route_pool_by_width.setdefault(width, []).append(
                int(route_pool["wall_ns"])
            )
        startup = next(
            (
                phase
                for phase in record.get("phases", [])
                if phase.get("name") == "startup"
            ),
            None,
        )
        bootstrap_pool = next(
            (
                phase
                for phase in record.get("phases", [])
                if phase.get("name") == "bootstrap-pool"
            ),
            None,
        )
        expand = next(
            (
                phase
                for phase in record.get("phases", [])
                if phase.get("name") == "expand"
            ),
            None,
        )
        expand_work = next(
            (
                phase
                for phase in record.get("phases", [])
                if phase.get("name") == "expand-work"
            ),
            None,
        )
        if startup is not None:
            startup_wall_by_width.setdefault(width, []).append(
                int(startup["wall_ns"])
            )
        if bootstrap_pool is not None:
            bootstrap_pool_wall_by_width.setdefault(width, []).append(
                int(bootstrap_pool["wall_ns"])
            )
        if expand_work is not None:
            expand_work_wall_by_width.setdefault(width, []).append(
                int(expand_work["wall_ns"])
            )
            expand_work_cpu_by_width.setdefault(width, []).append(
                int(expand_work["cpu_ns"])
            )
        if expand is not None:
            expand_wall_by_width.setdefault(width, []).append(int(expand["wall_ns"]))
            expand_cpu_by_width.setdefault(width, []).append(int(expand["cpu_ns"]))
        if record["version"] >= 2:
            bootstrap_by_width.setdefault(width, set()).add(
                int(record["route"]["bootstrap_workers"])
            )
        route_pool_present = any(
            phase.get("name") == "route-pool" for phase in record.get("phases", [])
        )
        lifecycle = record["route"].get(
            "pool_lifecycle", "fresh" if route_pool_present else "single"
        )
        lifecycle_by_width.setdefault(width, set()).add(lifecycle)
        speculative_by_width.setdefault(width, set()).add(
            record["route"].get("speculative_workers")
        )
        intermediate_by_width.setdefault(width, set()).add(
            record["route"].get("intermediate_workers")
        )
        refinement_by_width.setdefault(width, set()).add(
            record["route"].get("refinement_phase")
        )
        count += 1
    if shape is None:
        raise ValueError(f"{path}: no records")
    if len(by_width) < 2:
        raise ValueError(f"{path}: need at least two worker widths")

    widths = {}
    for width, samples in sorted(by_width.items()):
        median = statistics.median(samples)
        widths[width] = {
            "samples": len(samples),
            "median_ns": median,
            "minimum_ns": min(samples),
            "mad_ns": median_absolute_deviation(samples, median),
        }
    sample_counts = {row["samples"] for row in widths.values()}
    if len(sample_counts) != 1:
        detail = ", ".join(
            f"{width}={row['samples']}" for width, row in widths.items()
        )
        raise ValueError(f"{path}: incomplete sweep; samples by width: {detail}")
    if route_pool_by_width:
        for width, samples in by_width.items():
            pool_samples = route_pool_by_width.get(width, [])
            if len(pool_samples) != len(samples):
                raise ValueError(
                    f"{path}: route-pool phase is missing from some records"
                )
            widths[width]["route_pool_median_ns"] = statistics.median(pool_samples)
    for width, samples in by_width.items():
        startup_samples = startup_wall_by_width.get(width, [])
        bootstrap_pool_samples = bootstrap_pool_wall_by_width.get(width, [])
        expand_work_wall_samples = expand_work_wall_by_width.get(width, [])
        expand_work_cpu_samples = expand_work_cpu_by_width.get(width, [])
        expand_wall_samples = expand_wall_by_width.get(width, [])
        expand_cpu_samples = expand_cpu_by_width.get(width, [])
        if len(startup_samples) == len(samples):
            widths[width]["startup_wall_median_ns"] = statistics.median(
                startup_samples
            )
        if len(bootstrap_pool_samples) == len(samples):
            widths[width]["bootstrap_pool_wall_median_ns"] = statistics.median(
                bootstrap_pool_samples
            )
        if len(expand_work_wall_samples) == len(samples):
            widths[width]["expand_work_wall_median_ns"] = statistics.median(
                expand_work_wall_samples
            )
        if len(expand_work_cpu_samples) == len(samples):
            widths[width]["expand_work_cpu_median_ns"] = statistics.median(
                expand_work_cpu_samples
            )
        if len(expand_wall_samples) == len(samples):
            widths[width]["expand_wall_median_ns"] = statistics.median(
                expand_wall_samples
            )
        if len(expand_cpu_samples) == len(samples):
            widths[width]["expand_cpu_median_ns"] = statistics.median(
                expand_cpu_samples
            )
    for width, bootstrap_values in bootstrap_by_width.items():
        if len(bootstrap_values) != 1:
            raise ValueError(
                f"{path}: route {width} used bootstrap widths "
                f"{sorted(bootstrap_values)}"
            )
    for width, lifecycle_values in lifecycle_by_width.items():
        if len(lifecycle_values) != 1:
            raise ValueError(
                f"{path}: route {width} used pool lifecycles "
                f"{sorted(lifecycle_values)}"
            )
    for width, speculative_values in speculative_by_width.items():
        if len(speculative_values) != 1:
            raise ValueError(
                f"{path}: route {width} used speculative widths "
                f"{list(speculative_values)}"
            )
    for width, intermediate_values in intermediate_by_width.items():
        if len(intermediate_values) != 1:
            raise ValueError(
                f"{path}: route {width} used intermediate widths "
                f"{list(intermediate_values)}"
            )
    for width, refinement_values in refinement_by_width.items():
        if len(refinement_values) != 1:
            raise ValueError(
                f"{path}: route {width} used refinement phases "
                f"{list(refinement_values)}"
            )
    all_bootstrap = set().union(*bootstrap_by_width.values()) if bootstrap_by_width else set()
    all_lifecycles = set().union(*lifecycle_by_width.values())
    all_speculative = set().union(*speculative_by_width.values())
    all_intermediate = set().union(*intermediate_by_width.values())
    all_refinement = set().union(*refinement_by_width.values())
    best_width = min(widths, key=lambda width: (widths[width]["median_ns"], width))
    best = widths[best_width]["median_ns"]
    for row in widths.values():
        row["regret"] = row["median_ns"] / best - 1.0
    ranked = sorted(widths, key=lambda width: (widths[width]["median_ns"], width))
    margin = widths[ranked[1]]["median_ns"] / best - 1.0
    return {
        "label": label(path),
        "source": str(path.resolve()),
        "schema_version": shape["version"],
        "bootstrap_workers": next(iter(all_bootstrap))
        if len(all_bootstrap) == 1
        else None,
        "pool_lifecycle": next(iter(all_lifecycles))
        if len(all_lifecycles) == 1
        else None,
        "speculative_workers": next(iter(all_speculative))
        if len(all_speculative) == 1
        else None,
        "intermediate_workers": next(iter(all_intermediate))
        if len(all_intermediate) == 1
        else None,
        "refinement_phase": next(iter(all_refinement))
        if len(all_refinement) == 1
        else None,
        "records": count,
        "best_width": best_width,
        "winner_margin": margin,
        "features": feature_summary(shape),
        "widths": widths,
    }


def fixed_widths(workloads: list[dict]) -> list[dict]:
    common = set(workloads[0]["widths"])
    for workload in workloads[1:]:
        common &= set(workload["widths"])
    if not common:
        raise ValueError("workloads have no worker width in common")
    rows = []
    for width in sorted(common):
        regrets = [workload["widths"][width]["regret"] for workload in workloads]
        rows.append(
            {
                "width": width,
                "mean_regret": statistics.mean(regrets),
                "median_regret": statistics.median(regrets),
                "worst_regret": max(regrets),
            }
        )
    return rows


def ms(nanoseconds: float) -> float:
    return nanoseconds / 1_000_000


def print_report(report: dict) -> None:
    print(f"objective: {report['objective']}")
    for workload in report["workloads"]:
        features = workload["features"]
        print(f"\n== {workload['label']} ({workload['records']} records) ==")
        if workload["schema_version"] == 1:
            print("pool: schema v1; bootstrap width was not recorded separately")
        elif workload["bootstrap_workers"] is None:
            print(
                f"pool: schema v{workload['schema_version']}; bootstrap width "
                f"varies with the route; "
                f"lifecycle={workload['pool_lifecycle'] or 'varies'}"
            )
        else:
            print(
                f"pool: schema v{workload['schema_version']}; fixed bootstrap "
                f"{workload['bootstrap_workers']} workers; "
                f"lifecycle={workload['pool_lifecycle'] or 'varies'}"
            )
        print(
            "shape: "
            f"command_inputs={features['command_inputs']} "
            f"expanded_units={features['expanded_units']} "
            f"selected_archive_members={features['selected_archive_members']} "
            f"live_objects={features['live_objects']} "
            f"sections={features['live_sections']} "
            f"symbols={features['live_symbols']} "
            f"relocations={features['live_relocations']} "
            f"output_bytes={features['output_bytes']} "
            f"gc={str(features['gc_sections']).lower()}"
        )
        has_route_pool = all(
            "route_pool_median_ns" in row for row in workload["widths"].values()
        )
        if has_route_pool:
            print(
                "workers  n   median ms   pool ms   MAD ms   minimum ms   regret"
            )
        else:
            print("workers  n   median ms   MAD ms   minimum ms   regret")
        for width, row in workload["widths"].items():
            marker = " *" if width == workload["best_width"] else ""
            columns = (
                f"{width:>7} {row['samples']:>2} "
                f"{ms(row['median_ns']):>11.3f} "
            )
            if has_route_pool:
                columns += f"{ms(row['route_pool_median_ns']):>9.3f} "
            columns += (
                f"{ms(row['mad_ns']):>8.3f} "
                f"{ms(row['minimum_ns']):>12.3f} "
                f"{row['regret'] * 100:>7.1f}%{marker}"
            )
            print(columns)
        print(
            f"winner: {workload['best_width']} workers; "
            f"margin over runner-up {workload['winner_margin'] * 100:.1f}%"
        )

    print("\n== one fixed width across these workloads ==")
    print("workers   mean regret   median regret   worst regret")
    for row in report["fixed_widths"]:
        print(
            f"{row['width']:>7} "
            f"{row['mean_regret'] * 100:>12.1f}% "
            f"{row['median_regret'] * 100:>14.1f}% "
            f"{row['worst_regret'] * 100:>12.1f}%"
        )


def main() -> int:
    args = parse_args()
    workloads = [analyze_one(path, args.objective) for path in args.inputs]
    names = [workload["label"] for workload in workloads]
    if len(names) != len(set(names)):
        raise ValueError("input labels are not unique; rename the batches")
    report = {
        "schema": "bald.routing-analysis",
        "version": 1,
        "objective": args.objective,
        "workloads": workloads,
        "fixed_widths": fixed_widths(workloads),
    }
    print_report(report)
    if args.json:
        with args.json.open("x", encoding="utf-8") as destination:
            json.dump(report, destination, indent=2, sort_keys=True)
            destination.write("\n")
        print(f"\njson: {args.json.resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"route-analyze: {error}", file=sys.stderr)
        raise SystemExit(1)
