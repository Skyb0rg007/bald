#!/usr/bin/env python3
"""Analyze a real-build route-prevalence replay manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


FOUR_MIB = 4 << 20
TWENTY_FOUR_MIB = 24 << 20
OPENABLE_CELLS = {
    "direct-1-under-4m",
    "other-2-under-4m",
    "three-under-4m",
    "four-to-15-under-4m",
    "moderate-byte-light",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True)
    return parser.parse_args()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def classify(record: dict[str, Any]) -> str:
    command = record["command"]
    inputs = int(command["inputs"])
    direct = int(command["direct_files"])
    estimated = command.get("estimated_input_bytes")
    if estimated is None:
        return "unknown-bytes"
    estimated = int(estimated)
    if inputs == 1 and direct == 1 and estimated < FOUR_MIB:
        return "direct-1-under-4m"
    if inputs == 2 and estimated < FOUR_MIB:
        return "direct-2-under-4m" if direct == 2 else "other-2-under-4m"
    if inputs == 3 and estimated < FOUR_MIB:
        return "three-under-4m"
    if 4 <= inputs <= 15 and estimated < FOUR_MIB:
        return "four-to-15-under-4m"
    if 300 <= inputs < 500:
        return (
            "moderate-byte-large"
            if estimated >= TWENTY_FOUR_MIB
            else "moderate-byte-light"
        )
    if inputs >= 500:
        return "large-count"
    return "sub300-other"


def route_label(record: dict[str, Any]) -> str:
    route = record["route"]
    lifecycle = str(route["pool_lifecycle"])
    bootstrap = int(route["bootstrap_workers"])
    workers = int(route["workers"])
    intermediate = route.get("intermediate_workers")
    if lifecycle == "single":
        return f"single-{workers}"
    label = f"{lifecycle}-{bootstrap}-to-{workers}"
    if intermediate is not None:
        label += f"-via-{int(intermediate)}"
    return label


def total_wall_ns(record: dict[str, Any]) -> int:
    phases = record.get("phases")
    if not isinstance(phases, list) or not phases:
        raise ValueError("route record has no phases")
    terminal = phases[-1]
    terminal_names = (
        {"write", "lto-cleanup"}
        if int(record.get("version", 0)) >= 7
        else {"write"}
    )
    if terminal.get("name") not in terminal_names:
        raise ValueError("route record has no terminal write phase")
    return int(terminal["total_wall_ns"])


def mean(values: list[float]) -> float:
    return statistics.fmean(values) if values else 0.0


def analyze(manifest_path: Path) -> dict[str, Any]:
    with manifest_path.open(encoding="utf-8") as source:
        manifest = json.load(source)
    if (
        manifest.get("schema") != "bald.route-prevalence-census"
        or manifest.get("version") != 1
    ):
        raise ValueError("unexpected census manifest schema or version")
    root = manifest_path.parent

    rows: list[dict[str, Any]] = []
    projects: set[str] = set()
    populations: set[str] = set()
    for entry in manifest.get("entries", []):
        if entry.get("status") != "success":
            continue
        route_path = root / entry["route_record"]
        if sha256_file(route_path) != entry["route_sha256"]:
            raise ValueError(f"route checksum mismatch: {route_path}")
        with route_path.open(encoding="utf-8") as source:
            record = json.load(source)
        if (
            record.get("schema") != "bald.workload-shape"
            or record.get("version") not in {5, 6, 7}
        ):
            raise ValueError(f"unexpected route schema: {route_path}")
        population = str(entry["population"])
        project = f"{population}/{entry['project']}"
        elapsed = total_wall_ns(record)
        row = {
            "population": population,
            "project": project,
            "capture": entry["capture"],
            "command_identity": entry["command_identity"],
            "route_record": entry["route_record"],
            "cell": classify(record),
            "route": route_label(record),
            "total_wall_ns": elapsed,
            "command": record["command"],
            "semantics": record["semantics"],
            "expanded": record["expanded"],
            "extraction": record["extraction"],
            "live": record["live"],
            "result": record["result"],
        }
        rows.append(row)
        projects.add(project)
        populations.add(population)
    if not rows:
        raise ValueError("manifest has no successful route records")

    total_count = len(rows)
    total_time = sum(row["total_wall_ns"] for row in rows)
    project_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        project_rows[row["project"]].append(row)

    cells: dict[str, dict[str, Any]] = {}
    for cell in sorted({row["cell"] for row in rows}):
        matching = [row for row in rows if row["cell"] == cell]
        cell_projects = sorted({row["project"] for row in matching})
        raw_time = sum(row["total_wall_ns"] for row in matching)
        project_count_fractions: list[float] = []
        project_time_fractions: list[float] = []
        for project in sorted(projects):
            current = project_rows[project]
            current_count = sum(row["cell"] == cell for row in current)
            current_time = sum(
                row["total_wall_ns"] for row in current if row["cell"] == cell
            )
            project_count_fractions.append(current_count / len(current))
            project_time_fractions.append(
                current_time / sum(row["total_wall_ns"] for row in current)
            )

        by_population: dict[str, dict[str, Any]] = {}
        for population in sorted(populations):
            population_rows = [row for row in rows if row["population"] == population]
            population_matching = [row for row in matching if row["population"] == population]
            population_time = sum(row["total_wall_ns"] for row in population_rows)
            by_population[population] = {
                "invocations": len(population_matching),
                "invocation_fraction": len(population_matching) / len(population_rows),
                "projects": len({row["project"] for row in population_matching}),
                "project_fraction": len(
                    {row["project"] for row in population_matching}
                )
                / len({row["project"] for row in population_rows}),
                "total_wall_ns": sum(
                    row["total_wall_ns"] for row in population_matching
                ),
                "time_fraction": (
                    sum(row["total_wall_ns"] for row in population_matching)
                    / population_time
                ),
            }

        route_counts: dict[str, int] = defaultdict(int)
        for row in matching:
            route_counts[row["route"]] += 1
        qualifies = cell in OPENABLE_CELLS and len(cell_projects) >= 3 and (
            len(matching) >= 10
            or mean(project_time_fractions) >= 0.02
            or raw_time / total_time >= 0.05
        )
        selections: list[dict[str, Any]] = []
        if qualifies:
            maxima: list[dict[str, Any]] = []
            for project in cell_projects:
                candidate = max(
                    (row for row in matching if row["project"] == project),
                    key=lambda row: row["total_wall_ns"],
                )
                maxima.append(candidate)
            for selected in sorted(
                maxima, key=lambda row: row["total_wall_ns"], reverse=True
            )[:2]:
                selections.append(
                    {
                        key: selected[key]
                        for key in (
                            "population",
                            "project",
                            "capture",
                            "command_identity",
                            "route_record",
                            "route",
                            "total_wall_ns",
                        )
                    }
                )

        cells[cell] = {
            "invocations": len(matching),
            "invocation_fraction": len(matching) / total_count,
            "projects": len(cell_projects),
            "project_fraction": len(cell_projects) / len(projects),
            "total_wall_ns": raw_time,
            "time_fraction": raw_time / total_time,
            "equal_project_invocation_fraction": mean(project_count_fractions),
            "equal_project_time_fraction": mean(project_time_fractions),
            "routes": dict(sorted(route_counts.items())),
            "populations": by_population,
            "oracle_eligible": qualifies,
            "oracle_selections": selections,
        }

    return {
        "schema": "bald.route-prevalence-report",
        "version": 1,
        "manifest": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "bald": manifest.get("bald"),
        "pgo_profile": manifest.get("pgo_profile"),
        "coverage": {
            "successful_invocations": total_count,
            "successful_projects": len(projects),
            "populations": sorted(populations),
            "total_wall_ns": total_time,
            "replay_counts": manifest.get("counts"),
        },
        "cells": cells,
        "rows": rows,
    }


def print_report(report: dict[str, Any]) -> None:
    coverage = report["coverage"]
    print(
        f"successful links: {coverage['successful_invocations']} across "
        f"{coverage['successful_projects']} projects"
    )
    print(
        f"{'cell':25} {'links':>7} {'projects':>9} {'raw-time':>9} "
        f"{'eq-project':>11} {'oracle':>7} routes"
    )
    for name, cell in sorted(
        report["cells"].items(),
        key=lambda item: item[1]["time_fraction"],
        reverse=True,
    ):
        routes = ",".join(f"{key}:{value}" for key, value in cell["routes"].items())
        print(
            f"{name:25} {cell['invocation_fraction']:7.2%} "
            f"{cell['project_fraction']:9.2%} {cell['time_fraction']:9.2%} "
            f"{cell['equal_project_time_fraction']:11.2%} "
            f"{str(cell['oracle_eligible']):>7} {routes}"
        )


def main() -> int:
    args = parse_args()
    destination = args.json.resolve()
    if destination.exists():
        raise RuntimeError(f"refusing to overwrite {destination}")
    report = analyze(args.manifest.resolve())
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")
    print_report(report)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"route-prevalence-analyze: {error}", file=sys.stderr)
        raise SystemExit(1)
