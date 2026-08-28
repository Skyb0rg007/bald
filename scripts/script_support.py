"""Small shared primitives used by repository maintenance scripts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def run_checked(command: list[str], *, cwd: Path, capture: bool = False) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        check=True,
        capture_output=capture,
        text=capture,
    )
    return completed.stdout.strip() if capture else ""


def tool_version(tool: Path) -> str:
    completed = subprocess.run(
        [str(tool), "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    return completed.stdout.splitlines()[0]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_json(path: Path):
    with path.open(encoding="utf-8") as source:
        return json.load(source)


def load_one_route_record(record_directory: Path):
    paths = list(record_directory.glob("route-*.json"))
    if len(paths) != 1:
        raise RuntimeError(f"expected one route record in {record_directory}")
    return load_json(paths[0])


def load_new_route_record(directory: Path, before: set[Path], workload_id: str):
    matches = []
    for path in set(directory.glob("route-*.json")) - before:
        record = load_json(path)
        if record.get("workload_id") == workload_id:
            matches.append(record)
    if len(matches) != 1:
        raise RuntimeError(f"{workload_id}: expected one record, got {len(matches)}")
    return matches[0]


def verify_fixed_route_host() -> None:
    import resource

    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 65536:
        raise RuntimeError("open-file soft limit must be at least 65536")
    if hasattr(os, "sched_getaffinity") and os.sched_getaffinity(0) != set(range(96)):
        raise RuntimeError("process affinity must be exactly CPUs 0-95")
