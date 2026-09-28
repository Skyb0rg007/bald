"""Small shared primitives used by repository maintenance scripts."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shlex
import subprocess
from pathlib import Path
from types import ModuleType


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


def expand_response_files(arguments):
    """Yield arguments with each ``@file`` replaced by its shell-split contents, recursively."""
    for argument in arguments:
        if argument.startswith("@"):
            yield from expand_response_files(shlex.split(Path(argument[1:]).read_text()))
        else:
            yield argument


def tool_version(tool: Path) -> str:
    completed = subprocess.run(
        [str(tool), "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=True,
    )
    return completed.stdout.splitlines()[0]


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_script(filename: str, name: str | None = None) -> ModuleType:
    """Import a sibling script whose hyphenated filename is not a module name."""
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name or path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_json(path: Path):
    with path.open(encoding="utf-8") as source:
        return json.load(source)


def save_json(path: Path, value: object) -> None:
    """Write indented JSON through a temporary sibling and an atomic rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def load_one_route_record(record_directory: Path):
    paths = list(record_directory.glob("route-*.json"))
    if len(paths) != 1:
        raise RuntimeError(f"expected one route record in {record_directory}")
    return load_json(paths[0])


def verify_fixed_route_host() -> None:
    import resource

    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 65536:
        raise RuntimeError("open-file soft limit must be at least 65536")
    if hasattr(os, "sched_getaffinity") and os.sched_getaffinity(0) != set(range(96)):
        raise RuntimeError("process affinity must be exactly CPUs 0-95")
