#!/usr/bin/env python3
"""Replay complete-build compiler captures through the production router.

The input populations contain one directory per project and a ``capture``
subdirectory written by ``route-capture-compiler.py``.  Compile-only records
are counted but not replayed.  Unique link commands are run once through the
exact supplied Bald binary, their temporary outputs are verified as ELF and
unlinked immediately, and one path-free schema-v5 route record is retained.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


CAPTURE_SCHEMA = "bald.compiler-capture"
ROUTE_SCHEMA = "bald.workload-shape"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def arguments_without_output(arguments: list[str]) -> list[str]:
    result: list[str] = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument == "-o" and index + 1 < len(arguments):
            index += 2
            continue
        if argument.startswith("-o") and len(argument) > 2:
            index += 1
            continue
        result.append(argument)
        index += 1
    return result


def command_identity(capture: dict[str, Any]) -> str:
    arguments = capture.get("arguments")
    if not isinstance(arguments, list) or not all(
        isinstance(argument, str) for argument in arguments
    ):
        raise ValueError("capture arguments are malformed")
    stable = [
        capture.get("compiler"),
        capture.get("cwd"),
        arguments_without_output(arguments),
    ]
    encoded = json.dumps(stable, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def parse_population(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("population must be NAME=PATH")
    name, path = value.split("=", 1)
    if not name or not path:
        raise argparse.ArgumentTypeError("population must be NAME=PATH")
    return name, Path(path).resolve()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--population",
        action="append",
        type=parse_population,
        required=True,
        help="population name and project root as NAME=PATH; repeatable",
    )
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--cpus", default="0-47")
    parser.add_argument("--timeout", type=int, default=180)
    return parser.parse_args()


def atomic_json(path: Path, value: object) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with temporary.open("w", encoding="utf-8") as destination:
        json.dump(value, destination, indent=2, sort_keys=True)
        destination.write("\n")
        destination.flush()
        os.fsync(destination.fileno())
    temporary.replace(path)


def first_line(command: list[str]) -> str | None:
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = result.stdout.strip() or result.stderr.strip()
    return text.splitlines()[0] if text else None


def git_identity(directory: Path) -> dict[str, str] | None:
    try:
        root = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "--show-toplevel"],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout.strip()
        head = subprocess.run(
            ["git", "-C", root, "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout.strip()
        origin_result = subprocess.run(
            ["git", "-C", root, "remote", "get-url", "origin"],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None
    result = {"root": root, "head": head}
    if origin_result.returncode == 0 and origin_result.stdout.strip():
        result["origin"] = origin_result.stdout.strip()
    return result


def load_capture(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as source:
        value = json.load(source)
    if not isinstance(value, dict):
        raise ValueError("capture is not a JSON object")
    if value.get("schema") != CAPTURE_SCHEMA or value.get("version") != 1:
        raise ValueError("unexpected capture schema or version")
    return value


def project_captures(root: Path) -> list[tuple[str, Path]]:
    if not root.is_dir():
        raise ValueError(f"population root does not exist: {root}")
    result: list[tuple[str, Path]] = []
    for project in sorted(root.iterdir()):
        capture = project / "capture"
        if not capture.is_dir():
            continue
        result.extend(
            (project.name, path)
            for path in sorted(capture.glob("compiler-*.json"))
        )
    return result


def truncate(value: str, limit: int = 4096) -> str:
    return value if len(value) <= limit else value[-limit:]


def replay_one(
    *,
    capture_path: Path,
    capture: dict[str, Any],
    population: str,
    project: str,
    identity: str,
    bald: Path,
    linker_dir: Path,
    output_root: Path,
    cpus: str,
    timeout: int,
    replay_script: Path,
) -> dict[str, Any]:
    compiler = Path(str(capture.get("compiler", "")))
    cwd = Path(str(capture.get("cwd", "")))
    base = {
        "population": population,
        "project": project,
        "capture": str(capture_path),
        "command_identity": identity,
    }
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        return {**base, "status": "unavailable", "reason": "compiler missing"}
    if not cwd.is_dir():
        return {**base, "status": "unavailable", "reason": "cwd missing"}

    records = output_root / "records" / population / project
    records.mkdir(parents=True, exist_ok=True)
    destination = records / f"{identity}.json"
    if destination.exists():
        raise RuntimeError(f"route destination already exists: {destination}")

    with tempfile.TemporaryDirectory(
        prefix="replay-", dir=output_root / "temporary"
    ) as temporary_text:
        temporary = Path(temporary_text)
        route_dir = temporary / "route"
        route_dir.mkdir()
        output = temporary / "output"
        workload_id = f"{population}/{project}/{identity[:16]}"
        environment = os.environ.copy()
        for name in (
            "RAYON_NUM_THREADS",
            "BALD_ROUTE_BOOTSTRAP_THREADS",
            "BALD_ROUTE_POOL_LIFECYCLE",
        ):
            environment.pop(name, None)
        environment.update(
            {
                "BALD_CACHE": "0",
                "BALD_NULL": "0",
                "BALD_ROUTE_DIR": str(route_dir),
                "BALD_ROUTE_WORKLOAD_ID": workload_id,
            }
        )
        command = [
            "taskset",
            "-c",
            cpus,
            sys.executable,
            str(replay_script),
            "--capture",
            str(capture_path),
            "--linker-dir",
            str(linker_dir),
            "--",
            "-Wl,--no-fork",
            "-o",
            str(output),
        ]
        started = time.monotonic_ns()
        try:
            completed = subprocess.run(
                command,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            return {
                **base,
                "status": "failed",
                "reason": "timeout",
                "stderr": truncate(error.stderr or ""),
            }
        elapsed_ns = time.monotonic_ns() - started
        if completed.returncode != 0:
            return {
                **base,
                "status": "failed",
                "reason": f"exit {completed.returncode}",
                "stderr": truncate(completed.stderr),
                "replay_wall_ns": elapsed_ns,
            }
        if not output.is_file() or output.stat().st_size == 0:
            return {
                **base,
                "status": "failed",
                "reason": "missing or empty output",
                "stderr": truncate(completed.stderr),
                "replay_wall_ns": elapsed_ns,
            }
        with output.open("rb") as linked:
            if linked.read(4) != b"\x7fELF":
                return {
                    **base,
                    "status": "failed",
                    "reason": "output is not ELF",
                    "stderr": truncate(completed.stderr),
                    "replay_wall_ns": elapsed_ns,
                }
        route_paths = sorted(route_dir.glob("route-*.json"))
        if len(route_paths) != 1:
            return {
                **base,
                "status": "failed",
                "reason": f"expected one route record, found {len(route_paths)}",
                "stderr": truncate(completed.stderr),
                "replay_wall_ns": elapsed_ns,
            }
        with route_paths[0].open(encoding="utf-8") as source:
            route = json.load(source)
        if route.get("schema") != ROUTE_SCHEMA or route.get("version") != 5:
            return {
                **base,
                "status": "failed",
                "reason": "unexpected route schema or version",
                "replay_wall_ns": elapsed_ns,
            }
        if route.get("route", {}).get("thread_source") != "automatic":
            return {
                **base,
                "status": "failed",
                "reason": "route was not automatic",
                "replay_wall_ns": elapsed_ns,
            }
        shutil.copy2(route_paths[0], destination)
        return {
            **base,
            "status": "success",
            "route_record": str(destination.relative_to(output_root)),
            "route_sha256": sha256_file(destination),
            "output_bytes": output.stat().st_size,
            "replay_wall_ns": elapsed_ns,
        }


def main() -> int:
    args = parse_args()
    bald = args.bald.resolve()
    output_root = args.output_root.resolve()
    if output_root.exists():
        raise RuntimeError(f"output root already exists: {output_root}")
    if not bald.is_file() or not os.access(bald, os.X_OK):
        raise RuntimeError(f"Bald binary is not executable: {bald}")
    if args.timeout <= 0:
        raise RuntimeError("timeout must be positive")

    output_root.mkdir(parents=True)
    (output_root / "temporary").mkdir()
    linker_dir = output_root / "linker"
    linker_dir.mkdir()
    (linker_dir / "ld").symlink_to(bald)
    (linker_dir / "ld.lld").symlink_to(bald)
    replay_script = Path(__file__).with_name("route-replay-compiler.py").resolve()
    if not replay_script.is_file():
        raise RuntimeError(f"replay helper is missing: {replay_script}")

    population_values: list[tuple[str, Path]] = args.population
    names = [name for name, _ in population_values]
    if len(names) != len(set(names)):
        raise RuntimeError("population names must be unique")

    manifest: dict[str, Any] = {
        "schema": "bald.route-prevalence-census",
        "version": 1,
        "created_unix_ns": time.time_ns(),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpus": args.cpus,
        },
        "bald": {"path": str(bald), "sha256": sha256_file(bald)},
        "pgo_profile": None,
        "populations": [
            {"name": name, "root": str(root)} for name, root in population_values
        ],
        "compilers": {},
        "tools": {
            "collector": {
                "path": str(Path(__file__).resolve()),
                "sha256": sha256_file(Path(__file__).resolve()),
            },
            "replay": {
                "path": str(replay_script),
                "sha256": sha256_file(replay_script),
            },
        },
        "projects": {},
        "entries": [],
    }
    repository = Path(__file__).resolve().parent.parent
    profile = repository / "pgo" / "bald.profdata"
    if profile.is_file():
        manifest["pgo_profile"] = {
            "path": str(profile),
            "sha256": sha256_file(profile),
        }

    journal = output_root / "entries.jsonl"
    seen: dict[tuple[str, str, str], str] = {}
    git_identities: dict[str, dict[str, str] | None] = {}
    total_candidates = sum(
        len(project_captures(root)) for _, root in population_values
    )
    visited = 0
    with journal.open("w", encoding="utf-8") as journal_file:
        for population, root in population_values:
            for project, capture_path in project_captures(root):
                visited += 1
                project_key = f"{population}/{project}"
                project_summary = manifest["projects"].setdefault(
                    project_key,
                    {
                        "population": population,
                        "project": project,
                        "captures": 0,
                        "non_links": 0,
                        "invalid": 0,
                        "duplicates": 0,
                        "unavailable": 0,
                        "failed": 0,
                        "success": 0,
                        "source_revisions": [],
                    },
                )
                project_summary["captures"] += 1
                try:
                    capture = load_capture(capture_path)
                except (OSError, ValueError, json.JSONDecodeError) as error:
                    entry = {
                        "population": population,
                        "project": project,
                        "capture": str(capture_path),
                        "status": "invalid",
                        "reason": str(error),
                    }
                    project_summary["invalid"] += 1
                else:
                    if not capture.get("link"):
                        project_summary["non_links"] += 1
                        continue
                    cwd = str(capture.get("cwd", ""))
                    if cwd not in git_identities:
                        git_identities[cwd] = git_identity(Path(cwd))
                    revision = git_identities[cwd]
                    if revision is not None and revision not in project_summary["source_revisions"]:
                        project_summary["source_revisions"].append(revision)
                    identity = command_identity(capture)
                    dedupe_key = (population, project, identity)
                    if dedupe_key in seen:
                        entry = {
                            "population": population,
                            "project": project,
                            "capture": str(capture_path),
                            "command_identity": identity,
                            "status": "duplicate",
                            "duplicate_of": seen[dedupe_key],
                        }
                        project_summary["duplicates"] += 1
                    else:
                        seen[dedupe_key] = str(capture_path)
                        compiler = str(capture.get("compiler", ""))
                        if compiler not in manifest["compilers"]:
                            compiler_path = Path(compiler)
                            manifest["compilers"][compiler] = {
                                "sha256": (
                                    sha256_file(compiler_path)
                                    if compiler_path.is_file()
                                    else None
                                ),
                                "version": first_line([compiler, "--version"]),
                            }
                        entry = replay_one(
                            capture_path=capture_path,
                            capture=capture,
                            population=population,
                            project=project,
                            identity=identity,
                            bald=bald,
                            linker_dir=linker_dir,
                            output_root=output_root,
                            cpus=args.cpus,
                            timeout=args.timeout,
                            replay_script=replay_script,
                        )
                        project_summary[entry["status"]] += 1
                manifest["entries"].append(entry)
                journal_file.write(json.dumps(entry, sort_keys=True) + "\n")
                journal_file.flush()
                if visited % 100 == 0 or visited == total_candidates:
                    successes = sum(
                        project["success"] for project in manifest["projects"].values()
                    )
                    print(
                        f"route-prevalence-replay: {visited}/{total_candidates} "
                        f"captures, {successes} successful links",
                        flush=True,
                    )

    manifest["completed_unix_ns"] = time.time_ns()
    manifest["counts"] = {
        key: sum(project[key] for project in manifest["projects"].values())
        for key in (
            "captures",
            "non_links",
            "invalid",
            "duplicates",
            "unavailable",
            "failed",
            "success",
        )
    }
    atomic_json(output_root / "manifest.json", manifest)
    print(json.dumps(manifest["counts"], sort_keys=True))
    return 0 if manifest["counts"]["success"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"route-prevalence-replay: {error}", file=sys.stderr)
        raise SystemExit(1)
