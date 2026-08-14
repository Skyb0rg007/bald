#!/usr/bin/env python3
"""Validate and pack per-link routing records into compressed JSON Lines."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


SCHEMA = "bald.workload-shape"
VERSIONS = {1, 2, 3, 4, 5, 6, 7}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_route(record: dict, path: Path) -> None:
    version = record["version"]
    route = record.get("route", {})
    if not isinstance(route.get("workers"), int) or route["workers"] <= 0:
        raise ValueError(f"{path}: missing positive route.workers")
    if version == 4:
        if "speculative_workers" not in route:
            raise ValueError(f"{path}: schema v4 lacks speculative_workers")
        speculative = route["speculative_workers"]
        if speculative is not None and (
            not isinstance(speculative, int) or speculative <= 0
        ):
            raise ValueError(f"{path}: invalid speculative_workers")
    if version >= 5:
        if "speculative_workers" in route:
            raise ValueError(f"{path}: schema v5+ retains speculative_workers")
        if "intermediate_workers" not in route or "refinement_phase" not in route:
            raise ValueError(f"{path}: schema v5+ lacks refinement fields")
        intermediate = route["intermediate_workers"]
        phase = route["refinement_phase"]
        if intermediate is not None and (
            not isinstance(intermediate, int) or intermediate <= 0
        ):
            raise ValueError(f"{path}: invalid intermediate_workers")
        if phase not in (None, "extraction"):
            raise ValueError(f"{path}: invalid refinement_phase")
        if (intermediate is None) != (phase is None):
            raise ValueError(f"{path}: inconsistent refinement fields")
    if version == 6:
        if record.get("measurement", {}) != {
            "cpu_scope": "process-tree",
            "minor_fault_scope": "process-tree",
        }:
            raise ValueError(f"{path}: schema v6 has invalid measurement scope")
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
            raise ValueError(f"{path}: schema v7 has invalid measurement scope")
    if version >= 6:
        if any(
            "child_cpu_ns" not in sample or "child_minor_faults" not in sample
            for sample in record.get("phases", [])
        ):
            raise ValueError(f"{path}: schema v6 lacks child resource counters")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record_dir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--remove-source",
        action="store_true",
        help="remove validated source records only after the pack is complete",
    )
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"refusing to overwrite existing output: {args.output}")
    paths = sorted(args.record_dir.glob("route-*.json"))
    if not paths:
        parser.error(f"no route-*.json records in {args.record_dir}")
    args.output.parent.mkdir(parents=True, exist_ok=True)

    temporary_name = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=args.output.parent,
            prefix=f".{args.output.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_name = Path(temporary.name)
        batch_version = None
        with gzip.open(temporary_name, "wt", encoding="utf-8", compresslevel=9) as packed:
            for path in paths:
                with path.open(encoding="utf-8") as source:
                    record = json.load(source)
                version = record.get("version")
                if record.get("schema") != SCHEMA or version not in VERSIONS:
                    raise ValueError(f"{path}: unknown schema or version")
                validate_route(record, path)
                if batch_version is None:
                    batch_version = version
                elif version != batch_version:
                    raise ValueError(
                        f"{path}: schema version {version} mixed with {batch_version}"
                    )
                json.dump(record, packed, separators=(",", ":"), sort_keys=True)
                packed.write("\n")
        # A pre-check alone has a race: os.replace would overwrite a file
        # created while compression was running. The temp and destination are
        # in one directory, so a hard link publishes atomically and fails if
        # the final name appeared in the meantime.
        os.link(temporary_name, args.output)
        temporary_name.unlink()
        temporary_name = None
    finally:
        if temporary_name is not None:
            temporary_name.unlink(missing_ok=True)

    digest = sha256(args.output)
    print(f"packed {len(paths)} records into {args.output}")
    print(f"bytes {args.output.stat().st_size}")
    print(f"sha256 {digest}")
    if args.remove_source:
        for path in paths:
            path.unlink()
        print(f"removed {len(paths)} source records")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"route-pack: {error}", file=sys.stderr)
        raise SystemExit(1)
