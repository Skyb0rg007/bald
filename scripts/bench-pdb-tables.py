#!/usr/bin/env python3
"""Paired PDB table diagnostics; build and freeze benchmark binaries first."""
import argparse
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path

from bench_stats import balanced_pair_orders, paired_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("move_types", "stream"))
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cpu", type=int, default=2)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists")
    os.sched_setaffinity(0, {args.cpu})
    binaries = {"A": args.before.resolve(), "B": args.after.resolve()}
    if args.kind == "move_types":
        cases = [
            (f"{n}-{shape}-{layout}", 200000 if n <= 8 else 10000 if n <= 256 else 400)
            for n in (0, 8, 256, 16384)
            for shape in ("append", "retire", "same")
            for layout in ("unique", "mixed", "hot", "dups", "ids", "sentinels")
            if n or layout == "unique"
        ]
    else:
        cases = [
            (f"{n}-{shape}", 200000 if n <= 1 else 10000 if n <= 16 else 300 if n <= 256 else 30)
            for n in (0, 1, 16, 256, 4096)
            for shape in ("empty", "long", "single", "files", "fileslong", "shared", "sharedlong")
            if n or shape == "empty"
        ]
    report = {}
    orders = {case: balanced_pair_orders(8, case) for case, _ in cases}
    for case, iterations in cases:
        samples = {"A": [], "B": []}
        identity = None
        for order in orders[case]:
            for arm in order:
                output = subprocess.check_output(
                    [str(binaries[arm]), case, str(iterations)], text=True
                )
                row = dict(field.split("=", 1) for field in output.split())
                ns = int(row.pop("ns")) / iterations
                if identity is None:
                    identity = row
                if identity != row:
                    raise RuntimeError(f"output mismatch: {case}: {identity} != {row}")
                samples[arm].append(ns)
        ratio = paired_ratio(samples["A"], samples["B"])
        report[case] = {"identity": identity, "samples": samples, "ratio": ratio}
        print(case, tuple(round(value, 3) for value in ratio), flush=True)
    result = {
        "cases": report, "rounds": 8, "cpu": args.cpu,
        "host": platform.platform(), "orders": orders,
        "binaries": {
            arm: {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for arm, path in binaries.items()
        },
        "rustc": subprocess.check_output(["rustc", "-Vv"], text=True),
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
