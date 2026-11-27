#!/usr/bin/env python3
"""Compare frozen ignored Rust unit benchmarks that emit BENCH JSON lines."""
import argparse
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")

from bench_stats import balanced_pair_orders, paired_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--test", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cpu", type=int, default=2)
    parser.add_argument("--rounds", type=int, default=12)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output exists; choose a fresh evidence file")
    if args.rounds < 2 or args.rounds % 2:
        parser.error("rounds must be even and at least two")
    os.sched_setaffinity(0, {args.cpu})
    binaries = {"A": args.before.resolve(), "B": args.after.resolve()}
    orders = balanced_pair_orders(args.rounds, args.test)
    cases = {}
    expected_cases = None
    for round_index, order in enumerate(orders):
        for arm in order:
            output = subprocess.check_output(
                [str(binaries[arm]), "--exact", args.test, "--ignored", "--nocapture"],
                text=True,
            )
            seen = set()
            for line in output.splitlines():
                if "BENCH " not in line:
                    continue
                row = json.loads(line.split("BENCH ", 1)[1])
                ns = row.pop("ns") / row["iterations"]
                case = row["case"]
                assert case not in seen, case
                seen.add(case)
                if case not in cases:
                    cases[case] = {"identity": row, "ns_per_op": {"A": [], "B": []}}
                assert cases[case]["identity"] == row, case
                cases[case]["ns_per_op"][arm].append(ns)
            assert seen, "no benchmark records emitted"
            if expected_cases is None:
                expected_cases = seen
            assert seen == expected_cases, (seen, expected_cases)
        print(f"Round {round_index + 1}/{args.rounds}", flush=True)
    for case, row in cases.items():
        row["after_over_before_95ci"] = paired_ratio(row["ns_per_op"]["A"], row["ns_per_op"]["B"])
        ratio, low, high = row["after_over_before_95ci"]
        print(f"{case}: {ratio:.4f} [{low:.4f}, {high:.4f}]", flush=True)
    report = {
        "host": platform.platform(), "cpu": args.cpu, "test": args.test,
        "rounds": args.rounds, "orders": orders, "cases": cases,
        "rustc": subprocess.check_output(["rustc", "-Vv"], text=True),
        "binaries": {arm: {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "path": str(path)}
                     for arm, path in binaries.items()},
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
