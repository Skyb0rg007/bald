#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Measure selected prepared scorecard cases without builds or suite setup."""

import argparse
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys

from bench_env import controlled_environment
from bench_exec import run
from bench_host import assert_no_compilers
from bench_stats import balanced_arm_orders
from script_support import sha256_file


ROOT = Path(__file__).resolve().parent.parent


def source_identity():
    return {
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "tracked_patch_sha256": hashlib.sha256(
            subprocess.check_output(["git", "diff", "HEAD", "--binary"], cwd=ROOT)
        ).hexdigest(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--workloads", required=True, help="comma-separated prepared scorecard names")
    parser.add_argument("--rival", choices=("mold", "wild"))
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--threads", type=int, default=4, help="0 selects automatic width")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--equivalent", action="store_true",
                        help="accept candidate output that bald-elf-equiv finds equivalent to the control's "
                        "(for changes to cosmetic orders, clanker-docs/output-order-policy.md)")
    args = parser.parse_args()
    if args.rounds < 2 or args.threads < 0:
        parser.error("rounds must be >= 2 and threads >= 0")
    spec = importlib.util.spec_from_file_location("scorecard", ROOT / "scripts/bench-scorecard.py")
    score = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = score
    spec.loader.exec_module(score)
    matrix = {workload.name: workload for workload in score.workload_matrix()}
    names = args.workloads.split(",")
    if any(name not in matrix for name in names):
        parser.error("unknown workload; available: " + ",".join(matrix))
    binaries = {"control": args.control.resolve(), "candidate": args.candidate.resolve()}
    if args.rival:
        binaries[args.rival] = getattr(score, args.rival.upper()).resolve()
    hashes = {arm: sha256_file(path) for arm, path in binaries.items()}
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if any(args.output_dir.iterdir()):
        parser.error("output directory must be empty")
    output_dir = args.output_dir.resolve()
    report = {
        "purpose": "targeted development diagnostic; no confidence or ranking qualification",
        "source": source_identity(),
        "binaries": {arm: {"path": str(path), "sha256": hashes[arm]} for arm, path in binaries.items()},
        "rounds": args.rounds,
        "threads": args.threads,
        "mode": "fresh",
        "complete": False,
        "cells": [],
    }
    result = output_dir / "result.json"

    def save():
        result.write_text(json.dumps(report, indent=2) + "\n")

    save()
    env = controlled_environment()
    env["BALD_CACHE"] = "0"
    arms = tuple(binaries)
    for name in names:
        workload = matrix[name]
        orders = balanced_arm_orders(arms, args.rounds, "scorecard-dev-" + name)
        samples = {arm: [] for arm in arms}
        goldens = {}
        commands = {}
        for index, order in enumerate([arms] + orders):
            for arm in order:
                output = output_dir / (name + "-" + arm + ".out")
                command = score.command(arm if arm == args.rival else "bald", workload,
                                        output, args.threads or None)
                command[0] = str(binaries[arm])
                commands[arm] = command
                assert_no_compilers()
                ms, code, drained, error = run(command, cwd=workload.cwd, environment=env, timeout=300)
                if code != 0 or not drained:
                    raise RuntimeError((name, arm, code, error))
                if index in (0, args.rounds):
                    if not score.verify_output(workload, output):
                        raise RuntimeError((name, arm, "runtime validation failed"))
                    digest = sha256_file(output)
                    if index == 0:
                        goldens[arm] = digest
                    elif digest != goldens[arm]:
                        raise RuntimeError((name, arm, "output changed between runs"))
                if index:
                    samples[arm].append(ms)
                if index == 0 and args.equivalent and arm in ("control", "candidate"):
                    output.replace(output_dir / (name + "-" + arm + ".first"))
                else:
                    output.unlink()
        if goldens["control"] != goldens["candidate"]:
            firsts = [output_dir / (name + "-" + arm + ".first") for arm in ("control", "candidate")]
            equiv = str(ROOT / "target/release/bald-elf-equiv")
            if not args.equivalent:
                raise RuntimeError((name, "control/candidate outputs differ"))
            if subprocess.run([equiv, *map(str, firsts)], capture_output=True).returncode != 0:
                # A different member placement moves code: compare with
                # relocations kept, which the tool normalizes.
                relocated = []
                for arm in ("control", "candidate"):
                    out = output_dir / (name + "-" + arm + ".relocs")
                    command = list(commands[arm])
                    command[command.index("-o") + 1] = str(out)
                    run(command + ["--emit-relocs"], cwd=workload.cwd, environment=env, timeout=300)
                    relocated.append(str(out))
                same = subprocess.run([equiv, *relocated], capture_output=True).returncode == 0
                for out in relocated:
                    Path(out).unlink(missing_ok=True)
                if not same:
                    # Member load order may differ (lld driver, output-order
                    # policy requirement 1): then the same members must load.
                    loaded = []
                    for arm in ("control", "candidate"):
                        why = output_dir / (name + "-" + arm + ".why")
                        out = output_dir / (name + "-" + arm + ".why.out")
                        command = list(commands[arm])
                        command[command.index("-o") + 1] = str(out)
                        run(command + [f"--why-extract={why}"], cwd=workload.cwd, environment=env, timeout=300)
                        rows = why.read_text().splitlines()[1:]
                        loaded.append(sorted({row.split("\t")[1] for row in rows if "\t" in row}))
                        why.unlink(missing_ok=True)
                        out.unlink(missing_ok=True)
                    if loaded[0] != loaded[1]:
                        raise RuntimeError((name, "control/candidate outputs differ"))
                    report.setdefault("member_order_only", []).append(name)
        for arm in ("control", "candidate"):
            (output_dir / (name + "-" + arm + ".first")).unlink(missing_ok=True)
        speedup = math.exp(statistics.mean(
            math.log(a / b) for a, b in zip(samples["control"], samples["candidate"], strict=True)
        ))
        report["cells"].append({"workload": name, "orders": orders, "commands": commands,
                                "samples_ms": samples, "goldens": goldens,
                                "control_over_candidate": speedup})
        save()
        print(f"{name}: control/candidate {speedup:.3f}x; medians ms "
              + ", ".join(f"{arm}={statistics.median(values):.3f}" for arm, values in samples.items()), flush=True)
    assert_no_compilers()
    if source_identity() != report["source"]:
        raise RuntimeError("source changed during measurement")
    if any(sha256_file(path) != hashes[arm] for arm, path in binaries.items()):
        raise RuntimeError("binary changed during measurement")
    report["complete"] = True
    save()


if __name__ == "__main__":
    main()
