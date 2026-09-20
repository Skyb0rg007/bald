#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Required large-C++ corpus: four workloads, fresh/reuse, fork/no-fork.

Run separately from builds and other benchmarks. Full links, warm inputs,
cache disabled. Every warmup is executed and checked against GNU export names.
The fixed default matrix has 16 ext4 cells; tmpfs is a separate diagnostic.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile

from bench_host import assert_no_compilers
from bench_env import controlled_environment
from bench_exec import run
from bench_manifest import (
    sha256,
    trace_command_inputs,
    file_identities,
    changed_file_identities,
    linux_host_controls,
)
from bench_stats import balanced_arm_orders, paired_ratio
from elf_exports import dynamic_exports
from large_cpp_corpus import WORKLOADS, verify_inventory
from large_cpp_validate import runtime_environment, smoke, validate_reused_bytes



def output_controls(root: Path) -> dict:
    controls = linux_host_controls()
    space = os.statvfs(root)
    controls["output_storage"] = {
        "path": str(root.resolve()),
        "total_bytes": space.f_blocks * space.f_frsize,
        "free_bytes": space.f_bfree * space.f_frsize,
        "available_unprivileged_bytes": space.f_bavail * space.f_frsize,
    }
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--rival", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--output-root", type=Path, default=Path("/tmp"))
    parser.add_argument("--filesystem", choices=["ext4", "tmpfs"], default="ext4")
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--require-wins", action="store_true")
    args = parser.parse_args()
    if args.rounds < 4:
        parser.error("at least four balanced rounds are required")
    bins = {"bald": str(args.bald.resolve())}
    for value in args.rival:
        name, path = value.split("=", 1)
        if not name.replace("-", "").isalnum() or name in bins:
            parser.error("rival names must be unique alphanumeric/hyphen names")
        bins[name] = str(Path(path).resolve())
    inputs = args.inputs.resolve()
    print("Verifying pinned input contents", flush=True)
    manifest_hash = verify_inventory(inputs)
    env = controlled_environment()
    env["BALD_CACHE"] = "off"
    args.output_root.mkdir(parents=True, exist_ok=True)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "bald.large-cpp.v1",
        "complete": False,
        "input_manifest_sha256": manifest_hash,
        "inputs": str(inputs),
        "host": platform.uname()._asdict(),
        "host_controls": output_controls(args.output_root),
        "rounds": args.rounds,
        "filesystem": args.filesystem,
        "cache": "off",
        "binaries": {
            k: {"path": v, "sha256": sha256(Path(v))} for k, v in bins.items()
        },
        "cells": [],
    }

    def save():
        args.json.write_text(json.dumps(report, indent=2) + "\n")

    save()
    resolved_inputs = {}
    with tempfile.TemporaryDirectory(
        prefix="bald-large-cpp-", dir=args.output_root
    ) as tmp:
        root = Path(tmp)
        fs = subprocess.check_output(
            ["findmnt", "-n", "-o", "FSTYPE", "-T", tmp], text=True
        ).strip()
        if fs != args.filesystem:
            raise RuntimeError(f"expected {args.filesystem}, got {fs}")
        for workload in WORKLOADS:
            print(f"{workload}: tracing inputs and checking GNU exports", flush=True)
            cwd = inputs / workload
            runtime_env = runtime_environment(workload, cwd, root)
            for arm, binary in bins.items():
                probe = root / "probe.out"
                trace = root / "probe.trace"
                code, stderr, opened = trace_command_inputs(
                    [binary, "@rsp", "--no-fork", "-o", str(probe)],
                    cwd=cwd,
                    environment=env,
                    trace=trace,
                    excluded=(probe, trace),
                )
                if code:
                    raise RuntimeError(
                        f"{workload} {arm} provenance link failed: {stderr}"
                    )
                if (cwd / "rsp").resolve() not in opened:
                    raise RuntimeError(f"{workload} {arm} trace missed its response file")
                identities = file_identities(opened)
                report.setdefault("resolved_inputs", {})[workload + "." + arm] = (
                    identities
                )
                resolved_inputs.update(identities)
                try:
                    validation = validate_reused_bytes(
                        [binary, "@rsp", "--no-fork", "-o", str(probe)], cwd, probe, env
                    )
                except RuntimeError as error:
                    report["failure"] = f"{workload} {arm}: {error}"
                    save()
                    raise RuntimeError(report["failure"]) from error
                report.setdefault("stale_output_validation", {})[workload + "." + arm] = validation
                save()
                probe.unlink()
                trace.unlink()
            reference = root / "gnu.out"
            subprocess.run(
                ["/usr/bin/ld", "@rsp", "-o", str(reference)],
                cwd=cwd,
                env=env,
                check=True,
                capture_output=True,
                timeout=300,
            )
            exports = dynamic_exports(reference) - {"_end", "_edata", "__bss_start"}
            reference.unlink()
            for reuse in (False, True):
                for fork in (False, True):
                    key = f"{workload}.{fs}.{'reuse' if reuse else 'fresh'}.{'fork' if fork else 'no-fork'}"
                    outputs = {k: root / (k + ".out") for k in bins}
                    commands = {
                        k: [v, "@rsp", "-o", str(outputs[k])]
                        + ([] if fork else ["--no-fork"])
                        for k, v in bins.items()
                    }
                    orders = [tuple(bins)] + balanced_arm_orders(
                        tuple(bins), args.rounds, key
                    )
                    cell = {
                        "key": key,
                        "commands": commands,
                        "orders": orders,
                        "samples": [],
                        "validation": {},
                        "rival_over_bald": {},
                        "host_controls_before": output_controls(args.output_root),
                    }
                    report["cells"].append(cell)
                    hashes, identities = {}, {}
                    for idx, order in enumerate(orders):
                        for arm in order:
                            output = outputs[arm]
                            if not reuse:
                                output.unlink(missing_ok=True)
                            assert_no_compilers()
                            ms, code, drained, err = run(
                                commands[arm], cwd=cwd, environment=env, timeout=300
                            )
                            assert_no_compilers()
                            if code or not drained:
                                raise RuntimeError(f"{key} {arm} failed: {code} {err}")
                            if idx == 0:
                                hashes[arm] = sha256(output, fresh=True)
                                identities[arm] = (
                                    output.stat().st_dev,
                                    output.stat().st_ino,
                                )
                                cell["validation"][arm] = {
                                    "sha256": hashes[arm],
                                    "bytes": output.stat().st_size,
                                    "missing_exports": sorted(
                                        exports - dynamic_exports(output)
                                    ),
                                    "runtime": smoke(
                                        workload, output, runtime_env, root
                                    ),
                                }
                            elif reuse and identities[arm] != (
                                output.stat().st_dev,
                                output.stat().st_ino,
                            ):
                                raise RuntimeError(
                                    f"{key} {arm} replaced the reused inode"
                                )
                            if (
                                idx == args.rounds
                                and sha256(output, fresh=True) != hashes[arm]
                            ):
                                raise RuntimeError(
                                    f"{key} {arm} changed output across identical links"
                                )
                            cell["samples"].append(
                                {"round": idx - 1, "arm": arm, "ms": ms}
                            )
                            if not reuse:
                                output.unlink()
                    cell["host_controls_after"] = output_controls(args.output_root)
                    values = {
                        arm: [
                            s["ms"]
                            for s in cell["samples"]
                            if s["round"] >= 0 and s["arm"] == arm
                        ]
                        for arm in bins
                    }
                    cell["median_ms"] = {
                        arm: statistics.median(v) for arm, v in values.items()
                    }
                    for arm in bins:
                        if arm == "bald":
                            continue
                        ratio = paired_ratio(values["bald"], values[arm], key + arm)
                        qualified = not (
                            cell["validation"]["bald"]["missing_exports"]
                            or cell["validation"][arm]["missing_exports"]
                        )
                        cell["rival_over_bald"][arm] = {
                            "ratio_ci": ratio,
                            "verdict": (
                                "unqualified"
                                if not qualified
                                else "win"
                                if ratio[1] > 1
                                else "loss"
                                if ratio[2] < 1
                                else "inconclusive"
                            ),
                        }
                    for output in outputs.values():
                        output.unlink(missing_ok=True)
                    save()
                    print(key, cell["median_ms"], cell["rival_over_bald"], flush=True)
    if verify_inventory(inputs) != manifest_hash:
        raise RuntimeError("input manifest changed during the run")
    changed = changed_file_identities(resolved_inputs)
    if changed:
        raise RuntimeError(f"resolved inputs changed during the run: {changed}")
    for arm, binary in report["binaries"].items():
        if sha256(Path(binary["path"]), fresh=True) != binary["sha256"]:
            raise RuntimeError(f"{arm} binary changed during the run")
    report["complete"] = len(report["cells"]) == 16
    report["all_wins"] = report["complete"] and all(
        value["verdict"] == "win"
        for cell in report["cells"]
        for value in cell["rival_over_bald"].values()
    )
    save()
    return 0 if not args.require_wins or report["all_wins"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
