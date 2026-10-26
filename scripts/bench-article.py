#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Short paired development comparisons on article inputs, with byte validation."""

import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_host import assert_no_compilers, assert_output_space, assert_quiet_host
from bench_env import controlled_environment
from bench_exec import run
from bench_stats import balanced_pair_orders, paired_ratio
from elf_exports import dynamic_exports
from elf_icf_probe import validate_icf_support
from large_cpp_validate import elf_identity, optional_reference_exports, runtime_environment, smoke
from large_cpp_corpus import captured_flavor, captured_requires_icf
from script_support import sha256_file as digest


def export_receipt(names):
    """Retain identity without serializing millions of names into each report."""
    hasher = hashlib.sha256()
    encoder = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"))
    for piece in encoder.iterencode(names):
        hasher.update(piece.encode("ascii"))
    return {"count": len(names), "sha256": hasher.hexdigest(),
            "encoding": "compact JSON array, ensure_ascii=True, ASCII"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--candidate", required=True)
    p.add_argument("--control", required=True)
    p.add_argument("--control-linker", choices=("bald", "mold", "wild"), default="bald")
    p.add_argument("--bald-flavor", choices=("auto", "ld", "ld.lld"), default="auto",
                   help="same driver selection as the canonical README suite")
    p.add_argument("--name", required=True)
    p.add_argument("--rounds", type=int, default=3,
                   help="paired development rounds per cell (default: 3)")
    p.add_argument(
        "--workloads", required=True,
        help="affected workload names, comma-separated; keep iteration targeted",
    )
    p.add_argument("--modes", default="reuse")
    p.add_argument("--filesystems", default="ext4")
    p.add_argument("--threads", type=int, default=0)
    p.add_argument("--fork", action="store_true", help="enable fork mode for both arms")
    p.add_argument("--candidate-threads", type=int, default=None)
    p.add_argument("--arm64-runtime", type=Path, help="ARM64 library root for cross-target startup validation")
    p.add_argument("--runtime-library-dir", type=Path, action="append", default=[],
                   help="additional library directory for runtime validation (repeatable)")
    p.add_argument("--allow-layout-change", action="store_true",
                   help="require runtime/export parity and per-arm determinism instead of cross-arm byte identity")
    p.add_argument("--reference", type=Path,
                   help="use the canonical reference's required exports and ELF identity; requires --allow-layout-change")
    p.add_argument(
        "--input-root",
        type=Path,
        required=True,
        help="extracted bench directory containing workload/rsp",
    )
    p.add_argument("--output-dir", type=Path, required=True)
    a = p.parse_args()
    if a.reference and not a.allow_layout_change:
        p.error("--reference requires --allow-layout-change")
    a.output_dir.mkdir(parents=True, exist_ok=True)
    if any(v not in ("fresh", "reuse") for v in a.modes.split(",")):
        p.error("modes must be fresh or reuse")
    if any(v not in ("ext4", "tmpfs") for v in a.filesystems.split(",")):
        p.error("filesystems must be ext4 or tmpfs")
    if (
        a.rounds < 2
        or a.threads < 0
        or (a.candidate_threads is not None and a.candidate_threads < 0)
    ):
        p.error("rounds must be >= 2 and threads >= 0")
    env = controlled_environment()
    env["BALD_CACHE"] = "0"
    bins = {
        "base": str(Path(a.control).resolve()),
        "candidate": str(Path(a.candidate).resolve()),
    }
    configuration = vars(a) | {
        "runtime_library_dir": [str(path) for path in a.runtime_library_dir],
        "gc_sections_default": False,
        "quiet_host": {"max_busy_cores": 1.0, "timeout_seconds": 30.0, "on_timeout": "abort"},
    }
    report = {
        "purpose": "development diagnostic; not scorecard or rival qualification",
        "harness_sha256": digest(Path(__file__)),
        "reuse_semantics": "output path exists; Bald retains its inode; rival inode policy is recorded",
        "configuration": {
            k: str(v) if isinstance(v, Path) else v for k, v in configuration.items()
        },
        "binaries": {
            k: {"path": v, "sha256": digest(Path(v))} for k, v in bins.items()
        },
        "cells": [],
        "icf_capability": {},
        "required_features": {},
        "complete": False,
    }
    if a.reference:
        report["reference"] = {"path": str(a.reference.absolute()), "sha256": digest(a.reference)}
    (a.output_dir / (a.name + ".json")).write_text(json.dumps(report, indent=2) + "\n")
    for workload in a.workloads.split(","):
        cwd = a.input_root.resolve() / workload
        flavor, evidence = captured_flavor(cwd / "rsp")
        if a.bald_flavor != "auto":
            flavor = a.bald_flavor
        requires_icf = captured_requires_icf(cwd / "rsp")
        report["required_features"][workload] = ["--icf=all"] if requires_icf else []
        if requires_icf:
            programs = bins | ({"reference": str(a.reference.absolute())} if a.reference else {})
            for arm, binary in programs.items():
                if arm not in report["icf_capability"]:
                    assert_no_compilers()
                    report["icf_capability"][arm] = validate_icf_support(Path(binary), env)
            unsupported = [arm for arm, capability in report["icf_capability"].items()
                           if capability["status"] != "passed"]
            if unsupported:
                report["ineligible_workload"] = {
                    "workload": workload, "unsupported_features": {
                        arm: ["--icf=all"] for arm in unsupported},
                    "reason": "requested identical-code folding failed functional probe",
                }
                (a.output_dir / (a.name + ".json")).write_text(json.dumps(report, indent=2) + "\n")
                raise RuntimeError(f"{workload}: --icf=all unsupported by {', '.join(unsupported)}")
        for fs in a.filesystems.split(","):
            for mode in a.modes.split(","):
                with tempfile.TemporaryDirectory(
                    prefix="bald-article-", dir="/tmp" if fs == "ext4" else "/dev/shm"
                ) as temporary:
                    root = Path(temporary)
                    key = f"{workload}.{fs}.{mode}.t{a.threads or 'auto'}"
                    if a.fork:
                        key += ".fork"
                    actual_fs = subprocess.check_output(
                        ["findmnt", "-n", "-o", "FSTYPE", "-T", str(root)], text=True
                    ).strip()
                    if actual_fs != fs:
                        raise RuntimeError(
                            f"expected {fs} output filesystem, got {actual_fs}"
                        )
                    storage = assert_output_space(root) if fs == "ext4" else None
                    samples = []
                    hashes = {}
                    identities = {}
                    validation = {}
                    runtime_env = runtime_environment(workload, cwd, root, a.runtime_library_dir) if a.allow_layout_change else None
                    required_exports = None
                    reference_identity = None
                    reference_validation = None
                    output_bytes = {}
                    if a.reference:
                        reference_output = root / "reference.out"
                        if fs == "ext4":
                            assert_output_space(root)
                        assert_no_compilers()
                        subprocess.run([str(a.reference.absolute()), "--no-gc-sections", "@rsp", "-o", str(reference_output)],
                                       cwd=cwd, env=env, check=True, capture_output=True, timeout=300)
                        assert_no_compilers()
                        exceptions = optional_reference_exports(workload)
                        required_exports = dynamic_exports(reference_output) - exceptions
                        reference_identity = elf_identity(reference_output)
                        output_bytes["reference"] = reference_output.stat().st_size
                        reference_validation = {"identity": reference_identity,
                                                "required_exports": export_receipt(sorted(required_exports)),
                                                "optional_exports": sorted(exceptions)}
                        reference_output.unlink()
                    widths = {
                        "base": a.threads,
                        "candidate": a.threads
                        if a.candidate_threads is None
                        else a.candidate_threads,
                    }
                    executables = bins.copy()
                    if flavor != "ld":
                        for arm, binary in bins.items():
                            if arm == "base" and a.control_linker != "bald":
                                continue
                            directory = root / ("as-" + arm)
                            directory.mkdir()
                            executable = directory / flavor
                            executable.symlink_to(binary)
                            executables[arm] = str(executable)
                    # Match GNU/LLD's default before replaying captured options.
                    # An explicit GC option in the response file overrides it.
                    commands = {
                        k: [v, "--no-gc-sections", "@rsp", "-o", str(root / (k + ".out"))]
                        + ([] if a.fork else ["--no-fork"])
                        + ([f"--{'thread-count' if k == 'base' and a.control_linker == 'wild' else 'threads'}={widths[k]}"]
                           if widths[k] else [])
                        for k, v in executables.items()
                    }
                    for k in bins:
                        (root / (k + ".out")).unlink(missing_ok=True)
                    inode_replacements = {arm: 0 for arm in bins}
                    inode_retention_required = ["candidate"] + (["base"] if a.control_linker == "bald" else [])
                    orders = ["AB"] + balanced_pair_orders(a.rounds, key)
                    for idx, order in enumerate(orders):
                        for ch in order:
                            arm = "base" if ch == "A" else "candidate"
                            out = root / (arm + ".out")
                            if mode == "fresh":
                                out.unlink(missing_ok=True)
                            existed = out.exists()
                            if mode == "reuse" and idx > 0:
                                assert existed, (key, arm, "reuse output path was missing")
                            if fs == "ext4":
                                pending = max(output_bytes.values(), default=0) if mode == "fresh" else 0
                                assert_output_space(root, pending_bytes=pending)
                            busy_before = assert_quiet_host()
                            assert_no_compilers()
                            ms, code, drained, err = run(
                                commands[arm], cwd=cwd, environment=env, timeout=300
                            )
                            samples.append({"arm": arm, "round": idx - 1, "ms": ms,
                                            "output_existed_before": existed,
                                            "busy_cores_before": busy_before})
                            observed = (out.stat().st_dev, out.stat().st_ino) if out.exists() else None
                            report["incomplete_cell"] = {
                                "key": key, "samples": samples, "orders": orders,
                                "commands": commands, "hashes": hashes,
                                "validation_pending": True,
                                "last_link": {"arm": arm, "exit_code": code, "drained": drained,
                                              "stderr": err, "output_identity": observed},
                                "previous_identities": identities,
                            }
                            (a.output_dir / (a.name + ".json")).write_text(json.dumps(report, indent=2) + "\n")
                            assert_no_compilers()
                            assert code == 0 and drained, (key, arm, err)
                            output_bytes[arm] = out.stat().st_size
                            if fs == "ext4":
                                # A warm-up also establishes the actual arm's size.
                                # Reject low reserves before accepting any samples.
                                assert_output_space(root)
                            if idx == 0:
                                hashes[arm] = digest(out)
                                identities[arm] = (out.stat().st_dev, out.stat().st_ino)
                                if a.allow_layout_change:
                                    validation[arm] = {
                                        "exports": sorted(dynamic_exports(out)),
                                        "runtime": smoke(workload, out, runtime_env, root, a.arm64_runtime),
                                    }
                                    if required_exports is not None:
                                        missing = required_exports - set(validation[arm]["exports"])
                                        validation[arm]["identity"] = elf_identity(out)
                                        validation[arm]["missing_required_exports"] = sorted(missing)
                                        assert not missing, (key, arm, "required reference exports missing", sorted(missing)[:20])
                                        assert validation[arm]["identity"] == reference_identity, (key, arm, "ELF identity mismatch")
                            elif mode == "reuse":
                                if identities[arm] != observed:
                                    inode_replacements[arm] += 1
                                    assert arm not in inode_retention_required, (key, arm, "output inode was not reused")
                                identities[arm] = observed
                            if idx == a.rounds:
                                assert digest(out) == hashes[arm], (key, arm, "nondeterministic output")
                            if mode == "fresh":
                                out.unlink()
                        if idx == 0 and a.allow_layout_change and required_exports is None:
                            assert validation["base"]["exports"] == validation["candidate"]["exports"], (key, "export mismatch")
                    if a.allow_layout_change:
                        if required_exports is None:
                            assert validation["base"]["exports"] == validation["candidate"]["exports"], (key, "export mismatch")
                        # Compare the complete lists first. Only their retained
                        # representation changes; this runs outside timing.
                        for arm in bins:
                            validation[arm]["exports"] = export_receipt(validation[arm]["exports"])
                    else:
                        assert hashes["base"] == hashes["candidate"], (key, hashes)
                    for k in bins:
                        out = root / (k + ".out")
                        if out.exists():
                            assert digest(out) == hashes[k]
                            out.unlink()
                    values = {
                        k: [
                            s["ms"]
                            for s in samples
                            if s["arm"] == k and s["round"] >= 0
                        ]
                        for k in bins
                    }
                    cell = {
                        "key": key,
                        "storage": storage,
                        "output_bytes": output_bytes,
                        "bald_flavor": {"selected": flavor, "evidence": evidence},
                        "commands": commands,
                        "samples": samples,
                        "orders": orders,
                        "hashes": hashes,
                        "validation": validation,
                        "reference_validation": reference_validation,
                        "reuse_inode_check": mode == "reuse" and a.control_linker == "bald",
                        "inode_retention_required": inode_retention_required if mode == "reuse" else [],
                        "inode_replacements": inode_replacements,
                        "medians_ms": {
                            k: statistics.median(v) for k, v in values.items()
                        },
                        "base_over_candidate": paired_ratio(
                            values["candidate"], values["base"], key
                        ),
                    }
                    report["cells"].append(cell)
                    report.pop("incomplete_cell", None)
                    (a.output_dir / (a.name + ".json")).write_text(
                        json.dumps(report, indent=2) + "\n"
                    )
                    print(
                        key, cell["medians_ms"], cell["base_over_candidate"], flush=True
                    )
    report["complete"] = True
    (a.output_dir / (a.name + ".json")).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
