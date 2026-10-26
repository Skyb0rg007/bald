#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Mold README comparison: 21 workloads, fresh/reuse, fork/no-fork.

Run separately from builds and other benchmarks. Full links, warm inputs,
cache disabled. Warmups receive ELF/export checks; supported native executables also run.
The fixed default matrix has 84 ext4 cells; tmpfs is a separate diagnostic.
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import shlex
import statistics
import subprocess
import tempfile
import time

from bench_host import assert_no_compilers, assert_output_space, busy_cores, wait_for_quiet_host
from bench_env import controlled_environment
from bench_exec import run
from bench_manifest import (
    load_digest_cache,
    save_digest_cache,
    sha256,
    trace_command_inputs,
    file_identities,
    changed_file_identities,
    linux_host_controls,
)
from bench_stats import (
    ESTIMAND, PRACTICAL_MARGIN, balanced_arm_orders, holm, interim_level, one_sided_p,
    paired_ratio, verdict,
)
from elf_exports import dynamic_exports
from elf_crel_probe import validate_crel_support
from elf_icf_probe import validate_icf_support
from large_cpp_corpus import SUITES, captured_flavor, captured_requires_icf, verify_inventory
from reference_lld import linker_version, reference_lld
from large_cpp_validate import (
    runtime_environment, smoke, validate_reused_bytes, elf_identity,
    optional_reference_exports, output_digest,
)


# Rounds for a close case; a decided one stops at an earlier look.
ROUNDS = 12
# The 5% error budget, spent across the looks: a case may stop after round 4
# or 8 only if its interval at the look's stricter level already clears the
# practical margin (see bench_stats), and the final verdict uses what is
# left. Each look ends a block that puts every arm in every position equally
# often. Stopping on a 95% interval at every look would raise the error rate
# well past 5%.
INTERIM_ALPHA = {4: 0.005, 8: 0.01}
FINAL_ALPHA = 0.035
# Workloads whose fresh no-fork links also run Bald against a byte-identical
# copy of itself: the run's own false-verdict check.
AA_WORKLOADS = 3
AA_ROUNDS = 8
CASES = ("fresh.no-fork", "fresh.fork", "reuse.no-fork", "reuse.fork")


def bald_as(binary, flavor, directory):
    """Run Bald under the selected driver name: argv[0] selects its archive
    and DT_NEEDED policy."""
    if flavor == "ld":
        return str(binary)
    directory.mkdir(parents=True, exist_ok=True)
    link = directory / flavor
    if not link.is_symlink():
        link.symlink_to(binary)
    return str(directory / flavor)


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


def resume_report(previous, current):
    """Retain complete cells only, after checking their measurement contract."""
    for key in ("schema", "suite", "workloads", "expected_cells", "reference",
                "input_manifest_sha256", "inputs", "host", "rounds", "interim_alpha",
                "final_alpha", "practical_margin", "settle_s", "settle_rule", "filesystem",
                "cache", "binaries", "bald_flavor", "aa_rounds", "icf_capability"):
        default = AA_ROUNDS if key == "aa_rounds" else None
        if previous.get(key, default) != current.get(key, default):
            raise RuntimeError(f"cannot resume: {key} changed")
    for key in ("input_inventory_workloads", "minimum_output_free_gib", "cases",
                "discard_fresh_outputs"):
        if previous.get(key) != current.get(key):
            raise RuntimeError(f"cannot resume: {key} changed")
    if previous.get("isolate_rival_failures", False) != current.get("isolate_rival_failures", False):
        raise RuntimeError("cannot resume: isolate_rival_failures changed")
    previous.setdefault("aa_rounds", AA_ROUNDS)
    arms = set(current["binaries"])
    rivals = arms - {"bald"}
    complete = []
    keys = set()
    for cell in previous["cells"]:
        if set(cell.get("rival_over_bald", {})) != rivals:
            continue
        if set(cell.get("validation", {})) != arms:
            raise RuntimeError("cannot resume a scored cell without validation")
        rejected = set(cell.get("rejected_rivals", {}))
        if rejected and (not current.get("isolate_rival_failures") or not rejected <= rivals):
            raise RuntimeError("cannot resume invalid rival rejection metadata")
        if any(s["round"] >= 0 and s["arm"] in rejected for s in cell["samples"]):
            raise RuntimeError("cannot resume a rival rejected after measured samples")
        # A decided case stopped at its recorded block; others ran every round.
        last = cell.get("early_stop_round", current["rounds"])
        for arm in arms - rejected:
            rounds = sorted(s["round"] for s in cell["samples"] if s["arm"] == arm)
            # Only a workload's first case has a warm-up (round -1).
            if rounds not in (list(range(-1, last)), list(range(last))):
                raise RuntimeError("cannot resume a scored cell with incomplete samples")
        if cell["key"] in keys:
            raise RuntimeError("cannot resume duplicate cells")
        if "inode_replacements" not in cell:
            # Earlier successful cells required inode retention on every
            # measured reuse invocation, so their replacement count is zero.
            cell["inode_replacements"] = {arm: 0 for arm in arms}
        keys.add(cell["key"])
        complete.append(cell)
    previous.setdefault("resumed_runs", []).append({
        "previous_failures": previous.get("failures", {}),
        "retained_cells": sorted(keys),
        "host_controls": current["host_controls"],
    })
    previous["cells"] = complete
    previous["failures"] = {}
    previous.pop("failure", None)
    previous["complete"] = False
    previous["all_wins"] = False
    previous["reuse_semantics"] = current["reuse_semantics"]
    return previous


def settle(cap, previous_ms):
    """Pause before a timed link for as long as the previous link ran, up to
    `cap` seconds (all of it when that duration is unknown), and return the
    CPUs other processes kept busy meanwhile. A wide multi-second link can
    leave every core's clock down for the next link (seen after Mold's
    ClickHouse links on the i9); a short one does not drain the power budget,
    so it earns a short pause. The pause doubles as the quiet-host
    measurement, which takes at least 0.05 s; a busy host is waited out."""
    pause = 0.0 if cap <= 0 else cap if previous_ms is None else min(cap, previous_ms / 1000)
    busy = busy_cores(max(pause, 0.05))
    return busy if busy <= 1.0 else wait_for_quiet_host()


def preflight_rivals(executables, cwd, root, env, runtime_env, arm64_runtime, identity, exports):
    """Isolate only untimed rival failures, before choosing balanced arm orders.

    Compiler interference remains fatal. Missing exports retain the existing
    unqualified-comparison policy; a link or runtime failure removes that rival
    from this workload's timings, never from the matrix's win requirements.
    """
    rejected, validated, receipts = {}, {}, {}
    for arm, executable in executables.items():
        if arm == "bald":
            continue
        output = root / f"{arm}.preflight"
        command = [executable, "@rsp", "--no-fork", "-o", str(output)]
        receipt = {"command": command, "scored": False}
        assert_no_compilers()
        try:
            _, code, drained, error = run(command, cwd=cwd, environment=env, timeout=300)
            if code or not drained:
                raise RuntimeError(f"link failed: {code} {error}")
            validation = {"elf_identity": elf_identity(output), "digest": output_digest(output),
                          "bytes": output.stat().st_size,
                          "missing_exports": sorted(exports - dynamic_exports(output))}
            receipt["validation"] = validation
            if validation["elf_identity"] != identity:
                raise RuntimeError("ELF identity differs from reference")
            validation["runtime"] = smoke(cwd.name, output, runtime_env, root, arm64_runtime)
            if validation["runtime"].get("status") == "failed":
                raise RuntimeError(f"runtime smoke failed: {validation['runtime']}")
            validated[arm] = (validation["digest"], validation, "untimed rival preflight")
            receipt["status"] = "passed"
        except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as error:
            detail = getattr(error, "stderr", "") or ""
            if isinstance(detail, bytes):
                detail = detail.decode(errors="replace")
            reason = str(error) + ("\n" + detail if detail else "")
            receipt.update(status="failed", reason=reason)
            rejected[arm] = {"status": "failed", "reason": reason, "scored": False}
            print(f"{cwd.name}: {arm} preflight failed; rival unqualified: {reason}", flush=True)
        finally:
            output.unlink(missing_ok=True)
        assert_no_compilers()
        receipts[arm] = receipt
    return rejected, validated, receipts


def aa_control(report, workloads, bald, inputs, env, scratch, cap, save,
               flavor_override="auto", discard_outputs=False, rounds=AA_ROUNDS):
    """The run's own false-verdict check: Bald against a byte-identical copy
    of itself, fresh and without fork, on a few workloads spread through the
    suite. Its verdicts should be parity; anything else flags the run."""
    if not workloads:
        return
    copy = scratch / "bald-copy" / "bald"
    copy.parent.mkdir()
    shutil.copy2(bald, copy)
    binaries = {"bald": str(bald), "bald-copy": str(copy)}
    picks = list(dict.fromkeys(
        workloads[(len(workloads) - 1) * i // max(AA_WORKLOADS - 1, 1)]
        for i in range(AA_WORKLOADS)
    ))
    for workload in picks:
        if workload in report.get("aa_control", {}) or workload in report["failures"]:
            continue
        cwd = inputs / workload
        root = scratch / f"aa-{workload}"
        root.mkdir(exist_ok=True)
        flavor, _ = captured_flavor(cwd / "rsp")
        if flavor_override != "auto":
            flavor = flavor_override
        arms = {arm: bald_as(path, flavor, root / f"as-{arm}") for arm, path in binaries.items()}
        command = lambda arm: [arms[arm], "@rsp", "-o", str(root / f"{arm}.out"), "--no-fork"]
        times = {arm: [] for arm in arms}
        try:
            previous_ms = None
            for arm in arms:  # warm-up
                previous_ms = run(command(arm), cwd=cwd, environment=env, timeout=300)[0]
                (root / f"{arm}.out").unlink(missing_ok=True)
            for pair, order in enumerate(balanced_arm_orders(tuple(arms), rounds, f"aa:{workload}"), 1):
                for arm in order:
                    (root / f"{arm}.out").unlink(missing_ok=True)
                    settle(cap, previous_ms)
                    ms, code, drained, err = run(command(arm), cwd=cwd, environment=env,
                                                 timeout=300)
                    previous_ms = ms
                    if code or not drained:
                        raise RuntimeError(f"A/A {workload} {arm} failed: {code} {err}")
                    times[arm].append(ms)
                    (root / f"{arm}.out").unlink()
                if rounds >= 32 and (pair % 16 == 0 or pair == rounds):
                    print(f"A/A {workload}: completed {pair}/{rounds} fixed pairs", flush=True)
        finally:
            shutil.rmtree(root, ignore_errors=True)
        ratio = paired_ratio(times["bald"], times["bald-copy"], level=1 - FINAL_ALPHA)
        report.setdefault("aa_control", {})[workload] = {
            "ratio_ci": ratio, "verdict": verdict(ratio), "ms": times, "rounds": rounds,
        }
        save()
        print(f"A/A {workload}: {ratio} {verdict(ratio)}", flush=True)


def family_verdicts(report, alpha=0.05):
    """Adjust the selected look's p-values, then test both directions jointly.

    Dividing by a look's predeclared budget share gives a conservative p-value
    under any stopping rule: the union bound over looks is at most alpha.
    Joint Holm then allows suite-wide claims without splitting the directions.
    """
    budgets = {int(k): v for k, v in report.get("interim_alpha", INTERIM_ALPHA).items()}
    budgets[report.get("rounds", ROUNDS)] = report.get("final_alpha", FINAL_ALPHA)
    total = sum(budgets.values())
    if total <= 0 or any(value <= 0 for value in budgets.values()):
        raise ValueError("family adjustment requires positive look budgets")
    comparisons = []
    unqualified = 0
    for cell in report["cells"]:
        look = cell.get("early_stop_round", report.get("rounds", ROUNDS))
        for value in cell["rival_over_bald"].values():
            if value.get("verdict") == "unqualified":
                value["family_verdict"] = "unqualified"
                unqualified += 1
                continue
            if "p" not in value:
                continue
            if look not in budgets:
                raise ValueError("case stopped outside its predeclared looks")
            if "samples" in cell:
                scored = sum(s["arm"] == "bald" and s["round"] >= 0
                             for s in cell["samples"])
                if scored != look:
                    raise ValueError("case sample count differs from its stopping look")
            value["family_p"] = {
                direction: min(1.0, p * total / budgets[look])
                for direction, p in value["p"].items()
            }
            comparisons.append(value)
    rejected = holm([value["family_p"][direction] for value in comparisons
                     for direction in ("win", "loss")], alpha)
    wins, losses = rejected[::2], rejected[1::2]
    for value, win, loss in zip(comparisons, wins, losses):
        value["family_verdict"] = "win" if win else "loss" if loss else "not established"
    report["family"] = {
        "alpha": alpha,
        "method": "look-spending/joint-directions.v1",
        "look_weights": {str(n): budget / total for n, budget in budgets.items()},
        "comparisons": len(comparisons),
        "hypotheses": 2 * len(comparisons),
        "wins": sum(wins),
        "losses": sum(losses),
        "not_established": len(comparisons) - sum(wins) - sum(losses),
        "unqualified": unqualified,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--bald-flavor", choices=("auto", "ld", "ld.lld"), default="auto",
                        help="Bald driver policy, including Bald rivals and A/A controls; "
                        "auto infers from options, whose absence does not prove GNU origin. "
                        "Use ld.lld for a matched archive-policy comparison with Mold/LLD")
    parser.add_argument("--rival", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--output-root", type=Path, default=Path("/tmp"))
    parser.add_argument("--filesystem", choices=["ext4", "tmpfs"], default="ext4")
    parser.add_argument("--minimum-output-free-gib", type=float, default=20.0,
                        help="recorded storage guard for constrained diagnostic runs; "
                             "the 10%% free-space guard also always applies (default: 20)")
    parser.add_argument("--case", action="append", choices=CASES,
                        help="select output/fork cases (repeatable; default: all four)")
    parser.add_argument("--discard-fresh-outputs", action="store_true",
                        help="legacy fresh-only flag; fresh outputs are always validated "
                             "then deleted before linking the other arm")

    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--settle", type=float, default=0.0, metavar="SECONDS",
                        help="pause before every timed link for as long as the "
                             "previous link ran, up to this many seconds (e.g. 1.5 "
                             "against clock drops after a wide link)")
    parser.add_argument("--require-wins", action="store_true")
    parser.add_argument("--aa-rounds", type=int, default=AA_ROUNDS,
                        help="fixed A/A control rounds, even and at least 8; choose before "
                             "measurement, never extend a failed control")
    parser.add_argument("--fixed-rounds", type=int,
                        help="predeclare an even sample count of at least 12, with no "
                             "early stopping; default: 4/8-round looks and 12-round final")
    parser.add_argument("--isolate-rival-failures", action="store_true",
                        help="preflight rivals untimed; record failures as unqualified while timing "
                             "the other arms (requires fixed rounds; never isolates Bald)")
    parser.add_argument("--resume", action="store_true",
                        help="retain complete cells in --json after verifying inputs and binaries")
    parser.add_argument("--suite", choices=SUITES, default="mold-readme")
    parser.add_argument("--workload", action="append", metavar="NAME",
                        help="run only this workload (repeatable); a subset run is a quick "
                        "check, and its report lists just the workloads it ran")
    parser.add_argument("--exclude-workload", action="append", default=[], metavar="NAME",
                        help="leave this workload out (repeatable), as a host that cannot "
                        "measure it fairly does; the report records it as excluded")
    parser.add_argument("--runtime-library-dir", action="append", type=Path, default=[],
                        metavar="DIR",
                        help="extra library directory for executing outputs (repeatable); "
                        "for a host without a system library the corpus does not bundle")
    parser.add_argument("--arm64-runtime", type=Path, metavar="DIR",
                        default=os.environ.get("BALD_ARM64_RUNTIME") or None,
                        help="ARM64 library root for smoke-running ARM64 outputs under "
                        "qemu-aarch64-static (scripts/fetch-arm64-runtime.sh builds one; "
                        "default $BALD_ARM64_RUNTIME); without it they are not run")
    parser.add_argument("--reference", type=Path,
                        help="export reference linker (default: the pinned toolchain's ld.lld, "
                        "scripts/reference_lld.py, for the full suite; GNU ld for article)")
    args = parser.parse_args()
    if not 0 <= args.minimum_output_free_gib < float("inf"):
        parser.error("minimum output free space must be finite and nonnegative")
    cases = [case for case in CASES if args.case is None or case in args.case]
    if args.discard_fresh_outputs and any(case.startswith("reuse.") for case in cases):
        parser.error("discarding outputs requires selecting fresh cases only")
    if args.aa_rounds < AA_ROUNDS or args.aa_rounds % 2:
        parser.error("--aa-rounds must be even and at least 8")
    if args.fixed_rounds is not None and (args.fixed_rounds < ROUNDS or args.fixed_rounds % 2):
        parser.error("--fixed-rounds must be even and at least 12")
    if args.isolate_rival_failures and args.fixed_rounds is None:
        parser.error("--isolate-rival-failures requires --fixed-rounds")
    rounds = args.fixed_rounds or ROUNDS
    interim_alpha = {} if args.fixed_rounds else INTERIM_ALPHA
    final_alpha = 0.05 if args.fixed_rounds else FINAL_ALPHA
    if args.reference:
        reference_binary = str(args.reference.absolute())
    elif args.suite == "mold-readme":
        reference_binary = reference_lld("ld.lld")
    else:
        reference_binary = shutil.which("ld")
    if not reference_binary:
        parser.error("reference linker missing; provide --reference")
    workloads = list(SUITES[args.suite])
    if args.workload:
        unknown = sorted(set(args.workload) - set(workloads))
        if unknown:
            parser.error(f"unknown workloads for suite {args.suite}: {', '.join(unknown)}")
        workloads = [name for name in workloads if name in args.workload]
    unknown = sorted(set(args.exclude_workload) - set(SUITES[args.suite]))
    if unknown:
        parser.error(f"unknown workloads for suite {args.suite}: {', '.join(unknown)}")
    workloads = [name for name in workloads if name not in args.exclude_workload]
    if not workloads:
        parser.error("select at least one workload")
    bins = {"bald": str(args.bald.resolve())}
    for value in args.rival:
        name, path = value.split("=", 1)
        if not name.replace("-", "").isalnum() or name in bins:
            parser.error("rival names must be unique alphanumeric/hyphen names")
        bins[name] = str(Path(path).absolute())
    env = controlled_environment()
    env["BALD_CACHE"] = "off"
    # Bald arms (a rival may be another Bald build) run under the name of the
    # linker each workload was captured for; other linkers run as given.
    bald_arms = {name for name, binary in bins.items()
                 if name == "bald" or (linker_version(binary) or "").startswith("bald ")}
    capabilities = {}
    if args.suite == "mold-readme":
        for name, binary in {"reference": reference_binary, **bins}.items():
            capabilities[name] = validate_crel_support(binary, env)
    icf_capabilities = {name: validate_icf_support(binary, env)
                        for name, binary in {"reference": reference_binary, **bins}.items()}
    inputs = args.inputs.resolve()
    # Re-hashing the whole 133 GB corpus took minutes at each end of a run;
    # digests persist beside it, keyed by unchanged file identity.
    digest_cache = inputs / ".bald-digest-cache.json.gz"
    load_digest_cache(digest_cache)
    print("Verifying pinned input contents", flush=True)
    started = time.monotonic()
    manifest_hash = verify_inventory(inputs, args.suite, workloads)
    save_digest_cache(digest_cache)
    timing = {"verify_inputs_s": round(time.monotonic() - started, 1)}
    args.output_root.mkdir(parents=True, exist_ok=True)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "bald.large-cpp.v3",
        "crel_capability": capabilities,
        "icf_capability": icf_capabilities,
        "suite": args.suite,
        "workloads": workloads,
        "excluded_workloads": sorted(args.exclude_workload),
        "expected_cells": len(workloads) * len(cases),
        "cases": cases,
        "discard_fresh_outputs": args.discard_fresh_outputs,
        "isolate_rival_failures": args.isolate_rival_failures,
        "fresh_output_lifecycle": "unlink after each validated arm; reuse seeded untimed",
        "failures": {},
        "reference": {"path": reference_binary, "sha256": sha256(Path(reference_binary)),
                      "version": linker_version(reference_binary)},
        "validation_scope": "ELF identity and export names; runtime smoke only where supported",
        "complete": False,
        "input_manifest_sha256": manifest_hash,
        "input_inventory_workloads": workloads,
        "minimum_output_free_gib": args.minimum_output_free_gib,
        "inputs": str(inputs),
        "host": platform.uname()._asdict(),
        "host_controls": output_controls(args.output_root),
        "rounds": rounds,
        "aa_rounds": args.aa_rounds,
        # String keys, as the saved report reads back.
        "interim_alpha": {str(look): alpha for look, alpha in interim_alpha.items()},
        "final_alpha": final_alpha,
        "practical_margin": PRACTICAL_MARGIN,
        "estimand": ESTIMAND,
        "settle_s": args.settle,
        "settle_rule": "min(settle_s, previous link's wall time)",
        "filesystem": args.filesystem,
        "cache": "off",
        "bald_flavor": args.bald_flavor,
        "reuse_semantics": "output path exists; each linker's normal inode policy is recorded",
        "runtime_library_dirs": [
            {"path": str(d.resolve()),
             "files": {f.name: sha256(f) for f in sorted(d.resolve().iterdir()) if f.is_file()}}
            for d in args.runtime_library_dir
        ],
        "binaries": {
            k: {"path": v, "sha256": sha256(Path(v))} for k, v in bins.items()
        },
        "cells": [],
        "timing": timing,
    }

    # The traced input listing is most of the report's bytes (over 100 MB for
    # the full suite) and changes once per workload arm, so it lives beside
    # the report and is rewritten only when it changes.
    inputs_path = args.json.with_name(args.json.name + ".inputs.gz")
    if args.resume:
        previous = json.loads(args.json.read_text())
        if inputs_path.exists():
            previous["resolved_inputs"] = json.loads(gzip.decompress(inputs_path.read_bytes()))
        report = resume_report(previous, report)
    written_inputs = None

    def atomic_write(path, data):
        # A report torn by an interrupted write could not be resumed.
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_bytes(data)
        temporary.replace(path)

    def save():
        nonlocal written_inputs
        listing = report.get("resolved_inputs", {})
        if set(listing) != written_inputs:
            atomic_write(inputs_path, gzip.compress(json.dumps(listing).encode(), 3, mtime=0))
            written_inputs = set(listing)
        body = {key: value for key, value in report.items() if key != "resolved_inputs"}
        atomic_write(args.json, (json.dumps(body, indent=1) + "\n").encode())

    save()
    resolved_inputs = {}
    for identities in report.get("resolved_inputs", {}).values():
        resolved_inputs.update(identities)
    if changed_file_identities(resolved_inputs):
        raise RuntimeError("cannot resume: resolved inputs changed")
    completed = {cell["key"] for cell in report["cells"]}
    # Setup checks repeat identical untimed work whenever a binary is measured
    # again. Their results persist per workload, keyed by the binary's
    # SHA-256, the pinned corpus, the controlled environment and the output
    # filesystem, so a new Bald build is always checked and a rerun of the
    # same one (a second session) is not.
    # One small file per entry: a miss writes only its own entry, where one
    # shared archive was rewritten whole (about 45 s once it reached 2.6 GiB).
    cache_dir = inputs / ".bald-validation-cache"
    # The environment is hashed without session noise (tmux scopes, SHLVL,
    # prompt state): only the variables that can change a pinned result count.
    # The ones that steer a linker are already scrubbed from `env`.
    environment_key = hashlib.sha256(json.dumps(
        {name: env.get(name) for name in ("LANG", "LC_ALL", "TZ", "TMPDIR")},
        sort_keys=True,
    ).encode()).hexdigest()

    def pinned_key(kind, binary_sha256, workload):
        return ":".join((kind, binary_sha256, workload, manifest_hash, environment_key,
                         args.filesystem))

    def entry_path(key):
        return cache_dir / (hashlib.sha256(key.encode()).hexdigest() + ".json.gz")

    def recall(key):
        try:
            return json.loads(gzip.decompress(entry_path(key).read_bytes()))
        except (OSError, ValueError):
            return None

    def remember(key, value):
        cache_dir.mkdir(exist_ok=True)
        path = entry_path(key)
        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(gzip.compress(json.dumps(value).encode(), 3, mtime=0))
        temporary.replace(path)

    with tempfile.TemporaryDirectory(
        prefix="bald-large-cpp-", dir=args.output_root
    ) as tmp:
        suite_root = Path(tmp)
        fs = subprocess.check_output(
            ["findmnt", "-n", "-o", "FSTYPE", "-T", tmp], text=True
        ).strip()
        if fs != args.filesystem:
            raise RuntimeError(f"expected {args.filesystem}, got {fs}")
        if fs != "tmpfs":
            assert_output_space(suite_root, int(args.minimum_output_free_gib * (1 << 30)))
        # The last link's wall time, which sizes the settle before the next.
        previous_link = {"ms": None}
        all_bins = bins.copy()
        for workload in workloads:
            bins = all_bins.copy()
            if all(f"{workload}.{fs}.{case}" in completed for case in cases):
                print(f"{workload}: retaining {len(cases)} completed cases", flush=True)
                continue
            workload_started = time.monotonic()
            try:
                print(f"{workload}: tracing inputs and checking reference exports", flush=True)
                root = suite_root / workload
                root.mkdir()
                cwd = inputs / workload
                flavor, evidence = captured_flavor(cwd / "rsp")
                requires_icf = captured_requires_icf(cwd / "rsp")
                if args.bald_flavor != "auto":
                    flavor = args.bald_flavor
                report.setdefault("linker_flavors", {})[workload] = {
                    "flavor": flavor, "evidence": evidence,
                    "bald_arms": sorted(bald_arms),
                }
                executables = {
                    arm: bald_as(path, flavor, root / f"as-{arm}") if arm in bald_arms else path
                    for arm, path in bins.items()
                }
                runtime_env = runtime_environment(
                    workload, cwd, root, [d.resolve() for d in args.runtime_library_dir])
                # Provenance tracing and the stale-output check need links of
                # their own only for arms without a cached result, and even
                # then reuse untimed cell links: the first warm-up runs under
                # strace, and the first reused warm-up relinks over a poisoned
                # copy of the previous cell's output.
                untraced, unchecked, setup = set(), set(), {}
                for arm in bins:
                    # A Bald run as ld.lld links differently: its own entry.
                    binary_key = report["binaries"][arm]["sha256"] + (
                        f"@{flavor}" if arm in bald_arms and flavor != "ld" else "")
                    setup_key = pinned_key("setup", binary_key, workload)
                    cached = recall(setup_key)
                    if cached is None:
                        untraced.add(arm)
                        unchecked.add(arm)
                        setup[arm] = {"key": setup_key}
                        continue
                    # Only the traced paths are kept: the digest cache gives
                    # their current identities at the cost of a stat each.
                    identities = file_identities(Path(path) for path in cached["inputs"])
                    report.setdefault("resolved_inputs", {})[workload + "." + arm] = (
                        identities
                    )
                    resolved_inputs.update(identities)
                    report.setdefault("stale_output_validation", {})[
                        workload + "." + arm
                    ] = dict(cached["validation"], cached=True)

                def traced(arm, code, stderr, opened):
                    if code:
                        raise RuntimeError(f"{workload} {arm} provenance link failed: {stderr}")
                    if (cwd / "rsp").resolve() not in opened:
                        raise RuntimeError(f"{workload} {arm} trace missed its response file")
                    identities = file_identities(opened)
                    report.setdefault("resolved_inputs", {})[workload + "." + arm] = identities
                    resolved_inputs.update(identities)
                    untraced.discard(arm)
                    setup[arm]["identities"] = identities
                    settled(arm)

                def checked(arm, validation):
                    report.setdefault("stale_output_validation", {})[
                        workload + "." + arm
                    ] = validation
                    unchecked.discard(arm)
                    setup[arm]["validation"] = validation
                    settled(arm)

                def settled(arm):
                    if arm not in untraced and arm not in unchecked:
                        remember(setup[arm]["key"], {
                            "inputs": sorted(setup[arm]["identities"]),
                            "validation": setup[arm]["validation"],
                        })
                    save()

                # Per arm, the digest of its first validated output: the other
                # cells link the same bytes, whose checks cannot differ.
                validated = {}
                ran_cases = 0
                reference_key = pinned_key("reference", report["reference"]["sha256"], workload)
                pinned_reference = recall(reference_key)
                if pinned_reference is None:
                    reference = root / "reference.out"
                    subprocess.run(
                        [reference_binary, "@rsp", "-o", str(reference)],
                        cwd=cwd,
                        env=env,
                        check=True,
                        capture_output=True,
                        timeout=300,
                    )
                    pinned_reference = {
                        "exports": sorted(dynamic_exports(reference)),
                        "identity": elf_identity(reference),
                    }
                    remember(reference_key, pinned_reference)
                    reference.unlink()
                report["timing"].setdefault(workload, {})["setup_s"] = round(
                    time.monotonic() - workload_started, 1
                )
                exceptions = optional_reference_exports(workload)
                report.setdefault("reference_export_exceptions", {})[workload] = sorted(exceptions)
                exports = set(pinned_reference["exports"]) - exceptions
                reference_identity = pinned_reference["identity"]
                rejected = {}
                if args.isolate_rival_failures:
                    rejected, prevalidated, receipts = preflight_rivals(
                        executables, cwd, root, env, runtime_env, args.arm64_runtime,
                        reference_identity, exports,
                    )
                    validated.update(prevalidated)
                    report.setdefault("rival_preflight", {})[workload] = receipts
                    for arm in rejected:
                        bins.pop(arm)
                        executables.pop(arm)
                        untraced.discard(arm)
                        unchecked.discard(arm)
                    save()
                for reuse in (False, True):
                    for fork in (False, True):
                        case = f"{'reuse' if reuse else 'fresh'}.{'fork' if fork else 'no-fork'}"
                        if case not in cases:
                            continue
                        key = f"{workload}.{fs}.{'reuse' if reuse else 'fresh'}.{'fork' if fork else 'no-fork'}"
                        if key in completed:
                            continue
                        outputs = {k: root / (k + ".out") for k in bins}
                        commands = {
                            k: [v, "@rsp", "-o", str(outputs[k])]
                            + ([] if fork else ["--no-fork"])
                            for k, v in executables.items()
                        }
                        # Only the first case of a workload needs a warm-up:
                        # later cases start with warm inputs. Reuse outputs
                        # are seeded below. This also traces provenance.
                        warm = not ran_cases
                        ran_cases += 1
                        orders = [tuple(bins)] * warm + balanced_arm_orders(
                            tuple(bins), rounds, key
                        )
                        cell = {
                            "key": key,
                            "commands": commands,
                            "orders": orders,
                            "samples": [],
                            "validation": dict(rejected),
                            "rejected_rivals": dict(rejected),
                            "inode_replacements": {arm: 0 for arm in bins},
                            "rival_over_bald": {
                                arm: {"verdict": "unqualified", "family_verdict": "unqualified",
                                      "reason": failure["reason"]}
                                for arm, failure in rejected.items()
                            },
                            "host_controls_before": output_controls(args.output_root),
                        }
                        report["cells"].append(cell)
                        cell_started = time.monotonic()
                        hashes = {}
                        # Fresh outputs are never retained while timing the
                        # next arm. Seed a following reuse case outside its
                        # samples, so every scored reuse starts with an image.
                        if reuse and not warm:
                            for arm, output in outputs.items():
                                if output.exists():
                                    continue
                                assert_no_compilers()
                                ms, code, drained, err = run(
                                    commands[arm], cwd=cwd, environment=env, timeout=300
                                )
                                if code or not drained:
                                    raise RuntimeError(f"{key} {arm} seed failed: {code} {err}")
                                if arm in validated and output_digest(output) != validated[arm][0]:
                                    raise RuntimeError(f"{key} {arm} seed image changed")
                                cell.setdefault("seed_links", {})[arm] = {"ms": ms, "scored": False}
                                previous_link["ms"] = ms
                        identities = {
                            arm: (output.stat().st_dev, output.stat().st_ino)
                            for arm, output in outputs.items()
                            if reuse and output.exists()
                        }
                        for idx, order in enumerate(orders):
                            timed = idx + 1 - warm
                            last = idx == len(orders) - 1
                            for arm in order:
                                output = outputs[arm]
                                if not reuse:
                                    output.unlink(missing_ok=True)
                                # Checking before every link also covers the
                                # previous one; the case's last is checked below.
                                assert_no_compilers()
                                busy = None
                                if warm and idx == 0 and arm in untraced:
                                    trace = root / f"{arm}.trace"
                                    code, err, opened = trace_command_inputs(
                                        commands[arm], cwd=cwd, environment=env,
                                        trace=trace, excluded=(output, trace),
                                    )
                                    trace.unlink(missing_ok=True)
                                    traced(arm, code, err, opened)
                                    ms, drained = None, True
                                    previous_link["ms"] = None
                                else:
                                    if timed > 0:
                                        busy = settle(args.settle, previous_link["ms"])
                                    ms, code, drained, err = run(
                                        commands[arm], cwd=cwd, environment=env, timeout=300
                                    )
                                    previous_link["ms"] = ms
                                if code or not drained:
                                    raise RuntimeError(f"{key} {arm} failed: {code} {err}")
                                inode = (output.stat().st_dev, output.stat().st_ino)
                                if reuse and identities.get(arm, inode) != inode:
                                    cell["inode_replacements"][arm] += 1
                                identities[arm] = inode
                                if idx == 0:
                                    # Validation follows the link, outside its timing.
                                    hashes[arm] = output_digest(output)
                                    first = validated.get(arm)
                                    if first is not None and first[0] == hashes[arm]:
                                        cell["validation"][arm] = dict(
                                            first[1], same_bytes_as=first[2]
                                        )
                                    else:
                                        cell["validation"][arm] = {
                                            "elf_identity": elf_identity(output),
                                            "digest": hashes[arm],
                                            "bytes": output.stat().st_size,
                                            "missing_exports": sorted(
                                                exports - dynamic_exports(output)
                                            ),
                                            "runtime": smoke(
                                                workload, output, runtime_env, root,
                                                args.arm64_runtime,
                                            ),
                                        }
                                        validated[arm] = (hashes[arm], cell["validation"][arm], key)
                                    if cell["validation"][arm]["elf_identity"] != reference_identity:
                                        raise RuntimeError(f"{key} {arm} ELF identity differs from reference")
                                check_stability = last or timed in INTERIM_ALPHA
                                if check_stability and output_digest(output) != hashes[arm]:
                                    raise RuntimeError(
                                        f"{key} {arm} changed output across identical links"
                                    )
                                cell["samples"].append(
                                    {"round": timed - 1, "arm": arm, "ms": ms,
                                     "busy_cores": busy}
                                )
                                # Validate before unlinking: retaining a giant
                                # rival image only at looks4/8 penalized the
                                # second arm with extra cache/writeback pressure.
                                if not reuse:
                                    output.unlink()
                            if args.fixed_rounds and timed > 0 and timed % 8 == 0:
                                print(f"{key}: completed {timed}/{rounds} fixed rounds", flush=True)
                            if timed in interim_alpha:
                                times = {
                                    arm: [s["ms"] for s in cell["samples"]
                                          if s["round"] >= 0 and s["arm"] == arm]
                                    for arm in bins
                                }
                                level = interim_level(interim_alpha[timed])
                                decisive = all(
                                    verdict(paired_ratio(
                                        times["bald"], times[arm], level=level
                                    )) in ("win", "loss")
                                    for arm in bins if arm != "bald"
                                )
                                if decisive:
                                    cell["early_stop_round"] = timed
                                    break
                        assert_no_compilers()
                        # The first reused case ends with the stale-output
                        # check: poison each unchecked arm's output and relink
                        # over it, untimed.
                        for arm in sorted(unchecked) if reuse else ():
                            try:
                                checked(arm, validate_reused_bytes(
                                    commands[arm], cwd, outputs[arm], env,
                                    require_same_inode=False,
                                ))
                            except (RuntimeError, subprocess.CalledProcessError) as error:
                                report["failure"] = f"{workload} {arm}: {error}"
                                save()
                                raise RuntimeError(report["failure"]) from error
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
                            ratio = paired_ratio(
                                values["bald"], values[arm], level=1 - final_alpha
                            )
                            unsupported = [name for name in ("bald", arm)
                                           if requires_icf
                                           and icf_capabilities[name]["status"] != "passed"]
                            qualified = not (
                                cell["validation"]["bald"]["missing_exports"]
                                or cell["validation"][arm]["missing_exports"]
                                or unsupported
                            )
                            cell["rival_over_bald"][arm] = {
                                "ratio_ci": ratio,
                                "p": one_sided_p(values["bald"], values[arm]),
                                "verdict": verdict(ratio) if qualified else "unqualified",
                            }
                            if unsupported:
                                cell["rival_over_bald"][arm]["unsupported_features"] = {
                                    name: ["--icf=all"] for name in unsupported
                                }
                                cell["rival_over_bald"][arm]["reason"] = (
                                    "requested identical-code folding failed functional probe"
                                )
                        # Cases run fresh no-fork, fresh fork, reused no-fork,
                        # reused fork; each reused case starts from the outputs
                        # of the case before it.
                        if reuse == fork:
                            for output in outputs.values():
                                output.unlink(missing_ok=True)
                        cell["elapsed_s"] = round(time.monotonic() - cell_started, 1)
                        save()
                        print(key, cell["median_ms"], cell["rival_over_bald"], flush=True)
            except (RuntimeError, subprocess.SubprocessError, OSError, ValueError) as error:
                detail = getattr(error, "stderr", "") or ""
                if isinstance(detail, bytes):
                    detail = detail.decode(errors="replace")
                report["failures"][workload] = str(error) + ("\n" + detail if detail else "")
                save()
                print(f"{workload}: FAILED: {report['failures'][workload]}", flush=True)
            finally:
                report["timing"].setdefault(workload, {})["total_s"] = round(
                    time.monotonic() - workload_started, 1
                )
                # Failed multi-gigabyte outputs must not fill storage while the
                # remaining workloads run. This directory contains only our outputs.
                shutil.rmtree(suite_root / workload, ignore_errors=True)
        aa_control(report, workloads, bins["bald"], inputs, env, suite_root, args.settle, save,
                   args.bald_flavor, discard_outputs=args.discard_fresh_outputs,
                   rounds=args.aa_rounds)
    family_verdicts(report)
    started = time.monotonic()
    if verify_inventory(inputs, args.suite, workloads) != manifest_hash:
        raise RuntimeError("input manifest changed during the run")
    changed = changed_file_identities(resolved_inputs)
    if changed:
        raise RuntimeError(f"resolved inputs changed during the run: {changed}")
    for arm, binary in report["binaries"].items():
        if sha256(Path(binary["path"]), fresh=True) != binary["sha256"]:
            raise RuntimeError(f"{arm} binary changed during the run")
    if sha256(Path(reference_binary), fresh=True) != report["reference"]["sha256"]:
        raise RuntimeError("reference linker changed during the run")
    save_digest_cache(digest_cache)
    report["timing"]["final_checks_s"] = round(time.monotonic() - started, 1)
    report["complete"] = (not report["failures"]
                          and len(report["cells"]) == report["expected_cells"])
    controls = report.get("aa_control", {})
    report["aa_qualified"] = (
        len(controls) == min(AA_WORKLOADS, len(workloads)) and bool(controls)
        and all(control.get("verdict") == "parity" for control in controls.values())
    )
    report["all_wins"] = report["complete"] and report["aa_qualified"] and all(
        value.get("family_verdict") == "win"
        for cell in report["cells"]
        for value in cell["rival_over_bald"].values()
    )
    save()
    return 0 if report["complete"] and (not args.require_wins or report["all_wins"]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
