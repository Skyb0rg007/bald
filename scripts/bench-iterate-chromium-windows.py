#!/usr/bin/env python3
"""One Bald link with phase timings and content-keyed native validation reuse.

This is a development diagnostic, not a repeated competitive comparison. Outputs
are replaced on the next iteration; reports and the measured linker are retained.
Run the full bench-chromium-windows.py command for publishable comparisons.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import fnmatch
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

spec = importlib.util.spec_from_file_location(
    "benchmark", Path(__file__).with_name("bench-chromium-windows.py"))
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def content_inventory(paths: list[Path], root: Path) -> str:
    return digest([(str(p.relative_to(root)), benchmark.sha256(p)) for p in sorted(set(paths))])


def source_fingerprint(repo: Path) -> str:
    # Include edited, deleted and new source files, including patched dependencies.
    # Byte hashes catch transferred edits even when their mtimes move backwards.
    names = subprocess.check_output([
        "git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard",
        "--", "Cargo.toml", "Cargo.lock", "rust-toolchain*", ".cargo", "crates", "third-party",
    ]).decode().split("\0")
    return digest([(name, benchmark.sha256(repo / name) if (repo / name).is_file() else None)
                   for name in sorted(set(filter(None, names)))])


def runtime_files(build: Path) -> list[Path]:
    extensions = {".dll", ".exe", ".pak", ".bin", ".dat", ".manifest", ".xml"}
    paths = [p for p in build.iterdir() if p.is_file() and p.suffix.lower() in extensions
             and not fnmatch.fnmatch(p.name.lower(), "chrome*check*")
             and not p.name.lower().startswith("chrome-lld-repro")
             and p.name.lower() != "chrome.dll"]
    for name in ("locales", "resources", "swiftshader"):
        paths.extend(p for p in (build / name).rglob("*") if p.is_file())
    return paths


def validation_context(repo: Path, build: Path, inputs: str, response: Path, evidence: Path) -> dict:
    probes = repo / "scripts" / "results" / "windows-2026-09-05"
    debugger = Path(r"C:\bald-tools\llvm-22.1.8\bin")
    return {
        "schema": "bald.chromium-iteration", "input_inventory_sha256": inputs,
        "command_sha256": benchmark.sha256(evidence / "chrome-link-command.txt"),
        "response_sha256": benchmark.sha256(response),
        "chromium_revision": benchmark.git(build, "rev-parse", "HEAD"),
        "runtime_content_sha256": content_inventory(runtime_files(build), build),
        # LLDB loads the launcher PDB as well as the candidate DLL's PDB.
        "launcher_pdb_sha256": benchmark.sha256(build / "chrome.exe.pdb"),
        "source_breakpoint_sha256": benchmark.sha256(build.parents[1] / "chrome" / "app" / "chrome_main.cc"),
        "probe_content_sha256": content_inventory(list(probes.glob("chromium-*-probe.ps1")), probes),
        "harness_content_sha256": content_inventory(
            [Path(__file__).resolve(), Path(benchmark.__file__).resolve()], repo / "scripts"),
        "debugger_content_sha256": content_inventory(
            [p for p in debugger.iterdir() if p.suffix.lower() in {".dll", ".exe"}], debugger),
        "host": os.environ.get("COMPUTERNAME"),
        "windows_version": subprocess.check_output(
            ["cmd", "/c", "ver"], text=True).strip(),
    }


def validate_sample(sample: dict, context: dict, cache: dict, report_path: Path,
                    fresh, force: bool = False) -> dict:
    key = digest({"outputs": [p["sha256"] for p in sample["outputs"]], "context": context})
    entry = cache.get(key)
    try:
        reusable = entry and benchmark.matches_validation(sample, entry["validation"])
    except (KeyError, TypeError, ValueError):
        reusable = False
    if reusable and not force:
        return {"mode": "reused", "origin_report": entry["origin_report"],
                "key": key, "validation": entry["validation"]}
    validation = fresh()
    if not benchmark.matches_validation(sample, validation):
        raise RuntimeError("Native validation does not match the new DLL/PDB")
    entry = {"origin_report": str(report_path), "validation": validation}
    cache[key] = entry
    return {"mode": "fresh", "key": key, **entry}


def reference_report(evidence: Path, context: dict, requested: Path | None) -> dict | None:
    candidates = [requested] if requested else sorted(evidence.glob("comparison-*/comparison.json"), reverse=True)
    for path in candidates:
        report = json.loads(benchmark.read_text(path))
        if (report.get("complete") and report.get("all_samples_match_validated_dll_pdb")
                and report.get("kind") != "iteration"
                and all(report.get(k) == context[k] for k in
                        ("input_inventory_sha256", "response_sha256", "chromium_revision"))):
            return {"path": str(path), "revision": report["revision"],
                    "medians_seconds": report["medians_seconds"],
                    "label": "Historical reference only; not a paired comparison to this iteration"}
    if requested:
        raise RuntimeError("Reference must be a completed comparison of the same pinned inputs")
    return None


def run(args) -> None:
    started = time.perf_counter()
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
    directory = args.evidence / f"iteration-{stamp}"
    directory.mkdir(parents=True)
    report_path = directory / "iteration.json"
    report = {"kind": "iteration", "performance_claim_allowed": False, "complete": False,
              "started_utc": datetime.now(UTC).isoformat(), "timings_seconds": {},
              "revision": benchmark.git(args.repo, "rev-parse", "HEAD"),
              "allocator_environment": {"BALD_LARGE_PAGES": os.environ.get("BALD_LARGE_PAGES")},
              "worktree_status": benchmark.git(args.repo, "status", "--porcelain"),
              "source_content_sha256": source_fingerprint(args.repo),
              "cache": "As-is OS cache; one diagnostic link, no warmup or confidence interval",
              "artifacts": "Latest iteration only; replaced by the next iteration"}
    benchmark.save(report_path, report)
    print(f"REPORT {report_path}", flush=True)
    target = args.evidence / "iteration-build"
    state_path = target / "iteration-build-state.json"
    binary = target / "release" / "bald.exe"
    toolchain = subprocess.check_output(["rustc", "-vV"], text=True).strip()
    state = json.loads(benchmark.read_text(state_path)) if state_path.exists() else {}
    build_key = digest({"source": report["source_content_sha256"], "rustc": toolchain,
                        "RUSTFLAGS": os.environ.get("RUSTFLAGS"),
                        "CARGO_ENCODED_RUSTFLAGS": os.environ.get("CARGO_ENCODED_RUSTFLAGS")})
    build_start = time.perf_counter()
    build_commands = []
    if (state.get("key") != build_key or not binary.exists()
            or benchmark.sha256(binary) != state.get("binary_sha256")):
        # Source transfers can preserve stale mtimes. Rebuild workspace packages
        # and local patched dependencies on changes; retain registry dependencies.
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=args.repo, text=True))
        local_packages = sorted(p["name"] for p in metadata["packages"] if p["source"] is None)
        build_commands.append(["cargo", "clean", "--release", "--locked", "--target-dir", str(target),
                               *[arg for name in local_packages for arg in ("-p", name)]])
    build_commands.append(["cargo", "build", "--locked", "--release", "-p", "bald",
                           "--target-dir", str(target)])
    with (directory / "build.log").open("wb") as log:
        for command in build_commands:
            subprocess.run(command, cwd=args.repo, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=1800)
    if source_fingerprint(args.repo) != report["source_content_sha256"]:
        raise RuntimeError("Candidate sources changed during the build")
    candidate = directory / "bald.exe"
    shutil.copyfile(binary, candidate)
    binary_hash = benchmark.sha256(candidate)
    benchmark.save(state_path, {"key": build_key, "binary_sha256": binary_hash})
    report["build_commands"] = build_commands
    report["tool"] = {"path": str(candidate), "sha256": binary_hash, "rustc": toolchain}
    if binary.with_suffix(".pdb").exists():
        symbols = candidate.with_suffix(".pdb")
        shutil.copyfile(binary.with_suffix(".pdb"), symbols)
        report["tool"]["debug_symbols"] = {"path": str(symbols), "sha256": benchmark.sha256(symbols)}
    report["timings_seconds"]["build"] = time.perf_counter() - build_start
    context_start = time.perf_counter()
    _, arguments, response, _, paths = benchmark.capture_inputs(args.build, args.evidence)
    before = benchmark.inventory(paths)
    context = validation_context(args.repo, args.build, before, response, args.evidence)
    report["validation_context"] = context
    report["reference"] = reference_report(args.evidence, context, args.reference_report)
    report["timings_seconds"]["context"] = time.perf_counter() - context_start
    images = args.build / ".bald-iteration"
    images.mkdir(exist_ok=True)
    outputs = [images / ("chrome-bald-check.dll" + suffix) for suffix in ("", ".pdb", ".lib")]
    for flag, path in zip(("/OUT:./chrome.dll", "/PDB:./chrome.dll.pdb", "/IMPLIB:./chrome.dll.lib"), outputs):
        arguments = benchmark.replace_once(arguments, flag, flag.split(":", 1)[0] + ':"' + str(path) + '"')
    command = subprocess.list2cmdline([str(candidate)]) + " " + arguments + " --stats"
    report["command"] = command
    report["quiet_cpu_samples_percent"] = benchmark.quiet_cpu()
    for path in outputs:
        path.unlink(missing_ok=True)
    benchmark.save(report_path, report)
    with (directory / "link.log").open("wb") as log:
        link_start = time.perf_counter()
        process = subprocess.run(command, cwd=args.build, stdout=log, stderr=subprocess.STDOUT,
                                 check=False, timeout=1800)
    sample = {"arm": "bald", "exit_code": process.returncode, "outputs": [],
              "elapsed_seconds": time.perf_counter() - link_start}
    report["sample"] = sample
    report["timings_seconds"]["link"] = sample["elapsed_seconds"]
    benchmark.save(report_path, report)
    if process.returncode:
        raise RuntimeError(f"Bald link failed; inspect {directory / 'link.log'}")
    hash_start = time.perf_counter()
    sample["outputs"] = [{"path": str(p), "bytes": p.stat().st_size,
                          "sha256": benchmark.sha256(p)} for p in outputs]
    report["timings_seconds"]["output_hashing"] = time.perf_counter() - hash_start
    if benchmark.inventory(paths) != before:
        raise RuntimeError("Link inputs changed during the iteration")
    cache_path = args.evidence / "iteration-validation-cache.json"
    cache = json.loads(benchmark.read_text(cache_path)) if cache_path.exists() else {}
    validation_start = time.perf_counter()
    proof = validate_sample(sample, context, cache, report_path,
                            lambda: benchmark.run_probes(args.repo, directory, args.build,
                                                        ["bald"], directory, "iteration", images)["bald"],
                            args.fresh_validation)
    # Do not cache checks performed while the runtime/probe inputs were changing.
    if validation_context(args.repo, args.build, benchmark.inventory(paths), response, args.evidence) != context:
        raise RuntimeError("Validation context changed during the iteration")
    report["timings_seconds"]["validation"] = time.perf_counter() - validation_start
    report["validation"] = proof
    benchmark.save(cache_path, cache)
    report["complete"] = True
    report["finished_utc"] = datetime.now(UTC).isoformat()
    report["timings_seconds"]["total"] = time.perf_counter() - started
    benchmark.save(report_path, report)
    print(benchmark.read_text(directory / "link.log"), flush=True)
    print(json.dumps({"timings_seconds": report["timings_seconds"], "validation": proof["mode"],
                      "reference": report["reference"]}, indent=2), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(r"C:\src\bald"))
    parser.add_argument("--build", type=Path, default=Path(r"D:\chromium\src\out\BaldPerf"))
    parser.add_argument("--evidence", type=Path,
                        default=Path(r"C:\Users\Administrator\bald-results\chromium-link"))
    parser.add_argument("--fresh-validation", action="store_true", help="Bypass previously successful native checks")
    parser.add_argument("--reference-report", type=Path, help="Use a completed baseline of the same pinned inputs")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Native Windows is required")
    with benchmark.exclusive_build(args.build):
        run(args)


if __name__ == "__main__":
    main()
