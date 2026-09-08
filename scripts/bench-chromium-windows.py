#!/usr/bin/env python3
"""Replay the pinned native chrome.dll link with balanced, retained samples.

Run in an initialized Windows developer environment. This harness preserves
Chromium's original DLL/PDB, uses fresh per-arm output files, warms every arm,
and validates and archives every output outside the timed interval before replacing it.
It never changes host privileges or flushes caches. Runtime/debug evidence is
matched to artifact hashes; timings alone do not establish output functionality.
"""

from __future__ import annotations

import argparse
import ctypes
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time
from datetime import UTC, datetime

import bench_stats


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_text(path: Path) -> str:
    data = path.read_bytes()
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


def windows_arguments(text: str) -> list[str]:
    parse = ctypes.windll.shell32.CommandLineToArgvW
    parse.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    parse.restype = ctypes.POINTER(ctypes.c_wchar_p)
    count = ctypes.c_int()
    # Response files additionally delimit arguments with newlines; the Win32
    # command-line API only recognizes spaces/tabs. Windows paths cannot
    # contain CR/LF, so normalize them before applying its quoting rules.
    pointer = parse('response ' + text.replace('\r', ' ').replace('\n', ' '), ctypes.byref(count))
    if not pointer:
        raise ctypes.WinError()
    try:
        return [pointer[i] for i in range(1, count.value)]
    finally:
        free = ctypes.windll.kernel32.LocalFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = ctypes.c_void_p
        free(pointer)


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ValueError(f"Expected exactly one {old!r} in the captured command")
    return text.replace(old, new)


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def inventory(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(set(paths)):
        try:
            stat = path.stat()
        except (OSError, ValueError) as error:
            raise RuntimeError(f"Cannot inventory input ({len(str(path))} characters): {str(path)[:300]}") from error
        digest.update(f"{path}\0{stat.st_size}\0{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest()


@contextmanager
def exclusive_build(build: Path):
    """Serialize comparisons and diagnostics sharing one pinned corpus."""
    with (build / ".bald-benchmark.lock").open("a+b") as lock:
        lock.seek(0, 2)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RuntimeError("Another benchmark is using this Chromium build") from error
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def quiet_cpu() -> list[float]:
    def times() -> tuple[int, int]:
        idle, kernel, user = (ctypes.c_ulonglong() for _ in range(3))
        if not ctypes.windll.kernel32.GetSystemTimes(
            ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
        ):
            raise ctypes.WinError()
        return idle.value, kernel.value + user.value

    samples = []
    consecutive = 0
    for _ in range(12):
        before_idle, before_total = times()
        time.sleep(1)
        after_idle, after_total = times()
        busy = 100 * (1 - (after_idle - before_idle) / max(1, after_total - before_total))
        samples.append(busy)
        consecutive = consecutive + 1 if busy <= 10 else 0
        if consecutive == 2:
            return samples
    raise RuntimeError(f"Host did not settle below 10% CPU: {samples}")


def save(path: Path, value: object) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def run_probes(repo: Path, evidence: Path, build: Path, arms: list[str], logs: Path, tag: str,
               images: Path | None = None) -> dict:
    allowed = {"bald", "rad", "rad-large-pages", "lld"}
    if not set(arms) <= allowed:
        raise ValueError("Unknown validation arm")
    probes = repo / "scripts" / "results" / "windows-2026-09-05"
    arguments = "@(" + ",".join(f"'{arm}'" for arm in arms) + ")"
    for script in ("chromium-runtime-system-probe.ps1", "chromium-debug-probe.ps1"):
        path = str(probes / script).replace("'", "''")
        build_path = str(build).replace("'", "''")
        result_path = str(evidence).replace("'", "''")
        command = f"& '{path}' -Arms {arguments} -Build '{build_path}' -Results '{result_path}'"
        if images is not None:
            image_path = str(images).replace("'", "''")
            command += f" -Images '{image_path}'"
        with (logs / f"{tag}-{script}.log").open("wb") as log:
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                            "-Command", command], stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=900)
    validation = {}
    for arm in arms:
        runtime = json.loads(read_text(evidence / f"runtime-{arm}.json"))
        debug = json.loads(read_text(evidence / f"debug-{arm}.json"))
        if runtime["exit_code"] or runtime["timed_out"] or not debug["passed"]:
            raise RuntimeError(f"Native validation failed for {arm}")
        validation[arm] = {"runtime": runtime, "debug": debug}
    return validation


def matches_validation(sample: dict, validation: dict) -> bool:
    runtime, debug = validation["runtime"], validation["debug"]
    dll, pdb, _ = sample["outputs"]
    return (sample["exit_code"] == 0 and runtime["exit_code"] == 0 and not runtime["timed_out"]
            and debug["passed"] and runtime["dll_sha256"].lower() == dll["sha256"]
            and debug["dll_sha256"].lower() == dll["sha256"]
            and debug["pdb_sha256"].lower() == pdb["sha256"])


def retained_path(report: dict, arm: str, output: dict) -> Path:
    archive = report.get("artifact_archive", {})
    if isinstance(archive, dict) and (archive.get("complete") or archive.get("scope") == "all_samples"):
        for item in archive["files"]:
            if (item["arm"] == arm and item["source_path"] == output["path"]
                    and item["sha256"] == output["sha256"]):
                return Path(item["path"])
        raise RuntimeError(f"Completed archive is missing a measured {arm} artifact")
    return Path(output["path"])


def retain_sample_outputs(report: dict, sample: dict, directory: Path) -> None:
    """Keep independent, content-addressed copies before any working output is reused."""
    if "validation" not in sample or not matches_validation(sample, sample["validation"]):
        raise RuntimeError("Only natively validated sample outputs can be retained")
    archive = report.setdefault("artifact_archive", {
        "scope": "all_samples", "complete": False, "files": []})
    if archive.get("scope") != "all_samples" or archive["complete"]:
        raise RuntimeError("Cannot append to a final or legacy archive")
    for output in sample["outputs"]:
        source = Path(output["path"])
        destination = directory / sample["arm"] / output["sha256"] / source.name
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.exists():
            if shutil.disk_usage(directory).free < output["bytes"] + 20 * 1024**3:
                raise RuntimeError("Insufficient archive space; validated working output remains intact")
            temporary = destination.with_name(destination.name + ".partial")
            shutil.copyfile(source, temporary)
            if temporary.stat().st_size != output["bytes"] or sha256(temporary) != output["sha256"]:
                raise RuntimeError("Sample output changed before retention")
            temporary.replace(destination)
        elif destination.stat().st_size != output["bytes"] or sha256(destination) != output["sha256"]:
            raise RuntimeError("Retained sample output has been replaced")
        entry = {"arm": sample["arm"], "source_path": output["path"],
                 "path": str(destination), "bytes": output["bytes"], "sha256": output["sha256"]}
        if entry not in archive["files"]:
            archive["files"].append(entry)


def verify_sample_archive(report: dict) -> None:
    """Audit every sample, hashing shared exact-content copies only once."""
    checked = {}
    for sample in report["samples"]:
        for output in sample["outputs"]:
            path = retained_path(report, sample["arm"], output)
            if path not in checked:
                checked[path] = (path.stat().st_size, sha256(path))
            if checked[path] != (output["bytes"], output["sha256"]):
                raise RuntimeError("Retained sample artifact has been replaced")


def summarize_timings(report: dict) -> None:
    arms = list(report["tools"])
    key = f"chromium:{report['response_sha256']}:{len(report['orders'])}:{','.join(arms)}"
    values = {arm: [s["elapsed_seconds"] for s in report["samples"]
                    if s["arm"] == arm and not s["warmup"]] for arm in arms}
    report["medians_seconds"] = {arm: statistics.median(v) for arm, v in values.items()}
    report["statistics_seconds"] = {
        arm: {"median": statistics.median(v), "mean": statistics.mean(v),
              "min": min(v), "max": max(v), "stdev": statistics.stdev(v)}
        for arm, v in values.items()}
    report["comparisons"] = []
    for arm in arms:
        if arm != "bald":
            point, low, high = bench_stats.paired_ratio(values["bald"], values[arm], key + arm)
            report["comparisons"].append({"numerator": arm, "denominator": "bald",
                                           "paired_ratio": point, "ci95": [low, high]})


def finish_report(repo: Path, evidence: Path, output_json: Path) -> None:
    """Finish housekeeping after all links were measured and validated; never relink."""
    report = json.loads(read_text(output_json))
    expected = [(arm, index + 1, index < 0)
                for index, order in [(-1, list(report["tools"])), *enumerate(report["orders"])]
                for arm in order]
    samples = report["samples"]
    if (len(report["orders"]) < 2 or
            [(s["arm"], s["round"], s["warmup"]) for s in samples] != expected):
        raise RuntimeError("All scheduled measurement rounds must finish before recovery")
    if any("validation" not in s or not matches_validation(s, s["validation"])
           or not math.isfinite(s["elapsed_seconds"]) or s["elapsed_seconds"] <= 0 for s in samples):
        raise RuntimeError("Every original sample must already have matching native validation")
    archive = report.get("artifact_archive", {})
    if archive.get("scope") != "all_samples":
        raise RuntimeError("Recovery requires per-sample artifact retention")
    build = Path(samples[0]["outputs"][0]["path"]).parent
    *_, paths = capture_inputs(build, evidence)
    if inventory(paths) != report["input_inventory_sha256"]:
        raise RuntimeError("Inputs changed before comparison recovery")
    for tool in report["tools"].values():
        if sha256(Path(tool["path"])) != tool["sha256"]:
            raise RuntimeError("Measured linker changed before comparison recovery")
    backup = output_json.with_name("comparison-before-archive-recovery.json")
    recovery = report.setdefault("completion_recovery", {
        "prior_report_sha256": sha256(output_json), "prior_report_path": str(backup),
        "started_utc": datetime.now(UTC).isoformat(), "harness_sha256": sha256(Path(__file__)),
        "method": "All scheduled links and native checks already completed. Finish missing archive copies and audit without rerunning or altering any timing.",
    })
    if not backup.exists():
        shutil.copyfile(output_json, backup)
    if sha256(backup) != recovery["prior_report_sha256"]:
        raise RuntimeError("Recovery backup does not match the original report")
    report["complete"] = False
    archive["complete"] = False
    save(output_json, report)
    for sample in samples:
        if any(not any(item["arm"] == sample["arm"] and item["source_path"] == output["path"]
                       and item["sha256"] == output["sha256"] for item in archive["files"])
               for output in sample["outputs"]):
            retain_sample_outputs(report, sample, Path(report["artifact_directory"]))
            save(output_json, report)
    summarize_timings(report)
    report.setdefault("finished_utc", datetime.now(UTC).isoformat())
    save(output_json, report)
    validate_report(repo, evidence, output_json)
    archive_final_outputs(output_json)
    print("Recovered the completed comparison without rerunning any links", flush=True)


def archive_final_outputs(output_json: Path) -> None:
    """Retain independent final DLL/PDB/import-library copies for every arm.

    Hard links are insufficient: a later diagnostic linker may truncate the
    shared output in place. Copy, hash, and atomically publish each artifact.
    An interrupted archive can resume from copies that already match; it never
    overwrites a different completed artifact or alters the measured outputs.
    """
    report = json.loads(read_text(output_json))
    if not report.get("complete") or not report.get("all_samples_match_validated_dll_pdb"):
        raise RuntimeError("Only a fully validated comparison can be archived")
    if report.get("artifact_archive", {}).get("scope") == "all_samples":
        report["complete"] = False
        report["artifact_archive"]["complete"] = False
        save(output_json, report)
        verify_sample_archive(report)
        report["complete"] = True
        report["artifact_archive"].update(complete=True, archived_utc=datetime.now(UTC).isoformat())
        save(output_json, report)
        return
    arms = list(report["tools"])
    if not set(arms) <= {"bald", "rad", "rad-large-pages", "lld"}:
        raise ValueError("Unknown archive arm")
    archive = {"complete": False, "files": []}
    report["artifact_archive"] = archive
    save(output_json, report)
    for arm in arms:
        sample = next(s for s in reversed(report["samples"]) if s["arm"] == arm)
        if not matches_validation(sample, sample["validation"]):
            raise RuntimeError(f"No matching native validation for {arm} artifacts")
        directory = output_json.parent / "artifacts" / arm
        directory.mkdir(parents=True, exist_ok=True)
        for output in sample["outputs"]:
            source = Path(output["path"])
            destination = directory / source.name
            if not destination.exists():
                temporary = destination.with_name(destination.name + ".partial")
                shutil.copyfile(source, temporary)
                if sha256(temporary) != output["sha256"]:
                    raise RuntimeError(f"Measured {arm} artifact has been replaced before archiving")
                temporary.replace(destination)
            elif sha256(destination) != output["sha256"]:
                raise RuntimeError(f"Archived {arm} artifact does not match the measured output")
            archive["files"].append({"arm": arm, "source_path": output["path"],
                                     "path": str(destination), "bytes": destination.stat().st_size,
                                     "sha256": output["sha256"]})
            save(output_json, report)
    archive["complete"] = True
    archive["archived_utc"] = datetime.now(UTC).isoformat()
    save(output_json, report)
    print(f"Final DLL/PDB/import libraries retained in {output_json.parent / 'artifacts'}", flush=True)


def validate_report(repo: Path, evidence: Path, output_json: Path) -> None:
    report = json.loads(read_text(output_json))
    if report.get("kind") == "iteration":
        raise RuntimeError("An iteration is not a competitive comparison")
    arms, samples = list(report["tools"]), report["samples"]
    if not report.get("finished_utc") or len(samples) != len(arms) * (len(report["orders"]) + 1):
        raise RuntimeError("Measurement rounds have not completed")
    report["complete"] = False
    save(output_json, report)
    if report.get("artifact_archive", {}).get("scope") == "all_samples":
        verify_sample_archive(report)
    final = {arm: next(s for s in reversed(samples) if s["arm"] == arm) for arm in arms}
    for arm, sample in final.items():
        if sample["exit_code"] or not sample["outputs"]:
            raise RuntimeError(f"No successful final output for {arm}")
        for output in sample["outputs"]:
            if sha256(retained_path(report, arm, output)) != output["sha256"]:
                raise RuntimeError(f"Measured {arm} artifact has been replaced")
    missing = [arm for arm in arms if "validation" not in final[arm]]
    validation = run_probes(repo, evidence, Path(samples[-1]["outputs"][0]["path"]).parent,
                            missing, output_json.parent, "final") if missing else {}
    for arm in arms:
        validation[arm] = final[arm].get("validation", validation.get(arm))
        if not matches_validation(final[arm], validation[arm]):
            raise RuntimeError(f"Validation used different {arm} artifacts")
        for sample in (s for s in samples if s["arm"] == arm):
            if matches_validation(sample, validation[arm]):
                sample["validation"] = validation[arm]
            sample["matches_validated_dll_pdb"] = (
                "validation" in sample and matches_validation(sample, sample["validation"]))
    report["validation"] = validation
    report["all_samples_match_validated_dll_pdb"] = all(
        sample["matches_validated_dll_pdb"] for sample in samples
    )
    report["complete"] = report["all_samples_match_validated_dll_pdb"]
    report["validated_utc"] = datetime.now(UTC).isoformat()
    save(output_json, report)
    if not report["all_samples_match_validated_dll_pdb"]:
        raise RuntimeError("Earlier nonidentical outputs were not validated before replacement; timings remain diagnostic")
    print("Native runtime, typed locals, source and stack validation passed for every measured artifact", flush=True)


def capture_inputs(build: Path, evidence: Path):
    command_file = evidence / "chrome-link-command.txt"
    original = read_text(command_file).strip()
    linker, arguments = original.split(None, 1)
    response = build / "chrome.dll.rsp"
    response_text = read_text(response)
    paths = [response, command_file, build / "args.gn"]
    library_dirs = []
    for token in windows_arguments(arguments):
        if token.lower().startswith(("/libpath:", "-libpath:")):
            directory_path = (build / token.split(":", 1)[1]).resolve()
            library_dirs.append(directory_path)
            # Include default libraries and external compiler type-server PDBs.
            paths.extend(directory_path.glob("*.lib"))
            paths.extend(directory_path.glob("*.pdb"))
    for token in windows_arguments(response_text):
        if not token.startswith(("/", "-")):
            if token.startswith("@"):
                raise RuntimeError("Nested response files require an explicit inventory")
            path = (build / token).resolve()
            if not path.is_file() and Path(token).name == token and token.lower().endswith(".lib"):
                path = next((directory / token for directory in library_dirs
                             if (directory / token).is_file()), path)
            paths.append(path)
    return linker, arguments, response, response_text, paths


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(r"C:\src\bald"))
    parser.add_argument("--build", type=Path, default=Path(r"D:\chromium\src\out\BaldPerf"))
    parser.add_argument("--evidence", type=Path,
                        default=Path(r"C:\Users\Administrator\bald-results\chromium-link"))
    parser.add_argument("--rad", type=Path,
                        default=Path(r"C:\bald-tools\radlink-0.9.28-alpha\radlink.exe"))
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--rad-large-pages", action="store_true")
    parser.add_argument("--include-lld", action="store_true")
    parser.add_argument("--artifact-root", type=Path,
                        help="Archive volume/directory; a fresh run-specific subdirectory is created")
    finalize = parser.add_mutually_exclusive_group()
    finalize.add_argument("--validate-report", type=Path,
                        help="Validate retained final outputs and attach hash-matched native checks")
    finalize.add_argument("--archive-report", type=Path,
                        help="Archive or resume archiving final outputs from a completed comparison")
    finalize.add_argument("--finish-report", type=Path,
                        help="Finish an interrupted archive only when every scheduled sample was already measured and validated")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Native Windows is required")
    with exclusive_build(args.build):
        run(args)


def run(args) -> None:
    if args.finish_report:
        finish_report(args.repo, args.evidence, args.finish_report)
        return
    if args.validate_report:
        validate_report(args.repo, args.evidence, args.validate_report)
        archive_final_outputs(args.validate_report)
        return
    if args.archive_report:
        archive_final_outputs(args.archive_report)
        return
    if args.rounds < 2:
        raise ValueError("At least two balanced rounds are required")
    if git(args.repo, "status", "--porcelain"):
        raise RuntimeError("Benchmark requires a clean Windows checkout")
    revision = git(args.repo, "rev-parse", "HEAD")
    large_page_preflight = None
    if args.rad_large_pages:
        # A listed privilege, or even AdjustTokenPrivileges returning true,
        # does not establish that a native large-page allocation succeeds.
        probe = args.repo / "scripts" / "test-large-pages-windows.ps1"
        large_page_preflight = json.loads(subprocess.check_output(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(probe)],
            text=True, timeout=60,
        ))
        if not large_page_preflight.get("allocation_verified"):
            raise RuntimeError("Native large-page allocation was not verified")

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    directory = args.evidence / f"comparison-{stamp}"
    directory.mkdir()
    artifact_directory = ((args.artifact_root / directory.name) if args.artifact_root
                          else directory / "artifacts")
    artifact_directory.mkdir(parents=True, exist_ok=False)
    # A clean checkout does not establish which sources produced an existing
    # target/release binary. Build into a new run-owned directory: transferred
    # source mtimes and another branch's Cargo fingerprints cannot make this
    # experiment silently measure a stale executable.
    candidate_build = directory / "candidate-build"
    build_command = ["cargo", "build", "--locked", "--release", "-p", "bald",
                     "--target-dir", str(candidate_build)]
    print(f"Building candidate {revision} in {candidate_build}", flush=True)
    with (directory / "candidate-build.log").open("wb") as log:
        subprocess.run(build_command, cwd=args.repo, stdout=log, stderr=subprocess.STDOUT,
                       check=True, timeout=1800)
    if git(args.repo, "rev-parse", "HEAD") != revision or git(args.repo, "status", "--porcelain"):
        raise RuntimeError("Candidate checkout changed during the build")
    linker, arguments, response, response_text, paths = capture_inputs(args.build, args.evidence)
    adapted = directory / "rad.rsp"
    adapted.write_text(replace_once(response_text, "/OPT:NOLLDTAILMERGE", ""), encoding="utf-8")
    before = inventory(paths)

    binaries = {"bald": candidate_build / "release" / "bald.exe", "rad": args.rad}
    if args.rad_large_pages:
        binaries["rad-large-pages"] = args.rad
    if args.include_lld:
        binaries["lld"] = (args.build / linker.strip('"')).resolve()
    commands = {}
    outputs = {}
    tools = {}
    for arm, binary in binaries.items():
        output = args.build / f"chrome-{arm}-check.dll"
        outputs[arm] = [output, Path(str(output) + ".pdb"), Path(str(output) + ".lib")]
        command = replace_once(arguments, "/OUT:./chrome.dll", f"/OUT:./{output.name}")
        command = replace_once(command, "/IMPLIB:./chrome.dll.lib", f"/IMPLIB:./{output.name}.lib")
        command = replace_once(command, "/PDB:./chrome.dll.pdb", f"/PDB:./{output.name}.pdb")
        if arm.startswith("rad"):
            command = replace_once(command, "@./chrome.dll.rsp", f"@{adapted}")
            command += " /rad_env_lib:no /rad_time_stamp:1785646800"
            command += " /rad_large_pages" if arm == "rad-large-pages" else " /rad_large_pages:no"
        commands[arm] = subprocess.list2cmdline([str(binary)]) + " " + command
        version_flag = "/rad_version" if arm.startswith("rad") else "--version"
        version = subprocess.run([str(binary), version_flag], capture_output=True, text=True,
                                 errors="replace", check=False, timeout=15)
        tools[arm] = {"path": str(binary), "sha256": sha256(binary),
                      "version": version.stdout.strip() + version.stderr.strip()}

    key = f"chromium:{sha256(response)}:{args.rounds}:{','.join(binaries)}"
    orders = bench_stats.balanced_arm_orders(list(binaries), args.rounds, key)
    report = {
        "started_utc": stamp, "revision": revision, "candidate_build_command": build_command,
        "chromium_revision": git(args.build, "rev-parse", "HEAD"),
        "build_args": read_text(args.build / "args.gn"),
        "cache": "warm; one untimed warmup per arm; untimed runtime/debug checks between links; no cache eviction",
        "input_inventory_count": len(set(paths)), "input_inventory_sha256": before,
        "response_sha256": sha256(response), "rad_response_sha256": sha256(adapted),
        "tools": tools, "commands": commands, "orders": orders,
        "large_page_preflight": large_page_preflight,
        "allocator_environment": {"BALD_LARGE_PAGES": os.environ.get("BALD_LARGE_PAGES")},
        "worker_environment": {"RAYON_NUM_THREADS": os.environ.get("RAYON_NUM_THREADS")},
        "artifact_directory": str(artifact_directory),
        "workload": "native x64 chrome.dll, full PDB, REF+ICF, no LTO, no incremental link",
        "caveats": [
            "RAD 0.9.28-alpha omits requested CFG tables and CET metadata; Bald retains both.",
            "RAD response removes only unsupported /OPT:NOLLDTAILMERGE; environment and timestamp use RAD equivalents.",
            "Each sample includes linker process startup and output writes, excluding output hashing and deletion.",
            "Each output is validated natively before replacement; checks and hashes are outside timed intervals.",
            "Every sample is independently archived before replacement; only hash-identical content is shared within an arm. Archiving is untimed.",
        ],
        "quiet_cpu_samples_percent": [],
        "host": {"processor": os.environ.get("PROCESSOR_IDENTIFIER"),
                 "logical_cpus": os.cpu_count(),
                 "power_plan": subprocess.check_output(["powercfg", "/getactivescheme"], text=True).strip()},
        "samples": [], "comparisons": [], "complete": False,
    }
    output_json = directory / "comparison.json"
    save(output_json, report)
    print(f"REPORT {output_json}", flush=True)
    for round_index, order in [(-1, tuple(binaries)), *enumerate(orders)]:
        if inventory(paths) != before:
            raise RuntimeError("Inputs changed during the experiment")
        for arm in order:
            # The preceding arm's runtime/debug checks also execute Chromium.
            # Wait for the host to settle before every timed link.
            report["quiet_cpu_samples_percent"].append(quiet_cpu())
            if sha256(binaries[arm]) != tools[arm]["sha256"]:
                raise RuntimeError("Linker binary changed during the experiment")
            for path in outputs[arm]:
                path.unlink(missing_ok=True)
            stem = f"warmup-{arm}" if round_index < 0 else f"round-{round_index + 1:02d}-{arm}"
            logfile = directory / f"{stem}.log"
            (directory / f"{stem}.command.txt").write_text(commands[arm] + "\n", encoding="utf-8")
            started = datetime.now(UTC).isoformat()
            with logfile.open("wb") as log:
                start = time.perf_counter_ns()
                process = subprocess.run(commands[arm], cwd=args.build, stdout=log,
                                         stderr=subprocess.STDOUT, timeout=1800, check=False)
                elapsed = (time.perf_counter_ns() - start) / 1e9
            sample = {"arm": arm, "round": round_index + 1, "warmup": round_index < 0,
                      "started_utc": started, "elapsed_seconds": elapsed,
                      "exit_code": process.returncode, "log": str(logfile), "outputs": []}
            report["samples"].append(sample)
            save(output_json, report)
            if process.returncode:
                raise RuntimeError(f"{arm} failed: {logfile}")
            if arm == "rad-large-pages" and "large pages aren't enabled" in read_text(logfile).lower():
                raise RuntimeError("RAD fell back from large pages")
            for path in outputs[arm]:
                sample["outputs"].append({"path": str(path), "bytes": path.stat().st_size,
                                          "sha256": sha256(path)})
            save(output_json, report)
            checks = run_probes(args.repo, args.evidence, args.build, [arm], directory, stem)
            if not matches_validation(sample, checks[arm]):
                raise RuntimeError(f"Validation used different {arm} artifacts")
            sample["validation"] = checks[arm]
            save(output_json, report)
            retain_sample_outputs(report, sample, artifact_directory)
            save(output_json, report)
            print(f"{stem}: {elapsed:.6f} s", flush=True)
        if round_index < 0:
            # Do not rely on deterministic outputs to make retention fit. Each
            # future sample may differ, as RAD's PDB identities routinely do.
            bytes_per_round = sum(output["bytes"] for sample in report["samples"]
                                  for output in sample["outputs"])
            if shutil.disk_usage(artifact_directory).free < args.rounds * bytes_per_round + 20 * 1024**3:
                raise RuntimeError("Insufficient archive space for all measured rounds; warmup evidence remains retained")
    if inventory(paths) != before:
        raise RuntimeError("Inputs changed during the experiment")
    summarize_timings(report)
    report["finished_utc"] = datetime.now(UTC).isoformat()
    save(output_json, report)
    validate_report(args.repo, args.evidence, output_json)
    archive_final_outputs(output_json)
    print(json.dumps({k: report[k] for k in ("medians_seconds", "comparisons")}, indent=2), flush=True)


if __name__ == "__main__":
    main()
