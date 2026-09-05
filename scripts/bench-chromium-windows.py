#!/usr/bin/env python3
"""Replay the pinned native chrome.dll link with balanced, retained samples.

Run in an initialized Windows developer environment. This harness preserves
Chromium's original DLL/PDB, uses fresh per-arm output files, warms every arm,
and records output hashes after timing. It never changes host privileges or
flushes caches. Runtime/debug validation is recorded separately against hashes;
timings alone do not establish equivalent output functionality.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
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


def validate_report(repo: Path, evidence: Path, output_json: Path) -> None:
    report = json.loads(read_text(output_json))
    arms = list(report["tools"])
    allowed = {"bald", "rad", "rad-large-pages", "lld"}
    if not set(arms) <= allowed:
        raise ValueError("Unknown validation arm")
    samples = report["samples"]
    report["complete"] = False
    save(output_json, report)
    # Check the measured artifacts before launching either validation tool.
    for arm in arms:
        final = next(s for s in reversed(samples) if s["arm"] == arm)
        if final["exit_code"] or not final["outputs"]:
            raise RuntimeError(f"No successful final output for {arm}")
        for output in final["outputs"]:
            if sha256(Path(output["path"])) != output["sha256"]:
                raise RuntimeError(f"Measured {arm} artifact has been replaced")
    probes = repo / "scripts" / "results" / "windows-2026-09-05"
    arguments = "@(" + ",".join(f"'{arm}'" for arm in arms) + ")"
    for script in ("chromium-runtime-system-probe.ps1", "chromium-debug-probe.ps1"):
        path = str(probes / script).replace("'", "''")
        build = str(Path(report["samples"][-1]["outputs"][0]["path"]).parent).replace("'", "''")
        result_path = str(evidence).replace("'", "''")
        command = f"& '{path}' -Arms {arguments} -Build '{build}' -Results '{result_path}'"
        with (output_json.parent / f"{script}.log").open("wb") as log:
            subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                            "-Command", command], stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=900)
    validation = {}
    for arm in arms:
        runtime = json.loads(read_text(evidence / f"runtime-{arm}.json"))
        debug = json.loads(read_text(evidence / f"debug-{arm}.json"))
        if runtime["exit_code"] or runtime["timed_out"] or not debug["passed"]:
            raise RuntimeError(f"Native validation failed for {arm}")
        final = next(s for s in reversed(samples) if s["arm"] == arm)
        dll, pdb, _ = final["outputs"]
        if (runtime["dll_sha256"].lower() != dll["sha256"]
                or debug["dll_sha256"].lower() != dll["sha256"]
                or debug["pdb_sha256"].lower() != pdb["sha256"]):
            raise RuntimeError(f"Validation used different {arm} artifacts")
        for sample in (s for s in samples if s["arm"] == arm):
            sample["matches_validated_dll_pdb"] = (
                [o["sha256"] for o in sample["outputs"][:2]]
                == [dll["sha256"], pdb["sha256"]]
            )
        validation[arm] = {"runtime": runtime, "debug": debug}
    report["validation"] = validation
    report["all_samples_match_validated_dll_pdb"] = all(
        sample["matches_validated_dll_pdb"] for sample in samples
    )
    report["complete"] = report["all_samples_match_validated_dll_pdb"]
    report["validated_utc"] = datetime.now(UTC).isoformat()
    save(output_json, report)
    if not report["all_samples_match_validated_dll_pdb"]:
        raise RuntimeError("Nonidentical sample outputs require additional validation; see report")
    print("Native runtime, typed locals, source and stack validation passed for every measured artifact", flush=True)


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
    parser.add_argument("--validate-report", type=Path,
                        help="Validate retained final outputs and attach hash-matched native checks")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Native Windows is required")
    if args.validate_report:
        validate_report(args.repo, args.evidence, args.validate_report)
        return
    if args.rounds < 2:
        parser.error("At least two balanced rounds are required")
    if git(args.repo, "status", "--porcelain"):
        raise RuntimeError("Benchmark requires a clean Windows checkout")

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    directory = args.evidence / f"comparison-{stamp}"
    directory.mkdir()
    command_file = args.evidence / "chrome-link-command.txt"
    original = read_text(command_file).strip()
    linker, arguments = original.split(None, 1)
    response = args.build / "chrome.dll.rsp"
    response_text = read_text(response)
    adapted = directory / "rad.rsp"
    adapted.write_text(replace_once(response_text, "/OPT:NOLLDTAILMERGE", ""),
                       encoding="utf-8")
    paths = [response, command_file, args.build / "args.gn"]
    library_dirs = []
    for token in windows_arguments(arguments):
        if token.lower().startswith(("/libpath:", "-libpath:")):
            directory_path = (args.build / token.split(":", 1)[1]).resolve()
            library_dirs.append(directory_path)
            # Include default libraries and external compiler type-server PDBs.
            paths.extend(directory_path.glob("*.lib"))
            paths.extend(directory_path.glob("*.pdb"))
    for token in windows_arguments(response_text):
        if not token.startswith(("/", "-")):
            if token.startswith("@"):
                raise RuntimeError("Nested response files require an explicit inventory")
            path = (args.build / token).resolve()
            if not path.is_file() and Path(token).name == token and token.lower().endswith(".lib"):
                path = next((directory / token for directory in library_dirs
                             if (directory / token).is_file()), path)
            paths.append(path)
    before = inventory(paths)

    binaries = {"bald": args.repo / "target" / "release" / "bald.exe", "rad": args.rad}
    if args.rad_large_pages:
        privileges = subprocess.check_output(["whoami", "/priv"], text=True)
        if "SeLockMemoryPrivilege" not in privileges:
            raise RuntimeError("RAD large pages unavailable in this login; no fallback is allowed")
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
        "started_utc": stamp, "revision": git(args.repo, "rev-parse", "HEAD"),
        "chromium_revision": git(args.build, "rev-parse", "HEAD"),
        "build_args": read_text(args.build / "args.gn"),
        "cache": "warm; one untimed warmup per arm; no cache eviction",
        "input_inventory_count": len(set(paths)), "input_inventory_sha256": before,
        "response_sha256": sha256(response), "rad_response_sha256": sha256(adapted),
        "tools": tools, "commands": commands, "orders": orders,
        "workload": "native x64 chrome.dll, full PDB, REF+ICF, no LTO, no incremental link",
        "caveats": [
            "RAD 0.9.28-alpha omits requested CFG tables and CET metadata; Bald retains both.",
            "RAD response removes only unsupported /OPT:NOLLDTAILMERGE; environment and timestamp use RAD equivalents.",
            "Each sample includes linker process startup and output writes, excluding output hashing and deletion.",
        "Final outputs are validated natively and hashes are matched against every measured sample.",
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
        report["quiet_cpu_samples_percent"].append(quiet_cpu())
        if inventory(paths) != before:
            raise RuntimeError("Inputs changed during the experiment")
        for arm in order:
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
            print(f"{stem}: {elapsed:.6f} s", flush=True)
    if inventory(paths) != before:
        raise RuntimeError("Inputs changed during the experiment")
    values = {arm: [s["elapsed_seconds"] for s in report["samples"]
                    if s["arm"] == arm and not s["warmup"]] for arm in binaries}
    report["medians_seconds"] = {arm: statistics.median(v) for arm, v in values.items()}
    for arm in binaries:
        if arm == "bald":
            continue
        point, low, high = bench_stats.paired_ratio(values["bald"], values[arm], key + arm)
        report["comparisons"].append({"numerator": arm, "denominator": "bald",
                                       "paired_ratio": point, "ci95": [low, high]})
    report["finished_utc"] = datetime.now(UTC).isoformat()
    save(output_json, report)
    validate_report(args.repo, args.evidence, output_json)
    print(json.dumps({k: report[k] for k in ("medians_seconds", "comparisons")}, indent=2), flush=True)


if __name__ == "__main__":
    main()
