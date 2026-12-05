#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Balanced native-Windows PE/COFF linker comparison.

The harness synthesizes one immutable COFF workload, warms every arm, waits
for the host to settle, and then runs cyclic/reverse order-balanced rounds.
Every sample is a fresh full link and every resulting image is executed. Raw
samples, the schedule, hashes, host details, and paired bootstrap intervals
are written to a durable JSON report.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import bench_stats
from reference_lld import reference_lld


CREATE_NO_WINDOW = 0x08000000
HIGH_PERFORMANCE_GUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
ULTIMATE_PERFORMANCE_GUID = "e9a42b02-d5df-448d-aa00-03f14749eb61"


@dataclass(frozen=True)
class Arm:
    name: str
    executable: Path
    style: str


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--objects", type=int, default=200)
    p.add_argument("--runs", type=int, default=15)
    p.add_argument("--warmups", type=int, default=3)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--main", type=Path)
    p.add_argument("--kernel32", type=Path)
    p.add_argument("--work-root", type=Path)
    p.add_argument("--result-path", type=Path)
    p.add_argument("--debug-info", action="store_true")
    p.add_argument("--rad-large-pages", action="store_true")
    p.add_argument("--allow-busy-host", action="store_true")
    p.add_argument("--bald-only", action="store_true")
    p.add_argument("--skip-rad", action="store_true")
    p.add_argument("--skip-lld", action="store_true")
    p.add_argument(
        "--lld-link",
        type=Path,
        help="lld-link to compare with (default: scripts/reference_lld.py)",
    )
    p.add_argument("--skip-msvc", action="store_true")
    return p


def resolve_file(path: Path, what: str) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_file():
        raise RuntimeError(f"{what} not found at {resolved}")
    return resolved


def resolve_tool(name: str) -> Path:
    found = shutil.which(name)
    if found is None:
        raise RuntimeError(
            f"{name} is unavailable; dot-source scripts\\windows-env.ps1 first"
        )
    return Path(found).resolve()


def lld_link(explicit: Path | None) -> Path:
    """The lld-link arm: the one given, else the reference LLD's (the pinned
    toolchain's rust-lld, scripts/reference_lld.py), never PATH's."""
    if explicit is not None:
        # Not resolved: a link to rust-lld picks its flavor by its own name.
        path = explicit.expanduser().absolute()
        if not path.is_file():
            raise RuntimeError(f"lld-link not found at {path}")
        return path
    return Path(reference_lld("lld-link"))


def find_kernel32(explicit: Path | None) -> Path:
    if explicit is not None:
        return resolve_file(explicit, "kernel32.lib")
    for root in os.environ.get("LIB", "").split(";"):
        candidate = Path(root) / "kernel32.lib"
        if root and candidate.is_file():
            return candidate.resolve()
    raise RuntimeError(
        "Windows SDK kernel32.lib was not found; "
        "dot-source scripts\\windows-env.ps1 first"
    )


def run(
    command: list[str | Path],
    *,
    env: dict[str, str] | None = None,
    timed: bool = False,
    accept_failure: bool = False,
    timeout: float | None = None,
) -> tuple[float | None, str]:
    rendered = [str(value) for value in command]
    start = time.perf_counter_ns()
    completed = subprocess.run(
        rendered,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    if completed.returncode and not accept_failure:
        output = completed.stdout.strip()
        raise RuntimeError(
            f"{' '.join(rendered)} failed with exit {completed.returncode}"
            + (f":\n{output}" if output else "")
        )
    return (elapsed_ms if timed else None), completed.stdout.strip()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def input_digest(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.name.encode())
        digest.update(b"\0")
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def git_text(repo: Path, *arguments: str) -> str | None:
    completed = subprocess.run(
        ["git.exe", "-C", str(repo), *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    return completed.stdout.strip() if completed.returncode == 0 else None


def tool_record(arm: Arm) -> dict[str, Any]:
    version_args = {
        "bald": ["--version"],
        "lld": ["--version"],
        "rad": ["/rad_version"],
        "msvc": ["/?"],
    }[arm.style]
    try:
        _, version = run(
            [arm.executable, *version_args], accept_failure=True, timeout=10
        )
    except (OSError, subprocess.SubprocessError) as error:
        version = f"unavailable: {error}"
    record: dict[str, Any] = {
        "name": arm.name,
        "style": arm.style,
        "path": str(arm.executable),
        "sha256": file_sha256(arm.executable),
        "version": "\n".join(version.splitlines()[:8]),
    }
    metadata_path = Path(f"{arm.executable}.json")
    if metadata_path.is_file():
        try:
            record["artifact_metadata"] = json.loads(
                metadata_path.read_text(encoding="utf-8-sig")
            )
        except (OSError, json.JSONDecodeError) as error:
            record["artifact_metadata_error"] = str(error)
    return record


class FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    def integer(self) -> int:
        return (self.high << 32) | self.low


def system_times() -> tuple[int, int, int]:
    idle = FileTime()
    kernel = FileTime()
    user = FileTime()
    if not ctypes.windll.kernel32.GetSystemTimes(  # type: ignore[attr-defined]
        ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
    ):
        raise ctypes.WinError()
    return idle.integer(), kernel.integer(), user.integer()


def cpu_busy_sample(seconds: float = 1.0) -> float:
    before = system_times()
    time.sleep(seconds)
    after = system_times()
    idle = after[0] - before[0]
    total = (after[1] - before[1]) + (after[2] - before[2])
    return 100.0 * (1.0 - idle / total) if total else 0.0


def wait_for_quiet(allow_busy: bool) -> list[float]:
    samples: list[float] = []
    consecutive = 0
    for _ in range(12):
        busy = cpu_busy_sample()
        samples.append(busy)
        consecutive = consecutive + 1 if busy <= 10.0 else 0
        if consecutive == 2:
            return samples
    message = (
        "host CPU did not remain below 10% background utilization for two "
        f"seconds (samples: {', '.join(f'{x:.1f}%' for x in samples)})"
    )
    if not allow_busy:
        raise RuntimeError(message + "; use -AllowBusyHost only for a diagnostic run")
    print(f"warning: {message}", file=sys.stderr)
    return samples


def host_record() -> dict[str, Any]:
    _, power_plan = run(
        ["powercfg.exe", "/getactivescheme"], accept_failure=True, timeout=10
    )
    processor_name = os.environ.get("PROCESSOR_IDENTIFIER", "")
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as key:
            processor_name = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    except (OSError, ImportError):
        pass
    normalized_plan = power_plan.lower()
    if not any(
        guid in normalized_plan
        for guid in (HIGH_PERFORMANCE_GUID, ULTIMATE_PERFORMANCE_GUID)
    ):
        print(
            f"warning: active power plan is not High/Ultimate Performance: {power_plan}",
            file=sys.stderr,
        )
    cim: dict[str, Any] | None = None
    cim_command = (
        "$p=@(Get-CimInstance Win32_Processor);"
        "$c=Get-CimInstance Win32_ComputerSystem;"
        "$d=$null;$x=$null;"
        "if(Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue){"
        "try{$d=(Get-MpComputerStatus).RealTimeProtectionEnabled;"
        "$w=$env:BALD_DEFENDER_EXCLUSION;"
        "$x=[bool]((Get-MpPreference).ExclusionPath|Where-Object{$_ -eq $w})}catch{}};"
        "[ordered]@{"
        "physical_cores=($p|Measure-Object NumberOfCores -Sum).Sum;"
        "logical_processors=($p|Measure-Object NumberOfLogicalProcessors -Sum).Sum;"
        "max_clock_mhz=($p|Measure-Object MaxClockSpeed -Maximum).Maximum;"
        "memory_bytes=$c.TotalPhysicalMemory;"
        "manufacturer=$c.Manufacturer;model=$c.Model;"
        "hypervisor_present=$c.HypervisorPresent;"
        "defender_real_time=$d;defender_benchmark_excluded=$x"
        "}|ConvertTo-Json -Compress"
    )
    try:
        _, cim_json = run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                cim_command,
            ],
            accept_failure=True,
            timeout=20,
        )
        decoded = json.loads(cim_json)
        if isinstance(decoded, dict):
            cim = decoded
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    azure: dict[str, Any] | None = None
    try:
        request = urllib.request.Request(
            "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
            headers={"Metadata": "true"},
        )
        # Metadata must bypass any corporate proxy configured for normal HTTP.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=2) as response:
            metadata = json.load(response)
        azure = {
            key: metadata.get(key)
            for key in (
                "location",
                "offer",
                "osType",
                "platformFaultDomain",
                "platformUpdateDomain",
                "sku",
                "version",
                "vmSize",
                "zone",
            )
        }
    except (OSError, ValueError):
        pass
    return {
        "platform": platform.platform(),
        "windows_version": platform.win32_ver(),
        "processor": processor_name,
        "logical_processors": os.cpu_count(),
        "power_plan": power_plan,
        "cim": cim,
        "azure": azure,
    }


def compile_workload(
    work: Path, clang: Path, objects: int, debug_info: bool
) -> list[Path]:
    print(f"Generating {objects} cached COFF objects in {work} ...")
    paths: list[Path] = []
    compile_flags: list[str | Path] = [
        clang,
        "--target=x86_64-pc-windows-msvc",
        "-O2",
        "-c",
        "-ffunction-sections",
        "-fdata-sections",
    ]
    if debug_info:
        compile_flags.extend(["-g", "-gcodeview"])
    jobs: list[tuple[Path, Path]] = []
    for index in range(objects):
        source = work / f"step{index}.c"
        obj = work / f"step{index}.obj"
        if index + 1 < objects:
            declaration = f"extern int step{index + 1}(int);"
            tail = f"step{index + 1}(x + local.value)"
        else:
            declaration = ""
            tail = "x + local.value"
        source.write_text(
            f"{declaration}\n"
            f"typedef struct DebugType{index} {{ int value; unsigned char payload[512]; }} "
            f"DebugType{index};\n"
            f"int value{index} = 1;\n"
            f"int step{index}(int x) {{ DebugType{index} local = {{value{index}, {{0}}}}; "
            f"return {tail}; }}\n"
            f"const unsigned char pad{index}[512] = {{ {index & 0xff} }};\n",
            encoding="utf-8",
        )
        paths.append(obj)
        jobs.append((source, obj))

    source = work / "main.c"
    obj = work / "main.obj"
    source.write_text(
        "extern int step0(int);\n"
        "__declspec(dllimport) void __stdcall ExitProcess(unsigned int);\n"
        "void mainCRTStartup(void) { ExitProcess(step0(0) & 0xff); }\n",
        encoding="utf-8",
    )
    paths.append(obj)
    jobs.append((source, obj))

    def compile_one(job: tuple[Path, Path]) -> None:
        source_path, object_path = job
        run([*compile_flags, source_path, "-o", object_path])

    workers = min(os.cpu_count() or 1, 32)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        list(executor.map(compile_one, jobs))
    return paths


def prepare_workload(
    work_root: Path, clang: Path, objects: int, debug_info: bool
) -> tuple[list[Path], dict[str, Any]]:
    compiler_hash = file_sha256(clang)
    mode = "pdb" if debug_info else "nodebug"
    cache_root = work_root / "bald-pe-workloads"
    cache_root.mkdir(parents=True, exist_ok=True)
    cache = cache_root / f"coff-{objects}-{mode}-{compiler_hash[:12]}"
    marker = cache / "workload.json"
    expected = {
        "schema": "bald.pe-benchmark",
        "objects": objects,
        "debug_info": debug_info,
        "compiler": str(clang),
        "compiler_sha256": compiler_hash,
        "target": "x86_64-pc-windows-msvc",
    }
    paths = [cache / f"step{index}.obj" for index in range(objects)]
    paths.append(cache / "main.obj")
    metadata: dict[str, Any] | None = None
    if marker.is_file() and all(path.is_file() for path in paths):
        try:
            decoded = json.loads(marker.read_text(encoding="utf-8"))
            if (
                isinstance(decoded, dict)
                and all(decoded.get(key) == value for key, value in expected.items())
                and decoded.get("objects_sha256") == input_digest(paths)
            ):
                metadata = decoded
        except (OSError, json.JSONDecodeError):
            pass
    if metadata is not None:
        print(f"Reusing cached COFF workload {cache}")
        return paths, metadata

    if cache.exists():
        stale = cache.with_name(
            f"{cache.name}.stale.{datetime.now(UTC).strftime('%Y%m%dT%H%M%S.%fZ')}"
        )
        cache.rename(stale)
        print(f"Moved incomplete workload cache to {stale}", file=sys.stderr)
    cache.mkdir()
    paths = compile_workload(cache, clang, objects, debug_info)
    metadata = {**expected, "objects_sha256": input_digest(paths)}
    marker.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return paths, metadata


def write_response(work: Path, paths: list[Path]) -> Path:
    response = work / "inputs.rsp"

    # Bald intentionally uses POSIX response quoting on every platform. The
    # MSVC-compatible linkers also accept these drive-letter paths.
    response.write_text(
        "".join(f'"{str(path).replace(os.sep, "/")}"\n' for path in paths),
        encoding="utf-8",
    )
    return response


def remove_outputs(executable: Path) -> None:
    targets = [
        executable,
        Path(f"{executable}.bald-cache"),
        Path(f"{executable}.bald-cache.d"),
        *(
            executable.with_suffix(suffix)
            for suffix in (".pdb", ".ilk", ".lib", ".exp", ".rdi")
        ),
    ]
    for target in targets:
        if target.is_dir():
            shutil.rmtree(target)
            continue
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        if target.exists():
            raise RuntimeError(f"could not remove stale output {target}")


def link_command(
    arm: Arm,
    output: Path,
    response: Path,
    debug_info: bool,
    rad_large_pages: bool,
) -> list[str | Path]:
    if arm.style == "bald":
        command: list[str | Path] = [
            arm.executable,
            "--no-fork",
            "--no-gc-sections",
            "--icf=none",
            "-e",
            "mainCRTStartup",
            "-o",
            output,
        ]
        if debug_info:
            command.append(f"--pdb={output.with_suffix('.pdb')}")
        command.append(f"@{response}")
        return command

    command = [
        arm.executable,
        "/entry:mainCRTStartup",
        "/subsystem:console",
        "/nodefaultlib",
        "/manifest:no",
        "/opt:noref",
        "/opt:noicf",
        f"/out:{output}",
    ]
    # RAD warns about these currently unimplemented MSVC switches. Avoid
    # charging warning output to only that arm.
    if arm.style != "rad":
        command[1:1] = ["/nologo", "/incremental:no"]
    if debug_info:
        command.extend(["/debug:full", f"/pdb:{output.with_suffix('.pdb')}"])
    if arm.style == "rad" and rad_large_pages:
        command.append("/rad_large_pages")
    command.append(f"@{response}")
    return command


def measure_link(
    arm: Arm,
    output: Path,
    response: Path,
    env: dict[str, str],
    debug_info: bool,
    rad_large_pages: bool,
) -> float:
    remove_outputs(output)
    elapsed, _ = run(
        link_command(arm, output, response, debug_info, rad_large_pages),
        env=env,
        timed=True,
    )
    if not output.is_file() or output.stat().st_size == 0:
        raise RuntimeError(f"{arm.name} did not leave a nonempty output")
    assert elapsed is not None
    return elapsed


def confirm_image(output: Path, expected: int, env: dict[str, str]) -> None:
    completed = subprocess.run(
        [str(output)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    if completed.returncode != expected:
        raise RuntimeError(
            f"{output} returned {completed.returncode}, expected {expected}"
        )


def comparison_limitations(debug_info: bool) -> list[str]:
    limitations = [
        "Synthetic COFF chain; does not establish performance on Chrome.dll, "
        "UE5 Editor, or Fortnite. GC and ICF are disabled on every arm; "
        "this is not a comparison of optimized application links."
    ]
    if debug_info:
        limitations.append(
            "Cross-linker debug timings are diagnostic only: Bald merges embedded "
            "CodeView types into TPI/IPI and emits module symbols and name/address indexes. "
            "Full-debug application equivalence has not yet been validated. Output "
            "execution alone does not validate debug-information equivalence."
        )
    return limitations


def main() -> int:
    argument_parser = parser()
    args = argument_parser.parse_args()
    if not 2 <= args.objects <= 5000:
        argument_parser.error("--objects must be between 2 and 5000")
    if not 1 <= args.runs <= 1000:
        argument_parser.error("--runs must be between 1 and 1000")
    if not 0 <= args.warmups <= 100:
        argument_parser.error("--warmups must be between 0 and 100")
    if sys.platform != "win32":
        raise RuntimeError("bench-pe.py must run on Windows")

    repo = Path(__file__).resolve().parent.parent
    candidate = resolve_file(args.candidate, "candidate Bald")
    baseline = resolve_file(args.baseline, "baseline Bald") if args.baseline else None
    main_bald = (
        resolve_file(args.main, "origin/main Bald")
        if args.main and not args.bald_only
        else None
    )
    clang = resolve_tool("clang.exe")
    kernel32 = find_kernel32(args.kernel32)

    arms = [Arm("bald-candidate", candidate, "bald")]
    if baseline is not None:
        arms.append(Arm("bald-baseline", baseline, "bald"))
    if args.bald_only:
        if baseline is None:
            raise RuntimeError("--bald-only requires a baseline Bald executable")
    else:
        if main_bald is not None:
            arms.append(Arm("bald-main", main_bald, "bald"))
        if not args.skip_rad:
            arms.append(Arm("rad-link", resolve_tool("radlink.exe"), "rad"))
        if not args.skip_lld:
            arms.append(Arm("lld-link", lld_link(args.lld_link), "lld"))
        if not args.skip_msvc:
            arms.append(Arm("ms-link", resolve_tool("link.exe"), "msvc"))
    if len(arms) < 2:
        raise RuntimeError("at least two benchmark arms are required")

    limitations = comparison_limitations(args.debug_info)
    for limitation in limitations:
        print(f"benchmark scope: {limitation}", file=sys.stderr)

    work_root = (args.work_root or Path(tempfile.gettempdir())).resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    result_root = Path(
        os.environ.get("BALD_BENCH_RESULTS", str(Path.home() / "bald-results"))
    )
    if args.result_path:
        result_path = args.result_path.expanduser().resolve()
    else:
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        mode = "pdb" if args.debug_info else "nodebug"
        result_path = (result_root / f"pe-{mode}-{timestamp}.json").resolve()
    result_path.parent.mkdir(parents=True, exist_ok=True)

    environment = os.environ.copy()
    for name in (
        "BALD_THREADS",
        "RAYON_NUM_THREADS",
        "BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE",
    ):
        environment.pop(name, None)
    environment["BALD_CACHE"] = "0"

    host = host_record()
    tool_records = [tool_record(arm) for arm in arms]
    _, clang_version = run([clang, "--version"], accept_failure=True, timeout=10)
    compiler_record = {
        "path": str(clang),
        "sha256": file_sha256(clang),
        "version": "\n".join(clang_version.splitlines()[:8]),
    }
    cached_paths, workload_metadata = prepare_workload(
        work_root, clang, args.objects, args.debug_info
    )
    input_paths = [*cached_paths, kernel32]
    original_input_digest = input_digest(input_paths)
    with tempfile.TemporaryDirectory(prefix="bald-pe-bench-", dir=work_root) as temp:
        work = Path(temp)
        response = write_response(work, input_paths)
        outputs = {arm.name: work / f"{arm.name}.exe" for arm in arms}
        expected = args.objects & 0xFF

        warmup_orders = bench_stats.balanced_arm_orders(
            [arm.name for arm in arms],
            max(1, args.warmups),
            f"pe-warmup:{args.objects}:{args.debug_info}:{len(arms)}",
        )
        by_name = {arm.name: arm for arm in arms}
        for order in warmup_orders[: args.warmups]:
            for name in order:
                arm = by_name[name]
                measure_link(
                    arm,
                    outputs[name],
                    response,
                    environment,
                    args.debug_info,
                    args.rad_large_pages,
                )
            for arm in arms:
                confirm_image(outputs[arm.name], expected, environment)

        print("Waiting for background CPU activity to settle ...")
        quiet_samples = wait_for_quiet(args.allow_busy_host)
        schedule_key = (
            f"pe:{args.objects}:{args.runs}:{args.debug_info}:"
            + ":".join(arm.name for arm in arms)
            + f":{original_input_digest}"
        )
        orders = bench_stats.balanced_arm_orders(
            [arm.name for arm in arms], args.runs, schedule_key
        )
        samples = {arm.name: [] for arm in arms}
        started = datetime.now(UTC)
        for round_index, order in enumerate(orders, 1):
            for name in order:
                arm = by_name[name]
                elapsed = measure_link(
                    arm,
                    outputs[name],
                    response,
                    environment,
                    args.debug_info,
                    args.rad_large_pages,
                )
                samples[name].append(elapsed)
            for arm in arms:
                confirm_image(outputs[arm.name], expected, environment)
            if round_index == 1 or round_index % 10 == 0 or round_index == args.runs:
                print(f"round {round_index}/{args.runs}")
        finished = datetime.now(UTC)

        if input_digest(input_paths) != original_input_digest:
            raise RuntimeError("benchmark inputs changed during measurement")

        candidate_times = samples["bald-candidate"]
        comparisons: list[dict[str, Any]] = []
        for arm in arms[1:]:
            point, low, high = bench_stats.paired_ratio(
                candidate_times,
                samples[arm.name],
                f"{schedule_key}:{arm.name}/bald-candidate",
            )
            comparisons.append(
                {
                    "reference": arm.name,
                    "candidate": "bald-candidate",
                    "paired_reference_over_candidate": point,
                    "ci95": [low, high],
                    "estimand": bench_stats.ESTIMAND,
                }
            )

        summaries = {
            arm.name: {
                "best_ms": min(samples[arm.name]),
                "median_ms": statistics.median(samples[arm.name]),
                "p90_ms": bench_stats.percentile(sorted(samples[arm.name]), 0.9),
            }
            for arm in arms
        }
        artifacts = {
            arm.name: {
                "image_bytes": outputs[arm.name].stat().st_size,
                "pdb_bytes": (
                    outputs[arm.name].with_suffix(".pdb").stat().st_size
                    if args.debug_info else None
                ),
            }
            for arm in arms
        }
        report = {
            "schema": "bald.pe-benchmark",
            "started_utc": started.isoformat(),
            "finished_utc": finished.isoformat(),
            "workload": {
                "kind": "synthetic-coff-chain",
                "objects": args.objects,
                "debug_info": args.debug_info,
                "input_sha256": original_input_digest,
                "kernel32": str(kernel32),
                "kernel32_sha256": file_sha256(kernel32),
                "cache": workload_metadata,
            },
            "protocol": {
                "runs": args.runs,
                "warmups": args.warmups,
                "fresh_output": True,
                "execute_every_output": True,
                "input_cache": "warm",
                "thread_policy": "native default for every linker",
                "bald_cache": "disabled",
                "gc": "disabled on every arm",
                "icf": "disabled on every arm",
                "allow_busy_host": args.allow_busy_host,
                "rad_large_pages": args.rad_large_pages,
                "order_method": "seeded cyclic and reverse rotations",
                "schedule_key": schedule_key,
                "orders": [list(order) for order in orders],
                "quiet_cpu_samples_percent": quiet_samples,
            },
            "host": host,
            "git": {
                "commit": git_text(repo, "rev-parse", "HEAD"),
                "describe": git_text(repo, "describe", "--always", "--dirty"),
                "branch": git_text(repo, "branch", "--show-current"),
            },
            "tools": tool_records,
            "compiler": compiler_record,
            "samples_ms": samples,
            "summaries": summaries,
            "comparisons": comparisons,
            "artifacts": artifacts,
            "comparison_limitations": limitations,
            "debug_equivalence_validated": False if args.debug_info else None,
        }
        result_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\nwall-clock summaries")
    for arm in arms:
        row = summaries[arm.name]
        print(
            f"{arm.name:16} best {row['best_ms']:10.3f} ms   "
            f"median {row['median_ms']:10.3f} ms   p90 {row['p90_ms']:10.3f} ms"
        )
    print("\npaired reference/candidate ratios (>1 means candidate Bald is faster)")
    for row in comparisons:
        point = row["paired_reference_over_candidate"]
        low, high = row["ci95"]
        print(
            f"{row['reference']:16} {point:9.5f}x "
            f"[{low:9.5f}, {high:9.5f}]   {(point - 1) * 100:+8.3f}%"
        )
    print(f"\nreport: {result_path}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"bench-pe: {error}") from error
