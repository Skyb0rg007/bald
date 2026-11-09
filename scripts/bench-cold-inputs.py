#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Time links whose inputs are not in the page cache.

    scripts/bench-cold-inputs.py --inputs BENCH_ROOT \\
        --linker bald=target/release/bald --linker mold=/path/to/mold \\
        [--workload clang-debug ...] [--rounds 6] [--json report.json] \\
        [--fail-above 1.05]

Every other harness keeps inputs warm, which hid a 5.5x cold-input
regression for six weeks: per-file MADV_RANDOM turned each uncached fault
into a synchronous 4 KiB read (Clang debug 13.9 s against 2.5 s), while warm
links moved 0-3.5%. This harness evicts one workload's input files with
POSIX_FADV_DONTNEED before every timed link, checks with mincore that they
really left the cache, and times a fresh ext4 output with the cache off in
the linker's default (forking) mode. Nothing outside the workload directory is
evicted; the linker binaries and system libraries stay warm.

BENCH_ROOT is the Mold README corpus: each workload directory holds an `rsp`
response file whose paths are relative to it. An arm whose binary is named
`bald` runs under the driver name the capture was written for (`ld.lld` for
Chrome), as `bench-large-cpp.py` runs it. The first --linker is the
reference A; every other arm is reported as B/A, the paired geometric-mean
ratio with a Student-t 95% interval on log ratios, per workload and as an
equal-workload geometric mean. --fail-above R exits 1 when any arm is
clearly slower than the reference on some workload (interval lower bound
above R), so a candidate can be gated against a control.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import mmap
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import bench_env  # noqa: E402
import bench_exec  # noqa: E402
import bench_stats  # noqa: E402
from large_cpp_corpus import captured_flavor  # noqa: E402

DEFAULT_WORKLOADS = ("clang-debug", "firefox-release", "chrome-release-x86_64")
# Eviction can fail silently, for instance while another process maps the
# files. A cold timing with most of its input still cached is a warm timing.
MAX_RESIDENT_FRACTION = 0.05

_libc = None
if sys.platform.startswith("linux"):
    _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    _libc.mmap.restype = ctypes.c_void_p
    _libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                           ctypes.c_int, ctypes.c_int, ctypes.c_long]
    _libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
PAGE = os.sysconf("SC_PAGE_SIZE")


def input_files(workload: Path) -> list[Path]:
    """Every regular file under the workload directory."""
    files = []
    for directory, _, names in os.walk(workload):
        for name in names:
            path = Path(directory) / name
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files


def evict(files: list[Path]) -> None:
    for path in files:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            continue
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)


def resident(files: list[Path]) -> tuple[int, int]:
    """(resident bytes, total bytes) of the files, by mincore."""
    cached = total = 0
    for path in files:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            continue
        try:
            size = os.fstat(fd).st_size
            if size == 0:
                continue
            total += size
            address = _libc.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
            if address in (None, ctypes.c_void_p(-1).value):
                continue
            pages = (size + PAGE - 1) // PAGE
            vector = ctypes.create_string_buffer(pages)
            _libc.mincore(ctypes.c_void_p(address), size, vector)
            _libc.munmap(ctypes.c_void_p(address), size)
            cached += sum(byte & 1 for byte in vector.raw) * PAGE
        finally:
            os.close(fd)
    return min(cached, total), total


def filesystem(path: Path) -> str:
    return subprocess.check_output(
        ["findmnt", "-n", "-o", "FSTYPE", "-T", str(path)], text=True
    ).strip()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--linker", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--workload", action="append", default=[])
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--output-root", type=Path, default=Path("/tmp"))
    parser.add_argument("--json", type=Path)
    parser.add_argument("--fail-above", type=float)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if len(args.linker) < 2:
        parser.error("give at least two --linker arms")
    arms = {}
    for value in args.linker:
        name, _, path = value.partition("=")
        if not name or not path or name in arms:
            parser.error(f"bad or repeated --linker {value!r}")
        arms[name] = str(Path(path).resolve())
    args.arms = arms
    args.workload = args.workload or list(DEFAULT_WORKLOADS)
    return args


def main() -> int:
    args = parse_args()
    if not sys.platform.startswith("linux"):
        print("cold-inputs: Linux page-cache controls are required", file=sys.stderr)
        return 2
    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    fs = filesystem(output_root)
    if fs != "ext4":
        print(f"cold-inputs: output root is {fs}, not ext4", file=sys.stderr)
        return 2
    environment = bench_env.controlled_environment()
    environment["BALD_CACHE"] = "off"
    names = list(args.arms)
    report = {
        "schema": "bald.cold-inputs.v2",
        "timing_boundary": "bench_exec ready/go before exec; parent-visible completion",
        "sample_isolation": "drain descendants before the next eviction",
        "arms": {name: path for name, path in args.arms.items()},
        "rounds": args.rounds,
        "filesystem": fs,
        "estimand": bench_stats.ESTIMAND,
        "workloads": {},
    }
    failed = False
    rows = {name: [] for name in names[1:]}
    for workload in args.workload:
        cwd = (args.inputs / workload).resolve()
        if not (cwd / "rsp").is_file():
            print(f"cold-inputs: missing {cwd / 'rsp'}", file=sys.stderr)
            return 2
        files = input_files(cwd)
        output = output_root / f"cold-{workload}.out"
        # argv[0] selects Bald's archive and DT_NEEDED policy.
        flavor, _ = captured_flavor(cwd / "rsp")
        commands = dict(args.arms)
        for name, path in args.arms.items():
            if flavor != "ld" and Path(path).name == "bald":
                link_dir = output_root / f"cold-as-{name}"
                link_dir.mkdir(exist_ok=True)
                driver = link_dir / flavor
                if not driver.is_symlink() or driver.resolve() != Path(path):
                    driver.unlink(missing_ok=True)
                    driver.symlink_to(path)
                commands[name] = str(driver)
        times = {name: [] for name in names}
        residency = []

        def link(name: str) -> float:
            output.unlink(missing_ok=True)
            evict(files)
            cached, total = resident(files)
            residency.append(cached / total if total else 0.0)
            if total and cached / total > MAX_RESIDENT_FRACTION:
                raise RuntimeError(
                    f"{workload}: {cached / total:.1%} of inputs still cached after eviction"
                )
            elapsed_ms, code, drained, diagnostic = bench_exec.run(
                [commands[name], "@rsp", "-o", str(output)],
                cwd=cwd, environment=environment, timeout=300,
            )
            if code or not drained or not output.is_file() or output.stat().st_size == 0:
                raise RuntimeError(f"{workload} {name} failed or did not drain:\n{diagnostic}")
            return elapsed_ms / 1000

        for name in names:
            link(name)  # untimed: first touches of each binary and output path
        for order in bench_stats.balanced_arm_orders(names, args.rounds, workload):
            for name in order:
                times[name].append(link(name))
        output.unlink(missing_ok=True)
        entry = {"seconds": times, "max_resident_fraction": max(residency), "ratios": {}}
        line = [f"{workload:24}"] + [
            f"{name} {sorted(times[name])[len(times[name]) // 2]:.3f}s" for name in names
        ]
        for name in names[1:]:
            point, low, high = bench_stats.paired_ratio(
                times[names[0]], times[name], f"cold:{workload}:{name}"
            )
            entry["ratios"][name] = {"b_over_a": point, "ci95": [low, high]}
            rows[name].append((times[names[0]], times[name]))
            line.append(f"{name}/{names[0]} {point:.3f} [{low:.3f}, {high:.3f}]")
            if args.fail_above is not None and low > args.fail_above:
                failed = True
                line.append("SLOWER")
        report["workloads"][workload] = entry
        print("  ".join(line), flush=True)
    report["aggregate"] = {}
    for name, pairs in rows.items():
        point, low, high = bench_stats.aggregate_paired_ratio(pairs, f"cold:aggregate:{name}")
        report["aggregate"][name] = {"b_over_a": point, "ci95": [low, high]}
        print(f"{'geomean':24}  {name}/{names[0]} {point:.3f} [{low:.3f}, {high:.3f}]")
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
