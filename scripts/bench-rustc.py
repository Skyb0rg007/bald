#!/usr/bin/env python3
"""Capture and replay the Linux rustc_driver shared-library link (x86-64 or AArch64)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile

import bench_env
import bench_exec
import bench_manifest
import bench_stats


RUST_VERSION = "1.100.0"
BOOTSTRAP_TOOLCHAIN = "1.99.0"
SOURCE_URL = f"https://static.rust-lang.org/dist/rustc-{RUST_VERSION}-src.tar.xz"
# The CI LLVM build of the source revision Rust 1.100.0 pins
# (0a5579eb649d3634a9c30ac873300cc2944fa070).
LLVM_URL = ("https://ci-artifacts.rust-lang.org/rustc-builds/3ef0c22cdb86ac42dc6b8f0f1ec36857daa6f2a1/"
            "rust-dev-nightly-{host}.tar.xz")
LLVM_SHA256 = {
    "x86_64-unknown-linux-gnu": "6ab6cc900dafb4ed1f180dc612c11273f6be1ebb61f693a541fb07a950fde310",
    "aarch64-unknown-linux-gnu": "72bda7e62536a511aa0e1c5c72f6eddccf3620b6fb8a58edb1446ec59b38fe11",
}


def download(url: str, path: Path, sha256: str | None = None) -> None:
    if not path.exists():
        partial = path.with_name(path.name + ".part")
        subprocess.run(["curl", "-fL", "-o", str(partial), url], check=True)
        partial.rename(path)
    if sha256 is None:
        sha256 = subprocess.run(["curl", "-fsL", url + ".sha256"], check=True, text=True,
                                capture_output=True).stdout.split()[0]
    if bench_manifest.sha256(path) != sha256:
        path.unlink()
        raise SystemExit(f"{path} does not match the SHA-256 {sha256}")


def build(args: argparse.Namespace) -> None:
    """The README's recipe: build Rust 1.100.0's optimized stage 1 compiler with
    the capture shims and leave capture/link-*/link.json in the work directory."""
    work = args.work_dir
    work.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustup", "toolchain", "install", BOOTSTRAP_TOOLCHAIN, RUST_VERSION,
                    "--profile", "minimal"], check=True)

    def which(tool, toolchain):
        return Path(checked("rustup", "which", "--toolchain", toolchain, tool))

    cargo99, rustc99, rustc100 = (which("cargo", BOOTSTRAP_TOOLCHAIN), which("rustc", BOOTSTRAP_TOOLCHAIN),
                                  which("rustc", RUST_VERSION))
    host = next(line.split()[1] for line in checked(rustc100, "-vV").splitlines() if line.startswith("host:"))
    if host not in LLVM_SHA256:
        raise SystemExit(f"no pinned CI LLVM for {host}")
    reference = args.reference or rustc100.parent.parent / "lib" / "rustlib" / host / "bin" / "gcc-ld" / "ld.lld"
    source_archive = work / f"rustc-{RUST_VERSION}-src.tar.xz"
    download(SOURCE_URL, source_archive)
    src = work / f"rustc-{RUST_VERSION}-src"
    if not src.exists():
        subprocess.run(["tar", "xf", source_archive.name], cwd=work, check=True)
    llvm_archive = work / "llvm.tar.xz"
    download(LLVM_URL.format(host=host), llvm_archive, LLVM_SHA256[host])
    llvm = work / "llvm"
    if not (llvm / "bin" / "llvm-config").exists():
        llvm.mkdir(exist_ok=True)
        subprocess.run(["tar", "xf", str(llvm_archive), "-C", str(llvm), "--strip-components=2",
                        "--wildcards", "*/rust-dev/*"], check=True)
    capture_dir = work / "capture"
    if any(capture_dir.glob("link-*/link.json")):
        raise SystemExit(f"{capture_dir} already holds a capture; remove it to rebuild")
    shutil.rmtree(capture_dir, ignore_errors=True)
    capture_cc = prepare(capture_dir, args.cc, reference)
    # Stage 1 is otherwise up to date after an earlier build and never relinks.
    shutil.rmtree(src / "build" / host / "stage1-rustc", ignore_errors=True)
    (src / "bootstrap.toml").write_text(f"""change-id = "ignore"

[build]
cargo = "{cargo99}"
rustc = "{rustc99}"
submodules = false
locked-deps = true
vendor = true
docs = false
compiler-docs = false
extended = false

[llvm]
download-ci-llvm = false
link-shared = true

[rust]
channel = "stable"
download-rustc = false
optimize = true
debug = false
debuginfo-level = 0
incremental = false
lto = "thin-local"
llvm-tools = false
lld = false

[target.{host}]
cc = "{args.cc}"
cxx = "{args.cxx}"
linker = "{capture_cc}"
llvm-config = "{llvm / 'bin' / 'llvm-config'}"
llvm-has-rust-patches = true
""")
    env = dict(os.environ, PATH=f"{rustc99.parent}{os.pathsep}{os.environ['PATH']}",
               LD_LIBRARY_PATH=str(llvm / "lib"))
    for name in ("RUSTUP_TOOLCHAIN", "CARGO_TARGET_DIR", "RUSTFLAGS"):
        env.pop(name, None)
    subprocess.run([sys.executable, "x.py", "build", "--stage", "1", "-j", str(os.cpu_count()), "library"],
                   cwd=src, env=env, check=True)
    links = sorted(capture_dir.glob("link-*/link.json"))
    if len(links) != 1:
        raise SystemExit(f"the build recorded {len(links)} librustc_driver links, expected one")
    print(links[0])


def prepare(work_dir: Path, cc: Path, reference: Path) -> Path:
    bin_dir = work_dir / "bin"
    bin_dir.mkdir(parents=True)
    linker = bin_dir / "ld.lld"
    invoke = shlex.join([
        sys.executable, str(Path(__file__).resolve()), "capture", str(work_dir), str(reference),
    ])
    linker.write_text(f'#!/bin/sh\nexec {invoke} "$@"\n')
    driver = bin_dir / "cc"
    driver.write_text(
        f'#!/bin/sh\nexec {shlex.quote(str(cc))} "$@" '
        f'{shlex.quote(f"--ld-path={linker}")}\n'
    )
    for shim in (linker, driver):
        shim.chmod(0o755)
    return driver


def expand_response_files(args):
    for arg in args:
        if arg.startswith("@"):
            yield from expand_response_files(shlex.split(Path(arg[1:]).read_text()))
        else:
            yield arg


def capture(work_dir: Path, reference: Path, argv: list[str]) -> None:
    args = list(expand_response_files(argv))
    if "-o" in args:
        output_index = args.index("-o") + 1
        output = Path(args[output_index])
        if output.name.startswith("librustc_driver-") and output.suffix == ".so":
            link_dir = Path(tempfile.mkdtemp(prefix="link-", dir=work_dir))
            (link_dir / "inputs").mkdir()
            replay = args.copy()
            captured = {}
            # rustc removes the version script, symbols object and codegen units
            # after linking. Keep explicit inputs alive under the capture directory.
            for index, arg in enumerate(args):
                if index == output_index:
                    continue
                prefix, separator, value = "", "", arg
                if arg.startswith("-"):
                    prefix, separator, value = arg.partition("=")
                path = Path(value if separator else arg)
                if not path.is_file():
                    continue
                original = path.resolve()
                if original not in captured:
                    saved = link_dir / "inputs" / f"{index:04d}-{path.name}"
                    try:
                        os.link(original, saved)
                    except OSError:
                        shutil.copy2(original, saved)
                    captured[original] = saved
                replay[index] = prefix + separator + str(captured[original])
            (link_dir / "link.json").write_text(json.dumps({
                "cwd": os.getcwd(),
                "output_index": output_index,
                "original_argv": args,
                "replay_argv": replay,
                "reference_linker": str(reference),
            }, indent=2) + "\n")
    os.execv(reference, [str(reference), *argv])


def checked(*command, env=None) -> str:
    result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"{shlex.join(map(str, command))} exited {result.returncode}:\n{result.stderr}")
    return result.stdout.strip()


def exported_symbols(path: Path) -> set[str]:
    exports = set()
    for line in checked("readelf", "--dyn-syms", "--wide", path).splitlines():
        fields = line.split()
        if (
            len(fields) >= 8 and fields[0].endswith(":")
            and fields[5] in {"DEFAULT", "PROTECTED"} and fields[6] != "UND"
        ):
            exports.add(fields[7])
    return exports


def verify_driver(
    driver: Path, stage: Path, original: Path, llvm_lib_dir: Path, smoke_linker: str, env: dict,
) -> dict:
    case = driver.parent
    rustc = case / "sysroot" / "bin" / "rustc"
    lib = rustc.parent.parent / "lib"
    rustc.parent.mkdir(parents=True)
    lib.mkdir()
    shutil.copy2(stage / "bin" / "rustc", rustc)
    for dependency in original.parent.iterdir():
        (lib / dependency.name).symlink_to(driver if dependency == original else dependency)
    smoke_env = dict(env, LD_LIBRARY_PATH=os.pathsep.join(map(str, (lib, llvm_lib_dir))))
    if f"{original.name} => {lib / original.name}" not in checked("ldd", rustc, env=smoke_env):
        raise RuntimeError(f"{rustc} did not load the replayed driver {driver}")
    version = checked(rustc, "-vV", env=smoke_env)
    source = case / "smoke.rs"
    source.write_text(
        'fn main() { let mut values = vec![3, 1, 2]; values.sort_unstable(); '
        'assert_eq!(values, [1, 2, 3]); println!("rustc link smoke passed"); }\n'
    )
    program = case / "smoke"
    checked(
        rustc, "--sysroot", stage, "--edition=2024", "-O", "-Clinker=clang",
        f"-Clink-arg=--ld-path={smoke_linker}", source, "-o", program, env=smoke_env,
    )
    smoke = checked(program, env=smoke_env)
    if smoke != "rustc link smoke passed":
        raise RuntimeError(f"{program} produced unexpected output {smoke!r}")
    exports = exported_symbols(driver)
    expected = exported_symbols(original)
    if exports != expected:
        raise RuntimeError(
            f"{driver} has different exports from the bootstrap driver "
            f"(missing {len(expected - exports)}, extra {len(exports - expected)})"
        )
    return {
        "rustc": version,
        "smoke": smoke,
        "driver_bytes": driver.stat().st_size,
        "driver_sha256": bench_manifest.sha256(driver),
        "export_count": len(exports),
    }


def replay(args: argparse.Namespace) -> None:
    record = json.loads(args.capture.read_text())
    cwd = Path(record["cwd"])
    output_index = record["output_index"]
    original = args.stage / "lib" / Path(record["original_argv"][output_index]).name
    smoke_linker = record.get("reference_linker") or shutil.which("ld.lld")
    if smoke_linker is None:
        raise RuntimeError("could not find ld.lld for the compiler smoke test")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix="rustc-link-", dir=args.output_dir))
    linkers = {"bald": args.bald, "mold": args.mold}
    env = bench_env.cold_link_environment()
    timestamp = datetime.now(timezone.utc).isoformat()

    def command(arm, output, threads):
        flags = ["--no-incremental"] if arm == "bald" else []
        if threads is not None:
            flags.append(f"--threads={threads}")
        argv = record["replay_argv"].copy()
        argv[output_index] = str(output)
        return [str(linkers[arm]), *flags, *argv]

    validation = {}
    files = {}
    for arm in linkers:
        case = run_dir / arm
        case.mkdir()
        output = case / original.name
        status, stderr, inputs = bench_manifest.trace_command_inputs(
            command(arm, output, None), cwd=cwd, environment=env,
            trace=case / "inputs.log", excluded=(output,), timeout=180,
        )
        if status:
            raise RuntimeError(f"{arm} preflight exited {status}:\n{stderr}")
        validation[arm] = verify_driver(output, args.stage, original, args.llvm_lib_dir, smoke_linker, env)
        files[arm] = list(map(str, inputs))

    input_files = bench_manifest.file_identities(Path(path) for paths in files.values() for path in paths)
    timed_output = run_dir / "timed.so"

    def sample(arm, threads):
        timing = {}
        wall, status, drained, stderr = bench_exec.run(
            command(arm, timed_output, threads), cwd=cwd, environment=env, timeout=180, timings=timing,
        )
        if status or not drained or not timed_output.is_file():
            raise RuntimeError(f"{arm} exited {status}, process group drained={drained}:\n{stderr}")
        size = timed_output.stat().st_size
        timed_output.unlink()
        if size != validation[arm]["driver_bytes"]:
            raise RuntimeError(f"{arm} produced a different output size during timing")
        return {"wall_ms": wall, "drained_ms": timing["completion_ms"]}

    rows = []
    host_controls_before = bench_manifest.linux_host_controls()
    for threads in (4, None):
        label = "default" if threads is None else str(threads)
        for arm in linkers:
            sample(arm, threads)
        orders = bench_stats.balanced_arm_orders(tuple(linkers), args.rounds, f"rustc-driver-{label}")
        rounds = [{arm: sample(arm, threads) for arm in order} for order in orders]
        summary = {}
        for metric in ("wall_ms", "drained_ms"):
            times = {arm: [pair[arm][metric] for pair in rounds] for arm in linkers}
            summary[metric] = {
                "medians": {arm: statistics.median(values) for arm, values in times.items()},
                "paired_mold_over_bald": bench_stats.paired_ratio(times["bald"], times["mold"]),
            }
        rows.append({"threads": threads, "summary": summary, "orders": orders, "rounds": rounds})
        print(json.dumps({"threads": label, **summary}), flush=True)

    cpu = next(
        (line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
         if line.startswith("model name")),
        platform.machine(),
    )
    report = run_dir / "results.json"
    report.write_text(json.dumps({
        "timestamp_utc": timestamp,
        "capture": str(args.capture),
        "host": {"cpu": cpu, "available_cpus": len(os.sched_getaffinity(0)), "kernel": platform.release()},
        "host_controls_before": host_controls_before,
        "host_controls_after": bench_manifest.linux_host_controls(),
        "filesystem": checked("findmnt", "-n", "-o", "FSTYPE", "-T", run_dir),
        "linkers": {
            arm: {"version": checked(path, "--version"), "sha256": bench_manifest.sha256(path)}
            for arm, path in linkers.items()
        },
        "method": {
            "output": "fresh file per sample",
            "inputs": "warm",
            "bald": "cache and incremental layout disabled",
            "timing": "linker parent exit, with process group drained before the next sample",
            "ratio": bench_stats.ESTIMAND + ", 95% Student-t interval on paired log ratios",
        },
        "validation": validation,
        "input_inventory": files,
        "input_files": input_files,
        "timings": rows,
    }, indent=2) + "\n")
    print(report)


def save(args: argparse.Namespace) -> None:
    """Save the captured link with Wild's WILD_SAVE_BASE as a self-contained
    `run-with` tree for `bench-scorecard.py`, with one function export its
    output check resolves."""
    record = json.loads(args.capture.read_text())
    if args.output_dir.exists():
        raise SystemExit(f"{args.output_dir} already exists")
    argv = record["replay_argv"].copy()
    with tempfile.TemporaryDirectory(dir=args.output_dir.parent) as scratch:
        output = Path(scratch) / "librustc_driver.so"
        argv[record["output_index"]] = str(output)
        env = dict(bench_env.cold_link_environment(), WILD_SAVE_BASE=f"{scratch}/save")
        subprocess.run([str(args.wild), *argv], cwd=record["cwd"], env=env, check=True)
        saves = sorted(Path(scratch, "save").iterdir())
        if len(saves) != 1 or not (saves[0] / "run-with").is_file():
            raise SystemExit(f"{args.wild} saved {len(saves)} links, expected one run-with")
        exports = sorted(
            fields[7] for fields in map(str.split, checked("readelf", "--dyn-syms", "--wide", output).splitlines())
            if len(fields) >= 8 and fields[3] == "FUNC" and fields[4] == "GLOBAL" and fields[6] != "UND"
        )
        if not exports:
            raise SystemExit(f"{output} exports no functions")
        saves[0].rename(args.output_dir)
    (args.output_dir / "export").write_text(exports[0] + "\n")
    print(args.output_dir / "run-with")


def absolute_path(value: str) -> Path:
    return Path(value).expanduser().absolute()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("build", help="build Rust's stage 1 compiler and capture its driver link")
    make.add_argument("--work-dir", type=absolute_path, required=True)
    make.add_argument("--cc", type=absolute_path, default=shutil.which("clang"))
    make.add_argument("--cxx", type=absolute_path, default=shutil.which("clang++"))
    make.add_argument("--reference", type=absolute_path,
                      help="linker the shim runs (default: Rust 1.100.0's gcc-ld/ld.lld)")
    setup = commands.add_parser("prepare", help="create Rust bootstrap linker shims")
    for option in ("--work-dir", "--cc", "--reference"):
        setup.add_argument(option, type=absolute_path, required=True)
    run = commands.add_parser("replay", help="validate and time a captured link")
    for option in ("--capture", "--stage", "--llvm-lib-dir", "--bald", "--mold", "--output-dir"):
        run.add_argument(option, type=absolute_path, required=True)
    run.add_argument("--rounds", type=int, default=20, help="even paired round count (default: 20)")
    keep = commands.add_parser("save", help="save the captured link as a bench-scorecard.py workload")
    for option in ("--capture", "--wild", "--output-dir"):
        keep.add_argument(option, type=absolute_path, required=True)

    # The generated ld.lld shim forwards the original linker options verbatim.
    if sys.argv[1:2] == ["capture"]:
        capture(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4:])
        return
    args = parser.parse_args()
    if args.command == "build":
        if args.cc is None or args.cxx is None:
            make.error("--cc and --cxx are required without clang and clang++ on PATH")
        build(args)
    elif args.command == "prepare":
        print(prepare(args.work_dir, args.cc, args.reference))
    elif args.command == "save":
        save(args)
    else:
        if args.rounds < 2 or args.rounds % 2:
            run.error("--rounds must be an even number of at least two")
        replay(args)


if __name__ == "__main__":
    main()
