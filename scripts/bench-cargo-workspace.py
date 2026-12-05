#!/usr/bin/env python3
"""Benchmark real Cargo clean builds and edited relinks on Linux with Clang.

Example: scripts/bench-cargo-workspace.py target/release/bald --jobs 4
Uses a temporary dependency-free workspace and a fresh linker cache per run.
Times start at Cargo launch. last_link_s ends when the final linker driver
returns; drain_s and cpu_s include Cargo, rustc and detached linker helpers.
Runs every produced executable outside the measurement to detect stale edits.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time


def write(root, name, contents):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents)


def shared(root, revision):
    write(root, "shared/src/lib.rs", f"#[inline(never)] pub fn value() -> u32 {{ {revision} }}")


def target(root, index, revision):
    write(root, f"suite/tests/target{index}.rs",
          f'fn main() {{ println!("{{}}", shared::value() + {index + revision}); }}')


def fixture(root, count, linker_threads=None):
    write(root, "Cargo.toml", '[workspace]\nmembers=["suite","shared"]\nresolver="2"\n')
    package = '[package]\nname="{}"\nversion="0.1.0"\nedition="2021"\n'
    write(root, "shared/Cargo.toml", package.format("shared"))
    shared(root, 0)
    manifest = package.format("suite") + '[dependencies]\nshared={path="../shared"}\n'
    for i in range(count):
        target(root, i, 0)
        manifest += f'[[test]]\nname="target{i}"\nharness=false\n'
    write(root, "suite/Cargo.toml", manifest)
    # Timestamp only successful driver calls. Separate files avoid a shared log lock.
    thread_flag = f" -Wl,--threads={linker_threads}" if linker_threads is not None else ""
    write(root, "driver", f"""#!/bin/sh
clang --ld-path="$BENCH_LINKER"{thread_flag} "$@" || exit $?
date +%s%N > "$BENCH_STAMPS/$$"
""")
    (root / "driver").chmod(0o755)


def cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def drain_children():
    # PR_SET_CHILD_SUBREAPER makes orphaned teardown processes waitable here.
    while True:
        try:
            _, status = os.wait()
        except ChildProcessError:
            break
        if status:
            raise RuntimeError(f"background process failed: wait status {status}")


def measure(root, env, jobs, case, count, expected_links, common, local):
    stamps = root / case
    stamps.mkdir()
    before = cpu()
    start = time.time_ns()
    result = subprocess.run(
        ["cargo", "test", "--offline", "--no-run", "--tests", "-p", "suite",
         "-j", str(jobs), "--message-format=json-render-diagnostics"],
        cwd=root, env=dict(env, BENCH_STAMPS=str(stamps)), check=True,
        stdout=subprocess.PIPE, text=True)
    drain_children()
    end = time.time_ns()
    used = cpu() - before
    times = [int(path.read_text()) for path in stamps.iterdir()]
    if len(times) != expected_links:
        raise RuntimeError(f"{case}: expected {expected_links} links, saw {len(times)}")
    checked = set()
    for line in result.stdout.splitlines():
        record = json.loads(line)
        if record.get("reason") == "compiler-artifact" and record.get("executable"):
            name = record["target"]["name"]
            index = int(name.removeprefix("target"))
            expected = common + index + (local if index == 0 else 0)
            value = subprocess.check_output([record["executable"]], text=True).strip()
            if value != str(expected):
                raise RuntimeError(f"{case}: {name} printed {value}, expected {expected}")
            checked.add(index)
    if checked != set(range(count)):
        raise RuntimeError(f"{case}: incomplete executable set {checked}")
    print(f"{jobs}\t{case}\t{len(times)}\t{(max(times)-start)/1e9:.4f}\t"
          f"{(end-start)/1e9:.4f}\t{used:.4f}", flush=True)


def output_checks(root, env):
    for mode in ("rename", "strip", "delete"):
        directory = root / mode
        directory.mkdir()
        final = directory / "app"
        output = directory / "app.tmp" if mode == "rename" else final
        for revision in range(4):
            write(directory, "main.c", f"int main(void) {{ return {revision}; }}")
            subprocess.run(["clang", "-c", "main.c", "-o", "main.o"], cwd=directory, check=True)
            if mode == "delete":
                output.unlink(missing_ok=True)
            subprocess.run(["clang", "--ld-path=" + env["BENCH_LINKER"], "main.o",
                            "-o", output], cwd=directory, env=env, check=True)
            if mode == "rename":
                output.replace(final)
            elif mode == "strip":
                subprocess.run(["strip", final], check=True)
            if subprocess.run([final]).returncode != revision:
                raise RuntimeError(f"{mode}: stale executable at revision {revision}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("linker", type=Path)
    parser.add_argument("--targets", type=int, default=16)
    parser.add_argument("--linker-threads", type=int, help="pass --threads=N to the measured linker")
    cpus = sorted(os.sched_getaffinity(0))
    parser.add_argument("--jobs", type=int, default=min(8, len(cpus)))
    args = parser.parse_args()
    if args.targets < 2 or not 1 <= args.jobs <= len(cpus):
        parser.error("need at least two targets and a job count within the CPU affinity")
    if args.linker_threads is not None and args.linker_threads < 1:
        parser.error("--linker-threads must be positive")
    linker = str(args.linker.resolve(strict=True))
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
        raise OSError("could not become child subreaper")
    print("jobs\tcase\tlinks\tlast_link_s\tdrain_s\tcpu_s", flush=True)
    for jobs in dict.fromkeys([1, args.jobs]):
        os.sched_setaffinity(0, cpus[:jobs])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            env = {k: v for k, v in os.environ.items() if not k.startswith("BALD_")}
            env.update(BENCH_LINKER=linker, XDG_CACHE_HOME=str(root / "cache"),
                       CARGO_TARGET_DIR=str(root / "target"),
                       CARGO_ENCODED_RUSTFLAGS="-Clinker=" + str(root / "driver"))
            fixture(root, args.targets, args.linker_threads)
            for case, common, local in [("clean", 0, 0), ("local1", 0, 1), ("local2", 0, 2),
                                        ("shared1", 1, 2), ("shared2", 2, 2)]:
                if case.startswith("local"):
                    target(root, 0, local)
                elif common:
                    shared(root, common)
                links = 1 if case.startswith("local") else args.targets
                measure(root, env, jobs, case, args.targets, links, common, local)
            if jobs == args.jobs:
                output_checks(root, env)
                drain_children()


if __name__ == "__main__":
    main()
