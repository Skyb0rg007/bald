#!/usr/bin/env python3
"""Replay every link of a whole build, as the build runs them.

The other harnesses time one link at a time, cold, with Bald's relink
cache off. A build is hundreds of links, several at once, with the
defaults: Firedancer's `make all` (Clang, -g) runs 497 links, mostly unit
and fuzz tests that share library objects, each linked to `$@.tmp` and
renamed. Per-link fixed costs, contention between concurrent links (one
output directory, one shared digest store) and the default relink cache's
work show here and nowhere else.

* `build` checks out the pinned Firedancer revision and runs `make all`
  with Clang linking through a shim that records every link's arguments
  and directory, then links with the real `ld.mold`.
* `save` copies every build-tree file the recorded links read (about
  1,200 files, 164 MiB) into `OUTPUT/tree`, keeping their relative paths,
  and writes `OUTPUT/links.json`. Absolute inputs (crt files, libc, libgcc
  and what `-l` finds) stay the host's: `links.json` records the hashes of
  those the links name, and `run` names any that changed.
* `run` replays the links in rounds. Each round is a clean build: every
  link writes `OUT.tmp` in a fresh output tree and renames it, J links at
  a time (like `make -jJ`) on the first J CPUs, with each linker's defaults
  (no BALD_* variables; a fresh XDG_CACHE_HOME, as a clean build has no
  digests for its new objects). It times the build until the last link
  returns (`wall`) and until every process the links left, such as Bald's
  forked teardown, has exited (`drain`), and reads the CPU time of the
  round's cgroup. Arms alternate in balanced order. `--edits` then relinks
  three outputs four times each with an edited object, the next step of an
  edit loop. A round's outputs must run: unit tests and `firedancer-dev
  --version`.

Linux only; `run` needs a writable cgroup v2 hierarchy (root).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

import bench_stats

REPOSITORY = "https://github.com/firedancer-io/firedancer"
REVISION = "63597192773461e98a1aef91fcf36f6db828b91a"
MACHINE = "linux_clang_x86_64"
# Outputs whose run proves a round linked correctly; each exits 0 alone.
CHECKS = (
    ("unit-test/test_util_base",), ("unit-test/test_hash",), ("unit-test/test_sha256",),
    ("unit-test/test_tpool",), ("unit-test/test_log",), ("bin/firedancer-dev", "--version"),
)
# The edit loop's outputs: Firedancer's main binary and a mid and a small test.
EDITED = ("bin/firedancer-dev", "unit-test/test_inflation_rewards", "unit-test/test_fd_cert")
EDITS_PER_OUTPUT = 4


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --- build ------------------------------------------------------------------

def build(args: argparse.Namespace) -> None:
    source = args.work_dir / "source"
    if not source.exists():
        source.mkdir(parents=True)
        for command in (["git", "init", "-q"], ["git", "fetch", "-q", "--depth", "1", REPOSITORY, REVISION],
                        ["git", "checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(command, cwd=source, check=True)
    real = shutil.which("ld.mold")
    if real is None or shutil.which("mold") is None:
        raise SystemExit("build: Firedancer links with mold when it is on PATH; install mold")
    records = args.work_dir / "links"
    records.mkdir(exist_ok=True)
    shim = args.work_dir / "ld.mold"
    shim.write_text(
        "#!/bin/sh\n"
        f"{sys.executable} -c 'import json,os,sys; json.dump({{\"argv\": sys.argv[1:], \"cwd\": os.getcwd()}}, "
        f"open(\"{records}/link-%d.json\" % os.getpid(), \"w\"))' \"$@\"\n"
        f"exec {real} \"$@\"\n"
    )
    shim.chmod(0o755)
    # Firedancer links with $(LD), Clang for this machine, and passes it
    # -fuse-ld=mold when mold is on PATH; --ld-path takes precedence.
    subprocess.run(["make", f"-j{os.cpu_count()}", f"MACHINE={MACHINE}", f"CC={args.cc}",
                    f"CXX={args.cxx}", f"LD={args.cc} --ld-path={shim}", "all"], cwd=source, check=True)
    print(f"{len(list(records.glob('link-*.json')))} links recorded in {records}")


# --- save -------------------------------------------------------------------

def link_inputs(argv: list[str], cwd: Path) -> tuple[list[str], list[str]]:
    """The relative and absolute files a link's arguments name (outputs and
    library search directories excluded)."""
    relative, absolute = [], []
    skipped = {argv.index("-o") + 1}
    skipped.update(index + 1 for index, argument in enumerate(argv) if argument == "-dynamic-linker")
    for index, argument in enumerate(argv):
        if index in skipped:
            continue
        value = argument.partition("=")[2] if argument.startswith("--") and "=" in argument else argument
        if value.startswith("-") or not (cwd / value).is_file():
            continue
        (absolute if os.path.isabs(value) else relative).append(value)
        relative.extend(thin_members(cwd, value) if not os.path.isabs(value) else ())
    return relative, absolute


def thin_members(cwd: Path, archive: str) -> list[str]:
    """A thin archive's members, as paths relative to `cwd` (Firedancer's
    libraries are thin archives naming objects beside them)."""
    with (cwd / archive).open("rb") as file:
        if file.read(8) != b"!<thin>\n":
            return []
    # `ar t` names a thin archive's members by the archive's own path.
    names = subprocess.run(["ar", "t", archive], cwd=cwd, check=True, capture_output=True,
                           text=True).stdout.split()
    return [os.path.normpath(name) for name in names]


def save(args: argparse.Namespace) -> None:
    if args.output_dir.exists():
        raise SystemExit(f"{args.output_dir} already exists")
    records = sorted(args.work_dir.glob("links/link-*.json"))
    if not records:
        raise SystemExit(f"save: no links recorded in {args.work_dir}/links; run build first")
    links, files, system = [], set(), {}
    for record in records:
        data = json.loads(record.read_text())
        cwd = Path(data["cwd"])
        relative, absolute = link_inputs(data["argv"], cwd)
        files.update(relative)
        for path in absolute:
            system.setdefault(path, sha256(Path(path)))
        links.append({"argv": data["argv"], "output": build_relative(data["argv"])})
    links.sort(key=lambda link: link["output"])
    if len({link["output"] for link in links}) != len(links):
        raise SystemExit("save: two recorded links write the same output; was the build run twice?")
    source = Path(json.loads(records[0].read_text())["cwd"])
    tree = args.output_dir / "tree"
    for path in sorted(files):
        target = tree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / path, target)
    (args.output_dir / "links.json").write_text(json.dumps({
        "repository": REPOSITORY, "revision": REVISION, "machine": MACHINE,
        "system_inputs": system, "links": links,
    }, indent=1) + "\n")
    size = sum((tree / path).stat().st_size for path in files)
    print(f"saved {len(links)} links and {len(files)} files ({size / 2**20:.0f} MiB) in {args.output_dir}")


def build_relative(argv: list[str]) -> str:
    """The output's path below `build/<machine path>/`, e.g. `unit-test/test_x`."""
    path = Path(argv[argv.index("-o") + 1].removesuffix(".tmp"))
    return f"{path.parent.name}/{path.name}"


# --- run --------------------------------------------------------------------

class Corpus:
    def __init__(self, root: Path):
        self.root = root
        data = json.loads((root / "links.json").read_text())
        self.tree = root / "tree"
        self.links = data["links"]
        self.system = data["system_inputs"]

    def changed_system_inputs(self) -> list[str]:
        return [path for path, digest in self.system.items()
                if not Path(path).is_file() or sha256(Path(path)) != digest]

    def argv(self, link: dict, output: Path, replace: dict[str, str] | None = None) -> list[str]:
        argv = list(link["argv"])
        argv[argv.index("-o") + 1] = str(output)
        if replace:
            argv = [replace.get(argument, argument) for argument in argv]
        return argv


class Cgroup:
    """A cgroup v2 leaf whose CPU time covers every process a round starts,
    including ones that outlive the link that started them. The harness
    joins it while it starts links, so they start inside it."""

    def __init__(self, name: str):
        self.path = Path("/sys/fs/cgroup") / name
        self.path.mkdir()
        self.origin = Path("/sys/fs/cgroup") / Path("/proc/self/cgroup").read_text().strip().partition("::")[2].lstrip("/")
        (self.path / "cgroup.procs").write_text(str(os.getpid()))

    def leave(self) -> None:
        (self.origin / "cgroup.procs").write_text(str(os.getpid()))

    def drain(self) -> None:
        while "populated 1" in (self.path / "cgroup.events").read_text():
            time.sleep(0.002)

    def cpu_seconds(self) -> float:
        stat = dict(line.split() for line in (self.path / "cpu.stat").read_text().splitlines())
        return int(stat["usage_usec"]) / 1e6

    def close(self) -> None:
        self.leave()
        self.drain()
        self.path.rmdir()


def link_once(linker: str, argv: list[str], cwd: Path, env: dict, cpus: str, final: Path) -> None:
    command = ["taskset", "-c", cpus, linker, *argv]
    result = subprocess.run(command, cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        raise SystemExit(f"{linker} failed linking {final}:\n{result.stderr[-2000:]}")
    os.replace(f"{final}.tmp", final)


def linker_env(xdg: Path) -> dict:
    env = {name: value for name, value in os.environ.items() if not name.startswith(("BALD_", "RAYON_"))}
    env["XDG_CACHE_HOME"] = str(xdg)
    return env


def clean_build(corpus: Corpus, linker: str, jobs: int, cpus: str, work: Path, tag: str) -> dict:
    shutil.rmtree(work, ignore_errors=True)
    for link in corpus.links:
        (work / "out" / link["output"]).parent.mkdir(parents=True, exist_ok=True)
    env = linker_env(work / "xdg")
    cgroup = Cgroup(f"bench-build-{os.getpid()}-{tag}")
    try:
        with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
            start = time.perf_counter()
            futures = [pool.submit(link_once, linker,
                                   corpus.argv(link, work / "out" / f"{link['output']}.tmp"),
                                   corpus.tree, env, cpus, work / "out" / link["output"])
                       for link in corpus.links]
            try:
                for future in futures:
                    future.result()
            except BaseException:
                pool.shutdown(cancel_futures=True)
                raise
            wall = time.perf_counter() - start
        cgroup.leave()
        cgroup.drain()
        drain = time.perf_counter() - start
        cpu = cgroup.cpu_seconds()
    finally:
        cgroup.close()
    return {"wall": wall, "drain": drain, "cpu": cpu}


def check_outputs(work: Path) -> None:
    for check in CHECKS:
        binary, *arguments = check
        result = subprocess.run([str(work / "out" / binary), *arguments], stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True, timeout=120)
        if result.returncode != 0:
            raise SystemExit(f"{work / 'out' / binary} exited {result.returncode}:\n{result.stderr[-2000:]}")


def edit_loop(corpus: Corpus, linker: str, cpus: str, work: Path, tag: str) -> dict:
    """Relink each edited output EDITS_PER_OUTPUT times, each time with one
    byte of its first own object's string data changed."""
    by_output = {link["output"]: link for link in corpus.links}
    env = linker_env(work / "xdg")
    times = {}
    for name in EDITED:
        link = by_output[name]
        relative, _ = link_inputs(link["argv"], corpus.tree)
        own = next(path for path in relative if "/obj/" in path and not path.endswith(".a"))
        copy = work / "edited" / Path(own).name
        copy.parent.mkdir(exist_ok=True)
        data = bytearray((corpus.tree / own).read_bytes())
        position = re.search(rb"[a-z]{12,}", bytes(data)).start() + 3
        samples = []
        for edit in range(EDITS_PER_OUTPUT):
            data[position] = ord("a") + edit
            copy.write_bytes(data)
            final = work / "out" / name
            cgroup = Cgroup(f"bench-build-{os.getpid()}-{tag}-edit")
            try:
                start = time.perf_counter()
                link_once(linker, corpus.argv(link, Path(f"{final}.tmp"), {own: str(copy)}),
                          corpus.tree, env, cpus, final)
                samples.append(time.perf_counter() - start)
            finally:
                # The next edit waits for this link's teardown, as an edit loop's
                # next build would find the previous link finished.
                cgroup.close()
        times[name] = samples
    return times


def run(args: argparse.Namespace) -> None:
    corpus = Corpus(args.corpus)
    changed = corpus.changed_system_inputs()
    if changed:
        print(f"warning: {len(changed)} host inputs differ from the save: {', '.join(changed[:5])}",
              file=sys.stderr)
    arms = dict(arm.split("=", 1) for arm in args.linker)
    for name, path in arms.items():
        if not os.access(path, os.X_OK):
            raise SystemExit(f"--linker {name}={path} is not executable")
    names = list(arms)
    cpu_count = os.cpu_count() or 1
    results = {"corpus": str(args.corpus), "revision": REVISION, "linkers": arms,
               "changed_system_inputs": changed, "cells": []}
    for jobs in args.jobs:
        jobs = min(jobs, cpu_count)
        cpus = f"0-{jobs - 1}"
        orders = bench_stats.balanced_arm_orders(names, args.rounds, f"bench-build:{jobs}")
        samples = {name: [] for name in names}
        for round_index, order in enumerate(orders):
            for name in order:
                work = args.work_dir / name
                sample = clean_build(corpus, arms[name], jobs, cpus, work, f"{name}-{jobs}-{round_index}")
                check_outputs(work)
                if args.edits:
                    sample["edits"] = edit_loop(corpus, arms[name], cpus, work, f"{name}-{jobs}-{round_index}")
                    sample["edit_total"] = sum(sum(times) for times in sample["edits"].values())
                samples[name].append(sample)
                shutil.rmtree(work)
            print(f"-j{jobs} round {round_index + 1}/{len(orders)}: " + ", ".join(
                f"{name} {samples[name][-1]['wall']:.2f}s wall {samples[name][-1]['cpu']:.1f}s cpu"
                for name in names), flush=True)
        cell = {"jobs": jobs, "cpus": cpus, "orders": orders, "samples": samples, "summary": {}}
        metrics = ("wall", "drain", "cpu") + (("edit_total",) if args.edits else ())
        for metric in metrics:
            cell["summary"][metric] = {name: statistics.median(s[metric] for s in samples[name]) for name in names}
            base = names[0]
            for name in names[1:]:
                interval = bench_stats.paired_ratio([s[metric] for s in samples[base]],
                                                    [s[metric] for s in samples[name]])
                cell["summary"][metric][f"{name}/{base}"] = {
                    "ratio_ci95": interval, "verdict": bench_stats.verdict(interval)}
        results["cells"].append(cell)
        print_cell(cell, names, metrics)
    if args.json:
        args.json.write_text(json.dumps(results, indent=1) + "\n")


def print_cell(cell: dict, names: list[str], metrics: tuple[str, ...]) -> None:
    print(f"== -j{cell['jobs']} on CPUs {cell['cpus']} ({len(cell['orders'])} rounds) ==")
    for metric in metrics:
        summary = cell["summary"][metric]
        line = "  ".join(f"{name} {summary[name]:.3f}s" for name in names)
        for name in names[1:]:
            point, low, high = summary[f"{name}/{names[0]}"]["ratio_ci95"]
            line += f"  {name}/{names[0]} {point:.3f} [{low:.3f}, {high:.3f}]"
        print(f"  {metric:<10} {line}")


def absolute_path(value: str) -> Path:
    return Path(value).expanduser().absolute()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build", help="build the pinned Firedancer and record its links")
    for option in ("--work-dir", "--cc", "--cxx"):
        build_parser.add_argument(option, type=absolute_path, required=True)
    save_parser = commands.add_parser("save", help="copy the recorded links' inputs into a corpus")
    for option in ("--work-dir", "--output-dir"):
        save_parser.add_argument(option, type=absolute_path, required=True)
    run_parser = commands.add_parser("run", help="replay the corpus's clean build under each linker")
    run_parser.add_argument("--corpus", type=absolute_path, default=Path("/home/user/reference/bench/firedancer"))
    run_parser.add_argument("--linker", action="append", required=True, metavar="NAME=PATH",
                            help="an arm (repeatable); ratios are against the first")
    run_parser.add_argument("--jobs", type=lambda text: [int(j) for j in text.split(",")],
                            default=[1, 8, os.cpu_count() or 1],
                            help="comma-separated concurrent link counts (default: 1,8,all CPUs)")
    run_parser.add_argument("--rounds", type=int, default=6)
    run_parser.add_argument("--edits", action="store_true", help="also time an edit-relink loop per round")
    run_parser.add_argument("--work-dir", type=absolute_path, default=Path("/var/tmp/bench-build"))
    run_parser.add_argument("--json", type=absolute_path)
    args = parser.parse_args()
    {"build": build, "save": save, "run": run}[args.command](args)


if __name__ == "__main__":
    main()
