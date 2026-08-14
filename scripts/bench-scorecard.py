#!/usr/bin/env python3
"""Canonical Bald-versus-Wild performance scorecard.

There are deliberately no workload, run-count, linker, or thread-count
switches. A competitive result is only comparable when every invocation runs
the same matrix:

* trained set: the six workloads used by Bald's PGO profile;
* held-out set: C++ release/function-sections, Rust release, a shared library,
  and 1/25/100-percent archive extraction;
* matched scaling: 1, 4, and all available CPUs on the representative large
  workloads;
* edited relink: Bald's one-object incremental patch versus Wild's full relink.

Each sample gets a unique output and BALD_CACHE=0, so no full-link row can turn
into a null relink. Linkers are alternated every round. Every output is run (or
loaded and called for the DSO), and forked descendants are charged through a
fresh cgroup for total CPU; aggregate RSS is sampled from that cgroup's live
processes. Inputs are intentionally
warm in the kernel page cache: this measures the linker, not storage latency.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import glob
import hashlib
import json
import math
import os
import platform
import random
import select
import shlex
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env
import bench_rwargs as rwargs

ROOT = Path(__file__).resolve().parent.parent
REF = Path("/home/user/reference")
BENCH = REF / "bench"
MOLD_BUILD = REF / "mold" / "build"
WILD_REPO = REF / "wild"
BALD = ROOT / "target" / "release" / "bald"
WILD_PGO_ROOT = Path(os.environ.get(
    "BALD_WILD_PGO_ROOT", str(WILD_REPO / "target-bald-pgo")))
WILD = WILD_PGO_ROOT / "use" / "release" / "wild"
WILD_PGO_PROFILE = WILD_PGO_ROOT / "wild.profdata"
WILD_PGO_STAMP = WILD_PGO_ROOT / "use.profile-sha256"
WILD_PGO_TRAINING_STAMP = WILD_PGO_ROOT / "training-input.sha256"
W10_RSP = Path(os.environ.get("BALD_W10_RSP", str(BENCH / "rgd" / "link.rsp")))
with (WILD_REPO / "Cargo.toml").open("rb") as f:
    WILD_TOOLCHAIN = tomllib.load(f)["workspace"]["package"]["rust-version"]
PGO_STAMP = ROOT / "target" / "release" / "bald.pgo-stamp"
PGO_PROFILE = ROOT / "pgo" / "bald.profdata"
OUTD = Path("/dev/shm/bald-scorecard")
RESULT_JSON = Path("/tmp/bald-scorecard.json")
DEFAULT_ROUNDS = 15
SCALING_ROUNDS = 9
BOOTSTRAPS = 4000
LINKERS = ("bald", "wild")
LINKER_ENV_PREFIXES = bench_env.SCRUB_PREFIXES
LINKER_ENV_EXACT = bench_env.SCRUB_EXACT


@dataclasses.dataclass(frozen=True)
class Workload:
    name: str
    population: str
    cwd: Path
    args: tuple[str, ...]
    verify: tuple[str, int | None]
    needs_entry: bool = False
    run_with: Path | None = None


@dataclasses.dataclass
class Sample:
    wall_ms: float
    cpu_ms: float
    user_ms: float
    sys_ms: float
    peak_mib: float
    output_mib: float


def objects(directory: Path, pattern: str) -> tuple[str, ...]:
    return tuple(sorted(glob.glob(str(directory / pattern))))


def expected(path: Path) -> int:
    return int(path.read_text().strip())


def workload_matrix() -> list[Workload]:
    musl = Path("/usr/lib/x86_64-linux-musl")
    w1 = objects(BENCH / "w1", "s*.o") + (str(BENCH / "w1" / "main.o"),)
    w5 = (str(BENCH / "cpp-dbg" / "start.cpp.o"),) + objects(BENCH / "cpp-dbg", "tu*.cpp.o")
    w7 = ((str(BENCH / "fs" / "start.cpp.o"),)
          + objects(BENCH / "fs", "tu*.cpp.o") + ("--gc-sections",))
    cxxr = ((str(BENCH / "cpp-rel" / "start.cpp.o"),)
            + objects(BENCH / "cpp-rel", "tu*.cpp.o"))
    dso = ((str(BENCH / "dso-rel" / "score.o"),)
           + objects(BENCH / "dso-rel", "unit*.o")
           + ("-shared", "-soname", "libscore.so", "--gc-sections", "-z", "now"))
    archive = BENCH / "archive-density"
    return [
        Workload("musl", "trained", BENCH,
                 (str(musl / "crt1.o"), str(BENCH / "musl" / "main.o"), str(musl / "libc.a")),
                 ("exit", 42)),
        Workload("w1", "trained", BENCH / "w1", w1, ("exit", 17), True),
        Workload("w5", "trained", BENCH / "cpp-dbg", w5, ("exit", 26), True),
        Workload("w6-nogc", "trained", MOLD_BUILD,
                 (f"@{BENCH / 'mold-link.rsp'}",), ("version", None)),
        Workload("w8-gc", "trained", MOLD_BUILD,
                 (f"@{BENCH / 'mold-fs-link.rsp'}",), ("version", None)),
        Workload("w10-rust-dbg", "trained", BENCH,
                 (f"@{W10_RSP}",), ("version", None)),
        Workload("w7-fsections", "held-out", BENCH / "fs", w7, ("exit", 26), True),
        Workload("cxx-release", "held-out", BENCH / "cpp-rel", cxxr, ("exit", 26), True),
        Workload("rust-release", "held-out", BENCH,
                 (), ("version", None), run_with=BENCH / "rg" / "run-with"),
        Workload("shared-dso", "held-out", BENCH / "dso-rel", dso,
                 ("dso", expected(BENCH / "dso-rel" / "score.expected"))),
        Workload("archive-01", "held-out", archive,
                 (str(archive / "main01.o"), str(archive / "libmembers.a")),
                 ("exit", expected(archive / "main01.expected")), True),
        Workload("archive-25", "held-out", archive,
                 (str(archive / "main25.o"), str(archive / "libmembers.a")),
                 ("exit", expected(archive / "main25.expected")), True),
        Workload("archive-100", "held-out", archive,
                 (str(archive / "main100.o"), str(archive / "libmembers.a")),
                 ("exit", expected(archive / "main100.expected")), True),
    ]


def run_checked(argv: list[str], *, cwd: Path = ROOT,
                env: dict[str, str] | None = None) -> None:
    subprocess.run(argv, cwd=cwd, env=env, check=True)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def prepare() -> None:
    print("== preparing canonical corpus and PGO artifacts ==", flush=True)
    env = build_env()
    run_checked([str(ROOT / "scripts" / "bench-setup.sh")], env=env)
    for workload in workload_matrix():
        if workload.run_with is None:
            continue
        if not workload.run_with.is_file():
            raise SystemExit(
                f"scorecard: missing held-out capture {workload.run_with}; "
                "capture it with scripts/bench-real.sh before building Wild PGO"
            )
        try:
            rwargs.load(str(workload.run_with))
        except (OSError, ValueError) as error:
            raise SystemExit(
                f"scorecard: unusable held-out capture {workload.run_with}: {error}"
            ) from error
    wild_env = dict(env)
    wild_env.update({
        "BALD_WILD_REPO": str(WILD_REPO),
        "BALD_WILD_PGO_ROOT": str(WILD_PGO_ROOT),
        "BALD_BENCH_ROOT": str(BENCH),
        "BALD_MOLD_BUILD": str(MOLD_BUILD),
        "BALD_W10_RSP": str(W10_RSP),
    })
    run_checked([str(ROOT / "scripts" / "build-wild-pgo.sh")], env=wild_env)
    if not BALD.is_file() or not PGO_PROFILE.is_file() or not PGO_STAMP.is_file():
        raise SystemExit("scorecard: shipping PGO Bald build, profile, or stamp is missing")
    if PGO_STAMP.read_text().strip() != sha256(PGO_PROFILE):
        raise SystemExit("scorecard: Bald PGO stamp does not match the profile content; "
                         "run scripts/build-pgo.sh")
    if BALD.stat().st_mtime_ns > PGO_STAMP.stat().st_mtime_ns:
        raise SystemExit("scorecard: Bald binary is newer than its PGO stamp")
    if (not WILD.is_file() or not WILD_PGO_PROFILE.is_file()
            or not WILD_PGO_STAMP.is_file() or not WILD_PGO_TRAINING_STAMP.is_file()):
        raise SystemExit(
            "scorecard: Wild PGO binary, profile, or training stamp is missing after build"
        )
    if WILD_PGO_STAMP.read_text().strip() != sha256(WILD_PGO_PROFILE):
        raise SystemExit("scorecard: Wild PGO stamp does not match the profile content")
    if WILD.stat().st_mtime_ns > WILD_PGO_STAMP.stat().st_mtime_ns:
        raise SystemExit("scorecard: Wild binary is newer than its PGO stamp")

_FILE_DIGESTS: dict[Path, str] = {}


def input_fingerprint(wl: Workload) -> str:
    """Hash argv plus every directly named input, recursively through rsp files.

    Absolute paths remain in the hash on purpose: a scorecard is reproducible
    only when both the bytes and the captured invocation match. File digests
    are cached across workloads, so W6/W8 and the archive-density sweep do not
    reread shared inputs.
    """
    h = hashlib.sha256()

    def digest_file(path: Path) -> str:
        path = path.resolve()
        if path not in _FILE_DIGESTS:
            _FILE_DIGESTS[path] = sha256(path)
        return _FILE_DIGESTS[path]

    def add_arg(arg: str, cwd: Path) -> None:
        h.update(arg.encode(errors="surrogateescape") + b"\0")
        if arg.startswith("@"):
            rsp = Path(arg[1:])
            if not rsp.is_absolute():
                rsp = cwd / rsp
            if rsp.is_file():
                h.update(digest_file(rsp).encode())
                for nested in shlex.split(rsp.read_text(errors="replace")):
                    add_arg(nested, cwd)
            return
        candidate = Path(arg)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        if candidate.is_file():
            h.update(digest_file(candidate).encode())

    if wl.run_with is not None:
        args = rwargs.argv(str(wl.run_with), [], "/OUTPUT")[:-2]
        h.update(digest_file(wl.run_with).encode())
    else:
        args = list(wl.args)
    for arg in args:
        add_arg(arg, wl.cwd)
    return h.hexdigest()


def git_identity(repo: Path) -> str:
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                            capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
    return commit + ("+dirty" if dirty else "")


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def available_cpu_ids() -> list[int]:
    try:
        return sorted(os.sched_getaffinity(0))
    except AttributeError:
        return list(range(os.cpu_count() or 1))


def parent_cgroup() -> Path:
    rel = Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1].lstrip("/")
    parent = Path("/sys/fs/cgroup") / rel
    needed = ("cgroup.procs", "cpu.stat")
    missing = [name for name in needed if not (parent / name).exists()]
    if missing or not os.access(parent, os.W_OK):
        raise SystemExit("scorecard: delegated cgroup CPU/memory accounting is required; "
                         f"missing={missing}, parent={parent}")
    return parent


def cpu_stat(cgroup: Path) -> tuple[int, int, int]:
    vals: dict[str, int] = {}
    for line in (cgroup / "cpu.stat").read_text().splitlines():
        key, _, value = line.partition(" ")
        if key in ("usage_usec", "user_usec", "system_usec"):
            vals[key] = int(value)
    return vals["usage_usec"], vals["user_usec"], vals["system_usec"]


def drain(cgroup: Path, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not (cgroup / "cgroup.procs").read_text().strip():
            return True
        time.sleep(0.0005)
    return False


def remove_cgroup(cgroup: Path, timeout: float = 2.0) -> None:
    """Remove an empty cgroup after the kernel finishes task teardown."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            cgroup.rmdir()
            return
        except OSError as error:
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"could not remove measurement cgroup {cgroup}: {error}"
                ) from error
            time.sleep(0.0005)


def rss_monitor(
    cgroup: Path,
    stop: threading.Event,
    started: threading.Event,
    peak: list[int],
    executable: Path,
) -> None:
    """Sample aggregate resident pages for every live cgroup member.

    The fork/exec handshake moves the child into the cgroup and blocks it until
    this monitor is running, so even a ~2 ms link is sampled. Summing process
    RSS intentionally includes forked teardown and counts shared pages once
    per process, matching conventional aggregate peak-RSS tools. Sampling does
    not begin until a cgroup member has execed the measured linker: before
    that, the forked child is still a copy of this Python harness and would
    impose a false ~13 MiB floor on every result.
    """
    page_size = os.sysconf("SC_PAGE_SIZE")
    executable = executable.resolve()
    armed = False
    started.set()
    while not stop.is_set():
        total = 0
        try:
            pids = (cgroup / "cgroup.procs").read_text().split()
        except FileNotFoundError:
            return
        if not armed:
            for pid in pids:
                try:
                    armed = (
                        Path(os.readlink(Path("/proc") / pid / "exe")).resolve()
                        == executable
                    )
                except (FileNotFoundError, ProcessLookupError, OSError):
                    pass
                if armed:
                    break
            if not armed:
                time.sleep(0.00005)
                continue
        for pid in pids:
            try:
                resident_pages = int((Path("/proc") / pid / "statm").read_text().split()[1])
                total += resident_pages * page_size
            except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
                pass
        peak[0] = max(peak[0], total)
        time.sleep(0.00025)


def command(linker: str, wl: Workload, out: Path, threads: int | None,
            *, no_fork: bool = False, incremental: bool = False) -> list[str]:
    binary = BALD if linker == "bald" else WILD
    cmd = [str(binary)]
    if no_fork:
        cmd.append("--no-fork")
    if threads is not None:
        cmd.append(f"--threads={threads}" if linker == "bald" else f"--thread-count={threads}")
    if incremental and linker == "bald":
        cmd.append("--incremental")
    if wl.needs_entry and linker != "bald":
        cmd += ["-e", "_start"]
    if wl.run_with is not None:
        cmd += rwargs.argv(str(wl.run_with), [], str(out))
    else:
        cmd += list(wl.args) + ["-o", str(out)]
    return cmd


def verify_output(wl: Workload, out: Path) -> bool:
    if not out.is_file() or out.stat().st_size == 0:
        return False
    kind, value = wl.verify
    try:
        if kind == "exit":
            p = subprocess.run([str(out)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30,
                               env=linker_env(False))
            return p.returncode == value
        if kind == "version":
            p = subprocess.run([str(out), "--version"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30,
                               env=linker_env(False))
            return p.returncode == 0
        if kind == "dso":
            probe = ("import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); "
                     "f=lib.score; f.restype=ctypes.c_uint; "
                     "raise SystemExit(0 if f()==int(sys.argv[2]) else 1)")
            p = subprocess.run([sys.executable, "-c", probe, str(out), str(value)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30, env=linker_env(False))
            return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    raise AssertionError(kind)


def linker_env(incremental: bool) -> dict[str, str]:
    """Controlled environment shared by both linkers and output verification."""
    env = bench_env.controlled_environment()
    if not incremental:
        env["BALD_CACHE"] = "0"
    return env


def build_env() -> dict[str, str]:
    """Remove ambient compiler choices while preserving tool/cache locations."""
    env = linker_env(False)
    exact = {
        "AR", "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS",
        "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR",
        "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTUP_TOOLCHAIN",
    }
    for key in tuple(env):
        if key in exact or key.startswith(("CARGO_BUILD_", "CARGO_PROFILE_")):
            env.pop(key, None)
    return env


class Runner:
    def __init__(self) -> None:
        self.parent = parent_cgroup()
        self.counter = 0
        OUTD.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def fork_exec(argv: list[str], cwd: Path, env: dict[str, str], cgroup: Path,
                  stderr_fd: int) -> tuple[int, float, bool, int, int, int, int]:
        """Join the cgroup, arm RSS sampling, then exec the linker directly.

        A ready/go pipe keeps the child blocked after joining the cgroup. The
        parent starts the sampler before releasing it, so short links cannot
        finish before their RSS is observed and every descendant inherits the
        measured cgroup. No preexec_fn is used: Python documents it as unsafe
        in a process that has threads.
        """
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready_r)
                os.close(go_w)
                (cgroup / "cgroup.procs").write_text(str(os.getpid()))
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, 1)
                os.dup2(stderr_fd, 2)
                if devnull > 2:
                    os.close(devnull)
                os.chdir(cwd)
                os.write(ready_w, b"R")
                os.close(ready_w)
                if os.read(go_r, 1) != b"G":
                    os._exit(126)
                os.close(go_r)
                os.execvpe(argv[0], argv, env)
            except BaseException as exc:
                try:
                    os.write(2, f"scorecard child: {exc}\n".encode())
                finally:
                    os._exit(127)

        os.close(ready_w)
        os.close(go_r)
        ready = os.read(ready_r, 1)
        os.close(ready_r)
        if ready != b"R":
            os.close(go_w)
            _, status = os.waitpid(pid, 0)
            return os.waitstatus_to_exitcode(status), 0.0, False, 0, 0, 0, 0

        # Subtract the forked Python child's cgroup-join and pipe setup. Wall
        # starts at the ready/go boundary below; CPU must start there too.
        before_total, before_user, before_system = cpu_stat(cgroup)
        stop = threading.Event()
        monitor_started = threading.Event()
        peak_rss = [0]
        monitor = threading.Thread(
            target=rss_monitor,
            args=(cgroup, stop, monitor_started, peak_rss, Path(argv[0])),
            daemon=True,
        )
        monitor.start()
        if not monitor_started.wait(timeout=1):
            os.close(go_w)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
            stop.set()
            monitor.join(timeout=1)
            return 127, 0.0, False, 0, 0, 0, 0
        start = time.perf_counter()
        os.write(go_w, b"G")
        os.close(go_w)
        pidfd = os.pidfd_open(pid)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        finished = bool(poller.poll(120_000))
        wall_ms = (time.perf_counter() - start) * 1000.0
        os.close(pidfd)
        if not finished:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            kill = cgroup / "cgroup.kill"
            if kill.exists():
                kill.write_text("1")
        _, status = os.waitpid(pid, 0)
        drained = drain(cgroup)
        if not drained:
            kill = cgroup / "cgroup.kill"
            if kill.exists():
                kill.write_text("1")
                drain(cgroup)
        total, user, system = cpu_stat(cgroup)
        total = max(0, total - before_total)
        user = max(0, user - before_user)
        system = max(0, system - before_system)
        stop.set()
        monitor.join(timeout=1)
        return (os.waitstatus_to_exitcode(status), wall_ms, drained,
                total, user, system, peak_rss[0])

    def run(self, linker: str, wl: Workload, tag: str, threads: int | None = None,
            *, incremental: bool = False, args_override: tuple[str, ...] | None = None,
            out_override: Path | None = None) -> Sample:
        self.counter += 1
        cgroup = self.parent / f"bscore-{os.getpid()}-{self.counter}"
        cgroup.mkdir()
        out = out_override or OUTD / f"{wl.name}.{linker}.{tag}.{self.counter}"
        if out_override is None:
            for path in (out, Path(str(out) + ".bald-cache")):
                path.unlink(missing_ok=True)
        actual = dataclasses.replace(wl, args=args_override) if args_override is not None else wl
        argv = command(linker, actual, out, threads, incremental=incremental)
        env = linker_env(incremental)

        with tempfile.TemporaryFile(mode="w+") as err:
            rc, wall_ms, drained, total, user, system, peak_rss = self.fork_exec(
                argv, actual.cwd, env, cgroup, err.fileno())
            err.seek(0)
            stderr = err.read()

        ok = rc == 0 and drained and peak_rss > 0 and verify_output(actual, out)
        output_mib = out.stat().st_size / (1024 * 1024) if out.exists() else 0.0
        for path in (out, Path(str(out) + ".bald-cache")):
            path.unlink(missing_ok=True)
        try:
            remove_cgroup(cgroup)
        except RuntimeError as error:
            raise SystemExit(f"scorecard: {error}") from error
        if not ok:
            rendered = shlex.join(argv)
            raise SystemExit(f"scorecard: {linker} {wl.name} failed verification\n"
                             f"command: {rendered}\n{stderr[-3000:]}")
        return Sample(wall_ms, total / 1000.0, user / 1000.0, system / 1000.0,
                      peak_rss / (1024 * 1024), output_mib)


def paired_speedup(bald: list[Sample], wild: list[Sample], key: str) -> tuple[float, float, float]:
    """Wild median / Bald median with a paired nonparametric bootstrap."""
    seed = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "little")
    rng = random.Random(seed)
    n = len(bald)

    def ratio(indices: list[int]) -> float:
        wild_med = statistics.median(wild[i].wall_ms for i in indices)
        bald_med = statistics.median(bald[i].wall_ms for i in indices)
        return wild_med / bald_med

    point = ratio(list(range(n)))
    boots = sorted(ratio([rng.randrange(n) for _ in range(n)])
                   for _ in range(BOOTSTRAPS))
    return point, boots[int(0.025 * len(boots))], boots[int(0.975 * len(boots))]


def med(samples: list[Sample], field: str) -> float:
    return statistics.median(getattr(s, field) for s in samples)


def sample_summary(samples: list[Sample]) -> dict:
    return {
        "wall_median_ms": med(samples, "wall_ms"),
        "wall_min_ms": min(s.wall_ms for s in samples),
        "cpu_median_ms": med(samples, "cpu_ms"),
        "user_median_ms": med(samples, "user_ms"),
        "sys_median_ms": med(samples, "sys_ms"),
        "peak_median_mib": med(samples, "peak_mib"),
        "output_median_mib": med(samples, "output_mib"),
        "samples": [dataclasses.asdict(s) for s in samples],
    }


def benchmark_cell(runner: Runner, wl: Workload, rounds: int,
                   threads: int | None, label: str) -> dict:
    for linker in LINKERS:
        runner.run(linker, wl, f"{label}-warm", threads)
    rows = {linker: [] for linker in LINKERS}
    for i in range(rounds):
        order = LINKERS if i % 2 == 0 else tuple(reversed(LINKERS))
        for linker in order:
            rows[linker].append(runner.run(linker, wl, f"{label}-{i}", threads))
    speedup, lo, hi = paired_speedup(rows["bald"], rows["wild"], f"{wl.name}:{label}")
    return {
        "workload": wl.name,
        "population": wl.population,
        "threads": threads,
        "rounds": rounds,
        "bald": sample_summary(rows["bald"]),
        "wild": sample_summary(rows["wild"]),
        "speedup_wild_over_bald": speedup,
        "speedup_ci95": [lo, hi],
    }


def print_cell(row: dict) -> None:
    b, w = row["bald"], row["wild"]
    lo, hi = row["speedup_ci95"]
    print(f"{row['workload']:<17} {row['population']:<8} "
          f"{b['wall_median_ms']:7.2f}/{b['wall_min_ms']:6.2f} "
          f"{w['wall_median_ms']:7.2f}/{w['wall_min_ms']:6.2f} "
          f"{row['speedup_wild_over_bald']:6.3f} [{lo:5.3f},{hi:5.3f}] "
          f"{b['cpu_median_ms']:7.1f}/{w['cpu_median_ms']:7.1f} "
          f"{b['peak_median_mib']:6.1f}/{w['peak_median_mib']:6.1f} "
          f"{b['output_median_mib']:6.1f}/{w['output_median_mib']:6.1f}")


def geometric_mean(values: list[float]) -> float:
    return math.exp(sum(math.log(v) for v in values) / len(values))


def aggregate_speedup(rows: list[dict], population: str) -> dict:
    """Equal-workload geomean with paired resampling within each workload."""
    selected = [r for r in rows if r["population"] == population]
    point = geometric_mean([r["speedup_wild_over_bald"] for r in selected])
    seed = int.from_bytes(hashlib.sha256(f"aggregate:{population}".encode()).digest()[:8],
                          "little")
    rng = random.Random(seed)
    boots = []
    for _ in range(BOOTSTRAPS):
        ratios = []
        for row in selected:
            bald = row["bald"]["samples"]
            wild = row["wild"]["samples"]
            indices = [rng.randrange(len(bald)) for _ in bald]
            ratios.append(
                statistics.median(wild[i]["wall_ms"] for i in indices)
                / statistics.median(bald[i]["wall_ms"] for i in indices)
            )
        boots.append(geometric_mean(ratios))
    boots.sort()
    return {
        "population": population,
        "workloads": [r["workload"] for r in selected],
        "geomean_wild_over_bald": point,
        "ci95": [boots[int(0.025 * len(boots))], boots[int(0.975 * len(boots))]],
    }


def prime_edit(linker: str, wl: Workload, current: Path, out: Path,
               args: tuple[str, ...]) -> None:
    current.write_bytes((BENCH / "mid201" / "s30.base.o").read_bytes())
    prime_wl = dataclasses.replace(wl, args=args)
    argv = command(linker, prime_wl, out, None, no_fork=True,
                   incremental=(linker == "bald"))
    env = linker_env(linker == "bald")
    p = subprocess.run(argv, cwd=wl.cwd, env=env, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, text=True)
    cache = Path(str(out) + ".bald-cache")
    valid = p.returncode == 0 and out.is_file() and out.stat().st_size > 0
    if linker == "bald":
        valid = valid and cache.is_file() and cache.stat().st_size > 0
    if not valid:
        raise SystemExit(f"scorecard: could not prime {linker} edited relink\n{p.stderr[-3000:]}")


def benchmark_edit(runner: Runner) -> dict:
    base = BENCH / "mid201"
    source_args = [str(base / f"s{i}.o") for i in range(200)] + [str(base / "main.o")]
    wl = Workload("edit-one-object", "held-out", base, (), ("exit", 4), True)
    rows = {linker: [] for linker in LINKERS}
    for i in range(DEFAULT_ROUNDS + 1):
        order = LINKERS if i % 2 == 0 else tuple(reversed(LINKERS))
        for linker in order:
            current = OUTD / f"edit-current.{linker}.{i}.o"
            out = OUTD / f"edit-prime.{linker}.{i}"
            args = tuple(str(current) if Path(a).name == "s30.o" else a for a in source_args)
            prime_edit(linker, wl, current, out, args)
            current.write_bytes((base / "s30.edit.o").read_bytes())
            if i:
                rows[linker].append(runner.run(
                    linker, wl, f"edit-{i}", None,
                    incremental=(linker == "bald"), args_override=args,
                    out_override=out))
            current.unlink(missing_ok=True)
            out.unlink(missing_ok=True)
            Path(str(out) + ".bald-cache").unlink(missing_ok=True)
    speedup, lo, hi = paired_speedup(rows["bald"], rows["wild"], "edit-one-object")
    return {
        "workload": wl.name,
        "population": wl.population,
        "threads": None,
        "rounds": DEFAULT_ROUNDS,
        "bald": sample_summary(rows["bald"]),
        "wild": sample_summary(rows["wild"]),
        "speedup_wild_over_bald": speedup,
        "speedup_ci95": [lo, hi],
    }


def main() -> int:
    if len(sys.argv) != 1:
        raise SystemExit("usage: scripts/bench-scorecard.py  (the canonical matrix has no options)")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    prepare()
    matrix = workload_matrix()
    cpu_ids = available_cpu_ids()
    cpus = len(cpu_ids)
    provenance = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host": platform.node(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpu": cpu_model(),
        "available_cpus": cpus,
        "cpu_affinity": cpu_ids,
        "load_average_start": list(os.getloadavg()),
        "bald_rustc": subprocess.run(["rustc", "--version", "--verbose"], capture_output=True,
                                     text=True, check=True).stdout.strip(),
        "wild_rustc": subprocess.run(["rustup", "run", WILD_TOOLCHAIN, "rustc", "--version", "--verbose"],
                                     capture_output=True, text=True, check=True).stdout.strip(),
        "bald_git": git_identity(ROOT),
        "bald_sha256": sha256(BALD),
        "bald_pgo_sha256": sha256(PGO_PROFILE),
        "wild_git": git_identity(WILD_REPO),
        "wild_sha256": sha256(WILD),
        "wild_pgo_sha256": sha256(WILD_PGO_PROFILE),
        "wild_pgo_training_key": WILD_PGO_TRAINING_STAMP.read_text().strip(),
        "protocol": ("same-corpus PGO builds; fresh output; BALD_CACHE=0; warm input "
                     "page cache; direct exec; fork included; controlled linker environment"),
        "measurement": {
            "wall_scope": "pre-exec-release-through-linker-parent-exit",
            "wall_excludes": [
                "harness-fork",
                "cgroup-join",
                "pre-exec-python-setup",
                "post-parent-exit-descendant-teardown",
            ],
            "cpu_scope": "post-ready-cgroup-through-descendants-drained",
            "peak_rss_scope": "post-exec-sampled-aggregate-through-descendants-drained",
            "fresh_output": True,
            "bald_cache": False,
            "input_page_cache": "warm",
            "validation": "behavioral-execution",
            "scrubbed_environment": sorted(LINKER_ENV_EXACT),
            "scrubbed_environment_prefixes": list(LINKER_ENV_PREFIXES),
        },
        "input_fingerprints": {wl.name: input_fingerprint(wl) for wl in matrix},
    }
    print("\n== provenance ==")
    for key in ("timestamp_utc", "host", "kernel", "machine", "cpu", "available_cpus",
                "cpu_affinity", "load_average_start", "bald_rustc", "wild_rustc",
                "bald_git", "bald_sha256", "bald_pgo_sha256",
                "wild_git", "wild_sha256", "wild_pgo_sha256",
                "wild_pgo_training_key"):
        print(f"{key:>18}: {provenance[key]}")
    print(f"{'protocol':>18}: {provenance['protocol']}")
    print(" input fingerprints:")
    for name, fingerprint in provenance["input_fingerprints"].items():
        print(f"   {name:<17} {fingerprint}")

    runner = Runner()
    print(f"\n== default-policy standings ({DEFAULT_ROUNDS} paired rounds) ==")
    print("workload          set      bald med/min   wild med/min   W/B speedup 95% CI  "
          " CPU ms B/W     peak MiB B/W   out MiB B/W")
    standings = []
    for wl in matrix:
        row = benchmark_cell(runner, wl, DEFAULT_ROUNDS, None, "default")
        standings.append(row)
        print_cell(row)
    population_summaries = []
    for population in ("trained", "held-out"):
        summary = aggregate_speedup(standings, population)
        population_summaries.append(summary)
        lo, hi = summary["ci95"]
        print(f"{population:>18} equal-workload geomean Wild/Bald: "
              f"{summary['geomean_wild_over_bald']:.3f}x [{lo:.3f},{hi:.3f}]")

    by_name = {w.name: w for w in matrix}
    scale_names = ("w8-gc", "w10-rust-dbg", "rust-release", "cxx-release", "archive-100")
    thread_counts = tuple(dict.fromkeys((1, min(4, cpus), cpus)))
    print(f"\n== matched thread scaling ({SCALING_ROUNDS} paired rounds; threads={thread_counts}) ==")
    print("workload          threads   bald median   wild median   paired Wild/Bald [95% CI]")
    scaling = []
    for name in scale_names:
        for threads in thread_counts:
            row = benchmark_cell(runner, by_name[name], SCALING_ROUNDS, threads, f"t{threads}")
            scaling.append(row)
            lo, hi = row["speedup_ci95"]
            print(f"{name:<17} {threads:>7} {row['bald']['wall_median_ms']:11.2f} "
                  f"{row['wild']['wall_median_ms']:11.2f} "
                  f"{row['speedup_wild_over_bald']:10.3f} [{lo:5.3f},{hi:5.3f}]")

    print(f"\n== edited relink ({DEFAULT_ROUNDS} paired rounds) ==")
    print("Bald: --incremental one-object patch; Wild: full link after the same edit.")
    edit = benchmark_edit(runner)
    print("workload          set      bald med/min   wild med/min   W/B speedup 95% CI  "
          " CPU ms B/W     peak MiB B/W   out MiB B/W")
    print_cell(edit)

    provenance["load_average_end"] = list(os.getloadavg())
    print(f"  load_average_end: {provenance['load_average_end']}")
    report = {"schema": "bald.performance-scorecard", "version": 2,
              "provenance": provenance, "standings": standings,
              "population_summaries": population_summaries,
              "scaling": scaling, "edited_relink": edit}
    RESULT_JSON.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\nscorecard JSON: {RESULT_JSON}")
    print("scope: this host only; broad superiority requires the identical command on another CPU family.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
