#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Canonical Bald-versus-Wild-versus-Reld-versus-Mold scorecard.

There are deliberately no workload, run-count, linker, or thread-count
switches. A competitive result is only comparable when every invocation runs
the same matrix:

* trained set: the six workloads used by Bald's PGO profile;
* held-out set: C++ release/function-sections, Rust release, a shared library,
  custom output sections, and 1/25/100-percent archive extraction;
* fixed four-thread headline standings over the complete matrix;
* native-default policy diagnostics plus matched 1, 4, and all-CPU scaling on
  the representative large workloads.

Every competitive sample is a cold full link: it gets a unique output and
BALD_CACHE=0. Incremental results are omitted because Wild, Reld, and Mold
expose no compatible incremental-link mode. Seeded cyclic/reverse arm order is
balanced and recorded per cell. Every output is run (or loaded and called for
the DSO). Caller
latency stops at linker-parent exit; completion time and total cgroup CPU
continue through descendant drain. Cgroup
memory peak is preferred when delegated, with explicitly labelled sampled
aggregate RSS retained as a fallback. Untimed tracing content-addresses every
regular file the linkers actually open, including resolved libraries, scripts,
plugins, and thin-archive members. Inputs are intentionally warm in the kernel
page cache: this measures the linker, not storage latency.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import glob
import hashlib
import json
import os
import platform
import select
import shlex
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # macOS ships Python 3.9; tomllib starts in 3.11.
    tomllib = None

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env
import bench_manifest
import bench_rwargs as rwargs
import bench_stats

ROOT = Path(__file__).resolve().parent.parent
REF = Path("/home/user/reference")
BENCH = REF / "bench"
MOLD_REPO = REF / "mold"
MOLD_BUILD = MOLD_REPO / "build"
WILD_REPO = REF / "wild"
RELD_REPO = Path(os.environ.get("BALD_RELD_REPO", str(REF / "reld")))
BALD = ROOT / "target" / "release" / "bald"
WILD_PGO_ROOT = Path(os.environ.get(
    "BALD_WILD_PGO_ROOT", str(WILD_REPO / "target-bald-pgo")))
WILD = WILD_PGO_ROOT / "use" / "release" / "wild"
WILD_PGO_PROFILE = WILD_PGO_ROOT / "wild.profdata"
WILD_PGO_STAMP = WILD_PGO_ROOT / "use.profile-sha256"
WILD_PGO_TRAINING_STAMP = WILD_PGO_ROOT / "training-input.sha256"
RELD_PGO_ROOT = Path(os.environ.get(
    "BALD_RELD_PGO_ROOT", str(RELD_REPO / "target-bald-pgo")))
RELD = RELD_PGO_ROOT / "use" / "release" / "reld"
RELD_PGO_PROFILE = RELD_PGO_ROOT / "reld.profdata"
RELD_PGO_STAMP = RELD_PGO_ROOT / "use.profile-sha256"
RELD_PGO_TRAINING_STAMP = RELD_PGO_ROOT / "training-input.sha256"
MOLD_PGO_ROOT = Path(os.environ.get(
    "BALD_MOLD_PGO_ROOT", str(MOLD_REPO / "target-bald-pgo")))
MOLD = MOLD_PGO_ROOT / "use" / "mold"
MOLD_PGO_PROFILE = MOLD_PGO_ROOT / "mold.profdata"
MOLD_PGO_STAMP = MOLD_PGO_ROOT / "use.profile-sha256"
MOLD_PGO_TRAINING_STAMP = MOLD_PGO_ROOT / "training-input.sha256"
W10_RSP = Path(os.environ.get("BALD_W10_RSP", str(BENCH / "rgd" / "link.rsp")))
PGO_STAMP = ROOT / "target" / "release" / "bald.pgo-stamp"
PGO_PROFILE = ROOT / "pgo" / "bald.profdata"
OUTD = Path("/dev/shm/bald-scorecard")
RESULT_JSON = Path("/tmp/bald-scorecard.json")
HEADLINE_THREADS = 4
HEADLINE_ROUNDS = 15
SCALING_ROUNDS = 9
BOOTSTRAPS = 4000
LINKERS = ("bald", "wild", "reld", "mold")
COMPETITORS = ("wild", "reld", "mold")
LINKER_ENV_PREFIXES = bench_env.SCRUB_PREFIXES
LINKER_ENV_EXACT = bench_env.SCRUB_EXACT
CUSTOM_SECTION_COUNT = 12_288


def workspace_rust_version(manifest: Path, toml_module=tomllib) -> str:
    if toml_module is not None:
        with manifest.open("rb") as source:
            return toml_module.load(source)["workspace"]["package"]["rust-version"]

    # The scorecard needs one scalar from one known section. Keep the stock
    # macOS Python usable without vendoring a TOML package solely for that
    # lookup; malformed or non-string values still fail loudly.
    in_workspace_package = False
    for raw_line in manifest.read_text().splitlines():
        line = raw_line.strip()
        if line.startswith("["):
            in_workspace_package = line == "[workspace.package]"
            continue
        if not in_workspace_package or not line.startswith("rust-version"):
            continue
        name, separator, raw_value = line.partition("=")
        value = raw_value.split("#", 1)[0].strip()
        if (
            separator
            and name.strip() == "rust-version"
            and len(value) >= 2
            and value[0] == value[-1]
            and value[0] in "\"'"
        ):
            return value[1:-1]
        break
    raise RuntimeError(f"{manifest}: [workspace.package] rust-version is missing or invalid")


def wild_toolchain() -> str:
    return workspace_rust_version(WILD_REPO / "Cargo.toml")


def reld_toolchain() -> str:
    return workspace_rust_version(RELD_REPO / "Cargo.toml")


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
    completion_ms: float
    cpu_ms: float
    user_ms: float
    sys_ms: float
    peak_mib: float
    cgroup_memory_start_mib: float | None
    cgroup_memory_peak_mib: float | None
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
        Workload("custom-sections", "held-out", BENCH / "custom-sections",
                 (str(BENCH / "custom-sections" / "custom-sections.o"),
                  "--no-gc-sections"),
                 ("exit-sections", 23), True),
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
    return bench_manifest.sha256(path)


def prepare() -> dict[str, str]:
    print("== preparing canonical corpus and linker artifacts ==", flush=True)
    env = build_env()
    if not (RELD_REPO / "Cargo.toml").is_file():
        raise SystemExit(
            f"scorecard: no Reld checkout at {RELD_REPO}; run scripts/setup.sh"
        )
    if not (MOLD_REPO / "CMakeLists.txt").is_file():
        raise SystemExit(
            f"scorecard: no Mold checkout at {MOLD_REPO}; run scripts/setup.sh"
        )
    bald_source_before = bench_manifest.source_tree_fingerprint(ROOT)
    run_checked([str(ROOT / "scripts" / "bench-setup.sh")], env=env)
    run_checked([str(ROOT / "scripts" / "build-pgo.sh")], env=env)
    bald_source_after = bench_manifest.source_tree_fingerprint(ROOT)
    if bald_source_before != bald_source_after:
        raise SystemExit("scorecard: Bald source tree changed while artifacts were built")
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
    wild_source_before = bench_manifest.source_tree_fingerprint(
        WILD_REPO, excluded_roots=(WILD_PGO_ROOT,)
    )
    run_checked([str(ROOT / "scripts" / "build-wild-pgo.sh")], env=wild_env)
    wild_source_after = bench_manifest.source_tree_fingerprint(
        WILD_REPO, excluded_roots=(WILD_PGO_ROOT,)
    )
    if wild_source_before != wild_source_after:
        raise SystemExit("scorecard: Wild source tree changed while artifacts were built")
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

    reld_env = dict(env)
    reld_env.update({
        "BALD_RELD_REPO": str(RELD_REPO),
        "BALD_RELD_PGO_ROOT": str(RELD_PGO_ROOT),
        "BALD_BENCH_ROOT": str(BENCH),
        "BALD_MOLD_BUILD": str(MOLD_BUILD),
        "BALD_W10_RSP": str(W10_RSP),
    })
    reld_source_before = bench_manifest.source_tree_fingerprint(
        RELD_REPO, excluded_roots=(RELD_PGO_ROOT,)
    )
    run_checked([str(ROOT / "scripts" / "build-reld-pgo.sh")], env=reld_env)
    reld_source_after = bench_manifest.source_tree_fingerprint(
        RELD_REPO, excluded_roots=(RELD_PGO_ROOT,)
    )
    if reld_source_before != reld_source_after:
        raise SystemExit("scorecard: Reld source tree changed while its artifact was built")
    if (not RELD.is_file() or not RELD_PGO_PROFILE.is_file()
            or not RELD_PGO_STAMP.is_file() or not RELD_PGO_TRAINING_STAMP.is_file()):
        raise SystemExit(
            "scorecard: Reld PGO binary, profile, or training stamp is missing after build"
        )
    if RELD_PGO_STAMP.read_text().strip() != sha256(RELD_PGO_PROFILE):
        raise SystemExit("scorecard: Reld PGO stamp does not match the profile content")
    if RELD.stat().st_mtime_ns > RELD_PGO_STAMP.stat().st_mtime_ns:
        raise SystemExit("scorecard: Reld binary is newer than its PGO stamp")

    mold_env = dict(env)
    mold_env.update({
        "BALD_MOLD_REPO": str(MOLD_REPO),
        "BALD_MOLD_PGO_ROOT": str(MOLD_PGO_ROOT),
        "BALD_BENCH_ROOT": str(BENCH),
        "BALD_MOLD_BUILD": str(MOLD_BUILD),
        "BALD_W10_RSP": str(W10_RSP),
    })
    mold_source_before = bench_manifest.source_tree_fingerprint(
        MOLD_REPO, excluded_roots=(MOLD_BUILD, MOLD_PGO_ROOT)
    )
    run_checked([str(ROOT / "scripts" / "build-mold-pgo.sh")], env=mold_env)
    mold_source_after = bench_manifest.source_tree_fingerprint(
        MOLD_REPO, excluded_roots=(MOLD_BUILD, MOLD_PGO_ROOT)
    )
    if mold_source_before != mold_source_after:
        raise SystemExit("scorecard: Mold source tree changed while its artifact was built")
    if (not MOLD.is_file() or not MOLD_PGO_PROFILE.is_file()
            or not MOLD_PGO_STAMP.is_file() or not MOLD_PGO_TRAINING_STAMP.is_file()):
        raise SystemExit(
            "scorecard: Mold PGO binary, profile, or training stamp is missing after build"
        )
    if MOLD_PGO_STAMP.read_text().strip() != sha256(MOLD_PGO_PROFILE):
        raise SystemExit("scorecard: Mold PGO stamp does not match the profile content")
    if MOLD.stat().st_mtime_ns > MOLD_PGO_STAMP.stat().st_mtime_ns:
        raise SystemExit("scorecard: Mold binary is newer than its PGO stamp")
    return {
        "bald_source_sha256": bald_source_after,
        "wild_source_sha256": wild_source_after,
        "reld_source_sha256": reld_source_after,
        "mold_source_sha256": mold_source_after,
    }

_FILE_DIGESTS: dict[Path, str] = {}


def input_fingerprint(wl: Workload) -> str:
    """Compatibility hash of argv and directly named files through rsp files.

    This deliberately does not claim to resolve libraries or linker scripts;
    ``resolved_input_manifest`` is the authoritative provenance record.
    Absolute paths remain in the hash and file digests are cached across rows.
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


def filesystem_type(path: Path) -> str:
    """Return the kernel filesystem name for the competitive output directory."""
    path.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        ["stat", "--file-system", "--format=%T", str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def available_cpu_ids() -> list[int]:
    try:
        return sorted(os.sched_getaffinity(0))
    except AttributeError:
        return list(range(os.cpu_count() or 1))


def host_controls() -> dict:
    """Record controls that can silently change parallel benchmark capacity."""
    return bench_manifest.linux_host_controls(parent_cgroup())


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
            *, no_fork: bool = False) -> list[str]:
    binaries = {"bald": BALD, "wild": WILD, "reld": RELD, "mold": MOLD}
    binary = binaries[linker]
    cmd = [str(binary)]
    if linker == "reld":
        # Reld can route unsupported ELF requests to LLD. The scorecard is a
        # comparison of its native forked-Wild engine, so fallback must never
        # silently turn this arm into an LLD measurement.
        cmd.append("--engine=reld")
    if no_fork:
        cmd.append("--no-fork")
    if threads is not None:
        option = "thread-count" if linker == "wild" else "threads"
        cmd.append(f"--{option}={threads}")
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
        if kind in ("exit", "exit-sections"):
            p = subprocess.run([str(out)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30,
                               env=linker_env())
            if p.returncode != value:
                return False
            return kind == "exit" or elf_section_count(out) >= CUSTOM_SECTION_COUNT
        if kind == "version":
            p = subprocess.run([str(out), "--version"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30,
                               env=linker_env())
            return p.returncode == 0
        if kind == "dso":
            probe = ("import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); "
                     "f=lib.score; f.restype=ctypes.c_uint; "
                     "raise SystemExit(0 if f()==int(sys.argv[2]) else 1)")
            p = subprocess.run([sys.executable, "-c", probe, str(out), str(value)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30, env=linker_env())
            return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    raise AssertionError(kind)


def elf_section_count(path: Path) -> int:
    """Read ELF section count, including the extended-numbering form."""
    with path.open("rb") as source:
        header = source.read(64)
        if len(header) < 52 or header[:4] != b"\x7fELF":
            return 0
        elf_class, encoding = header[4], header[5]
        if encoding not in (1, 2):
            return 0
        byteorder = "little" if encoding == 1 else "big"
        if elf_class == 2:
            if len(header) < 64:
                return 0
            section_offset = int.from_bytes(header[40:48], byteorder)
            section_count = int.from_bytes(header[60:62], byteorder)
            extended_size_offset = 32
        elif elf_class == 1:
            section_offset = int.from_bytes(header[32:36], byteorder)
            section_count = int.from_bytes(header[48:50], byteorder)
            extended_size_offset = 20
        else:
            return 0
        if section_count != 0 or section_offset == 0:
            return section_count
        source.seek(section_offset + extended_size_offset)
        width = 8 if elf_class == 2 else 4
        raw_count = source.read(width)
        return int.from_bytes(raw_count, byteorder) if len(raw_count) == width else 0


def linker_env() -> dict[str, str]:
    """Controlled cold-link environment shared by every competitive arm."""
    env = bench_env.controlled_environment()
    env["BALD_CACHE"] = "0"
    return env


def build_env() -> dict[str, str]:
    """Remove ambient compiler choices while preserving tool/cache locations."""
    env = linker_env()
    exact = {
        "AR", "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS",
        "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR",
        "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTUP_TOOLCHAIN",
    }
    for key in tuple(env):
        if key in exact or key.startswith(("CARGO_BUILD_", "CARGO_PROFILE_")):
            env.pop(key, None)
    return env


def resolved_input_manifest(wl: Workload) -> dict:
    """Trace both untimed linkers and content-address every opened input.

    Parsing argv alone cannot see ``-L``/``-l`` resolution, linker scripts,
    plugins, or members of thin archives.  The trace is outside all recorded
    intervals. ``strace -f`` follows the production-default fork behavior and
    waits for traced descendants, while the measured argv template substitutes
    only a stable output placeholder.
    """
    OUTD.mkdir(parents=True, exist_ok=True)
    arms = {}
    for linker in LINKERS:
        out = OUTD / f"manifest.{wl.name}.{linker}"
        cache = Path(str(out) + ".bald-cache")
        trace = OUTD / f"manifest.{wl.name}.{linker}.strace"
        for path in (out, cache, trace):
            path.unlink(missing_ok=True)
        traced_argv = command(linker, wl, out, None)
        try:
            returncode, stderr, paths = bench_manifest.trace_command_inputs(
                traced_argv,
                cwd=wl.cwd,
                environment=linker_env(),
                trace=trace,
                excluded=(out, cache, trace),
            )
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise SystemExit(
                f"scorecard: could not trace resolved inputs for {linker} {wl.name}: {error}"
            ) from error
        valid = returncode == 0 and verify_output(wl, out)
        if not valid:
            raise SystemExit(
                f"scorecard: traced provenance link failed for {linker} {wl.name}\n"
                f"{stderr[-3000:]}"
            )
        identities = bench_manifest.file_identities(paths)
        measured_argv = command(linker, wl, Path("/OUTPUT"), None)
        arms[linker] = {
            "cwd": str(wl.cwd.resolve()),
            "trace_argv": traced_argv,
            "argv_template": measured_argv,
            "files": identities,
            "sha256": bench_manifest.manifest_fingerprint(
                cwd=wl.cwd, argv=measured_argv, identities=identities
            ),
        }
        for path in (out, cache, trace):
            path.unlink(missing_ok=True)
    combined = hashlib.sha256()
    combined.update(b"bald.scorecard-input-arms.v1\0")
    for linker in LINKERS:
        combined.update(linker.encode() + b"\0")
        combined.update(arms[linker]["sha256"].encode() + b"\0")
    return {"sha256": combined.hexdigest(), "arms": arms}


def assert_manifest_inputs_unchanged(manifests: list[dict]) -> None:
    """Fail rather than publish if a traced input changed during measurement."""
    identities: dict[str, dict[str, int | str]] = {}

    def merge(files: dict[str, dict[str, int | str]]) -> None:
        for path, identity in files.items():
            previous = identities.setdefault(path, identity)
            if previous != identity:
                raise SystemExit(
                    f"scorecard: benchmark input changed between provenance links: {path}"
                )

    for manifest in manifests:
        if "files" in manifest:
            merge(manifest["files"])
        for arm in manifest.get("arms", {}).values():
            if "files" in arm:
                merge(arm["files"])
    changed = bench_manifest.changed_file_identities(identities)
    if changed:
        rendered = "\n".join(f"  {path}" for path in changed[:20])
        extra = f"\n  ... and {len(changed) - 20} more" if len(changed) > 20 else ""
        raise SystemExit(
            "scorecard: benchmark inputs changed after provenance collection:\n"
            f"{rendered}{extra}"
        )


class Runner:
    def __init__(self) -> None:
        self.parent = parent_cgroup()
        self.counter = 0
        OUTD.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def fork_exec(argv: list[str], cwd: Path, env: dict[str, str], cgroup: Path,
                  stderr_fd: int) -> tuple[
                      int, float, float, bool, int, int, int, int,
                      int | None, int | None
                  ]:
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
            return (
                os.waitstatus_to_exitcode(status), 0.0, 0.0, False,
                0, 0, 0, 0, None, None,
            )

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
            return 127, 0.0, 0.0, False, 0, 0, 0, 0, None, None
        # Arm cgroup memory accounting while the child is blocked at the same
        # ready/go boundary as wall and CPU. Waiting until exec is observable
        # can erase an allocation peak from the linker's earliest startup. The
        # ready-state charge is retained so launcher residue remains explicit.
        memory_start = None
        memory_peak = cgroup / "memory.peak"
        memory_current = cgroup / "memory.current"
        if memory_peak.exists() and memory_current.exists():
            try:
                memory_peak.write_text("0")
                memory_start = int(memory_current.read_text())
            except (OSError, ValueError):
                memory_start = None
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
        completion_ms = (time.perf_counter() - start) * 1000.0
        total, user, system = cpu_stat(cgroup)
        total = max(0, total - before_total)
        user = max(0, user - before_user)
        system = max(0, system - before_system)
        stop.set()
        monitor.join(timeout=1)
        cgroup_memory_peak = None
        if memory_start is not None:
            try:
                cgroup_memory_peak = int(memory_peak.read_text())
            except (FileNotFoundError, OSError, ValueError):
                pass
        return (os.waitstatus_to_exitcode(status), wall_ms, completion_ms, drained,
                total, user, system, peak_rss[0], memory_start,
                cgroup_memory_peak)

    def run(self, linker: str, wl: Workload, tag: str, threads: int | None = None) -> Sample:
        self.counter += 1
        cgroup = self.parent / f"bscore-{os.getpid()}-{self.counter}"
        cgroup.mkdir()
        out = OUTD / f"{wl.name}.{linker}.{tag}.{self.counter}"
        for path in (out, Path(str(out) + ".bald-cache")):
            path.unlink(missing_ok=True)
        argv = command(linker, wl, out, threads)
        env = linker_env()

        with tempfile.TemporaryFile(mode="w+") as err:
            (rc, wall_ms, completion_ms, drained, total, user, system,
             peak_rss, cgroup_memory_start, cgroup_memory_peak) = self.fork_exec(
                 argv, wl.cwd, env, cgroup, err.fileno())
            err.seek(0)
            stderr = err.read()

        ok = rc == 0 and drained and peak_rss > 0 and verify_output(wl, out)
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
        return Sample(
            wall_ms,
            completion_ms,
            total / 1000.0,
            user / 1000.0,
            system / 1000.0,
            peak_rss / (1024 * 1024),
            (cgroup_memory_start / (1024 * 1024)
             if cgroup_memory_start is not None else None),
            (cgroup_memory_peak / (1024 * 1024)
             if cgroup_memory_peak is not None else None),
            output_mib,
        )


def paired_speedup(
    bald: list[Sample], competitor: list[Sample], key: str
) -> tuple[float, float, float]:
    """Geometric paired-median competitor/Bald with a paired bootstrap."""
    return bench_stats.paired_ratio(
        [sample.wall_ms for sample in bald],
        [sample.wall_ms for sample in competitor],
        key,
        BOOTSTRAPS,
    )


def med(samples: list[Sample], field: str) -> float:
    return statistics.median(getattr(s, field) for s in samples)


def sample_summary(samples: list[Sample]) -> dict:
    cgroup_starts = [
        sample.cgroup_memory_start_mib
        for sample in samples
        if sample.cgroup_memory_start_mib is not None
    ]
    cgroup_peaks = [
        sample.cgroup_memory_peak_mib
        for sample in samples
        if sample.cgroup_memory_peak_mib is not None
    ]
    return {
        "wall_median_ms": med(samples, "wall_ms"),
        "wall_min_ms": min(s.wall_ms for s in samples),
        "completion_median_ms": med(samples, "completion_ms"),
        "cpu_median_ms": med(samples, "cpu_ms"),
        "user_median_ms": med(samples, "user_ms"),
        "sys_median_ms": med(samples, "sys_ms"),
        # Compatibility name retained for schema-v2 consumers.  It remains the
        # sampled aggregate RSS metric and is not cgroup-unique memory.
        "peak_median_mib": med(samples, "peak_mib"),
        "aggregate_rss_peak_median_mib": med(samples, "peak_mib"),
        "cgroup_memory_start_median_mib": (
            statistics.median(cgroup_starts)
            if len(cgroup_starts) == len(samples)
            else None
        ),
        "cgroup_memory_peak_median_mib": (
            statistics.median(cgroup_peaks)
            if len(cgroup_peaks) == len(samples)
            else None
        ),
        "output_median_mib": med(samples, "output_mib"),
        "samples": [dataclasses.asdict(s) for s in samples],
    }


def benchmark_cell(runner: Runner, wl: Workload, rounds: int,
                   threads: int | None, label: str) -> dict:
    for linker in LINKERS:
        runner.run(linker, wl, f"{label}-warm", threads)
    rows = {linker: [] for linker in LINKERS}
    arm_orders = bench_stats.balanced_arm_orders(LINKERS, rounds, f"{wl.name}:{label}")
    for i, order in enumerate(arm_orders):
        for linker in order:
            rows[linker].append(runner.run(linker, wl, f"{label}-{i}", threads))
    comparisons = {}
    for competitor in COMPETITORS:
        speedup, low, high = paired_speedup(
            rows["bald"], rows[competitor], f"{wl.name}:{label}:{competitor}"
        )
        comparisons[competitor] = {
            "speedup_over_bald": speedup,
            "ci95": [low, high],
            "estimand": bench_stats.ESTIMAND.replace(
                "B_wall/A_wall", f"{competitor.title()}_wall/Bald_wall"
            ),
        }
    result = {
        "workload": wl.name,
        "population": wl.population,
        "threads": threads,
        "rounds": rounds,
        "arm_orders": [list(order) for order in arm_orders],
        **{linker: sample_summary(rows[linker]) for linker in LINKERS},
        "comparisons": comparisons,
    }
    # Retain the version-3 Wild fields for existing report consumers.
    result.update({
        "speedup_wild_over_bald": comparisons["wild"]["speedup_over_bald"],
        "speedup_ci95": comparisons["wild"]["ci95"],
        "speedup_estimand": comparisons["wild"]["estimand"],
    })
    return result


def print_cell(row: dict) -> None:
    bald = row["bald"]
    for competitor in COMPETITORS:
        contender = row[competitor]
        comparison = row["comparisons"][competitor]
        low, high = comparison["ci95"]
        bald_memory = bald["cgroup_memory_peak_median_mib"]
        contender_memory = contender["cgroup_memory_peak_median_mib"]
        if bald_memory is None or contender_memory is None:
            bald_memory = bald["aggregate_rss_peak_median_mib"]
            contender_memory = contender["aggregate_rss_peak_median_mib"]
        print(f"{row['workload']:<17} {row['population']:<8} {competitor:<5} "
              f"{bald['wall_median_ms']:7.2f}/{bald['wall_min_ms']:6.2f} "
              f"{contender['wall_median_ms']:7.2f}/{contender['wall_min_ms']:6.2f} "
              f"{comparison['speedup_over_bald']:6.3f} [{low:5.3f},{high:5.3f}] "
              f"{bald['cpu_median_ms']:7.1f}/{contender['cpu_median_ms']:7.1f} "
              f"{bald_memory:6.1f}/{contender_memory:6.1f} "
              f"{bald['output_median_mib']:6.1f}/{contender['output_median_mib']:6.1f}")


def aggregate_speedup(rows: list[dict], population: str, competitor: str) -> dict:
    """Equal-workload geomean with paired resampling within each workload."""
    selected = [r for r in rows if r["population"] == population]
    pairs = [
        (
            [sample["wall_ms"] for sample in row["bald"]["samples"]],
            [sample["wall_ms"] for sample in row[competitor]["samples"]],
        )
        for row in selected
    ]
    point, low, high = bench_stats.aggregate_paired_ratio(
        pairs, f"aggregate:{population}:{competitor}", BOOTSTRAPS
    )
    result = {
        "population": population,
        "competitor": competitor,
        "workloads": [r["workload"] for r in selected],
        "geomean_over_bald": point,
        "ci95": [low, high],
        "estimand": (
            f"equal-workload geomean of {bench_stats.ESTIMAND}"
            .replace("B_wall/A_wall", f"{competitor.title()}_wall/Bald_wall")
        ),
        "ci_scope": "paired run noise conditional on this fixed workload set",
    }
    if competitor == "wild":
        result["geomean_wild_over_bald"] = point
    return result


def main() -> int:
    if len(sys.argv) != 1:
        raise SystemExit("usage: scripts/bench-scorecard.py  (the canonical matrix has no options)")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    preparation = prepare()
    matrix = workload_matrix()
    print("== resolving and hashing actual linker inputs ==", flush=True)
    resolved_manifests = {
        workload.name: resolved_input_manifest(workload) for workload in matrix
    }
    cpu_ids = available_cpu_ids()
    cpus = len(cpu_ids)
    if cpus < HEADLINE_THREADS:
        raise SystemExit(
            f"scorecard: canonical headline requires at least {HEADLINE_THREADS} CPUs; "
            f"affinity exposes {cpus}"
        )
    provenance = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host": platform.node(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpu": cpu_model(),
        "available_cpus": cpus,
        "cpu_affinity": cpu_ids,
        "output_directory": str(OUTD),
        "output_filesystem": filesystem_type(OUTD),
        "load_average_start": list(os.getloadavg()),
        "host_controls_start": host_controls(),
        "bald_rustc": subprocess.run(["rustc", "--version", "--verbose"], capture_output=True,
                                     text=True, check=True).stdout.strip(),
        "wild_rustc": subprocess.run(["rustup", "run", wild_toolchain(), "rustc", "--version", "--verbose"],
                                     capture_output=True, text=True, check=True).stdout.strip(),
        "reld_rustc": subprocess.run(["rustup", "run", reld_toolchain(), "rustc", "--version", "--verbose"],
                                     capture_output=True, text=True, check=True).stdout.strip(),
        "bald_git": git_identity(ROOT),
        "bald_source_sha256": preparation["bald_source_sha256"],
        "bald_sha256": sha256(BALD),
        "bald_pgo_sha256": sha256(PGO_PROFILE),
        "wild_git": git_identity(WILD_REPO),
        "wild_source_sha256": preparation["wild_source_sha256"],
        "wild_sha256": sha256(WILD),
        "wild_pgo_sha256": sha256(WILD_PGO_PROFILE),
        "wild_pgo_training_key": WILD_PGO_TRAINING_STAMP.read_text().strip(),
        "reld_git": git_identity(RELD_REPO),
        "reld_source_sha256": preparation["reld_source_sha256"],
        "reld_sha256": sha256(RELD),
        "reld_pgo_sha256": sha256(RELD_PGO_PROFILE),
        "reld_pgo_training_key": RELD_PGO_TRAINING_STAMP.read_text().strip(),
        "reld_engine": "native reld forced with --engine=reld",
        "mold_cxx": subprocess.run(["clang++", "--version"], capture_output=True,
                                   text=True, check=True).stdout.strip(),
        "mold_git": git_identity(MOLD_REPO),
        "mold_source_sha256": preparation["mold_source_sha256"],
        "mold_sha256": sha256(MOLD),
        "mold_pgo_sha256": sha256(MOLD_PGO_PROFILE),
        "mold_pgo_training_key": MOLD_PGO_TRAINING_STAMP.read_text().strip(),
        "protocol": ("source-bound release builds with source/corpus-matched PGO; "
                     "resolved-input manifests; cold full links; fresh output; "
                     "BALD_CACHE=0; warm input page cache; direct exec; fork included; "
                     "controlled linker environment"),
        "measurement": {
            "wall_scope": "pre-exec-release-through-linker-parent-exit",
            "wall_excludes": [
                "harness-fork",
                "cgroup-join",
                "pre-exec-python-setup",
                "post-parent-exit-descendant-teardown",
            ],
            "cpu_scope": "post-ready-cgroup-through-descendants-drained",
            "completion_scope": "pre-exec-release-through-descendants-drained",
            "peak_rss_scope": "post-exec-sampled-aggregate-through-descendants-drained",
            "cgroup_memory_peak_scope": (
                "ready-state reset immediately before pre-exec release through "
                "descendants drained when memory controller is delegated"
            ),
            "cgroup_memory_start": (
                "ready-state memory.current is retained per sample to expose launcher residue"
            ),
            "memory_primary": (
                "cgroup memory.peak when available; otherwise sampled aggregate RSS"
            ),
            "fresh_output": True,
            "bald_cache": False,
            "comparison_mode": "cold-full-link-only",
            "headline_thread_count": HEADLINE_THREADS,
            "native_default_scope": "representative scaling workloads only",
            "incremental_comparison": (
                "omitted: Wild, Reld, and Mold expose no compatible incremental-link mode"
            ),
            "input_page_cache": "warm",
            "validation": "behavioral-execution",
            "speedup_estimands": {
                competitor: bench_stats.ESTIMAND.replace(
                    "B_wall/A_wall", f"{competitor.title()}_wall/Bald_wall"
                )
                for competitor in COMPETITORS
            },
            "speedup_estimand": bench_stats.ESTIMAND.replace(
                "B_wall/A_wall", "Wild_wall/Bald_wall"
            ),
            "confidence_interval": (
                "paired percentile bootstrap; workload aggregates condition on fixed matrix"
            ),
            "arm_order": (
                "seeded cyclic/reverse schedule balancing position and pairwise order; "
                "recorded per cell"
            ),
            "scrubbed_environment": sorted(LINKER_ENV_EXACT),
            "scrubbed_environment_prefixes": list(LINKER_ENV_PREFIXES),
            "full_link_environment_sha256": bench_manifest.environment_fingerprint(
                linker_env()
            ),
            "build_environment_sha256": bench_manifest.environment_fingerprint(build_env()),
        },
        "input_fingerprints": {
            name: manifest["sha256"]
            for name, manifest in resolved_manifests.items()
        },
        "direct_argv_input_fingerprints": {
            wl.name: input_fingerprint(wl) for wl in matrix
        },
        "resolved_input_manifests": resolved_manifests,
    }
    print("\n== provenance ==")
    for key in ("timestamp_utc", "host", "kernel", "machine", "cpu", "available_cpus",
                "cpu_affinity", "output_directory", "output_filesystem", "load_average_start",
                "bald_rustc", "wild_rustc", "reld_rustc", "mold_cxx",
                "bald_git", "bald_source_sha256", "bald_sha256", "bald_pgo_sha256",
                "wild_git", "wild_source_sha256", "wild_sha256", "wild_pgo_sha256",
                "wild_pgo_training_key", "reld_git", "reld_source_sha256",
                "reld_sha256", "reld_pgo_sha256", "reld_pgo_training_key", "reld_engine",
                "mold_git", "mold_source_sha256", "mold_sha256", "mold_pgo_sha256",
                "mold_pgo_training_key"):
        print(f"{key:>18}: {provenance[key]}")
    print(f"{'protocol':>18}: {provenance['protocol']}")
    print(" input fingerprints:")
    for name, fingerprint in provenance["input_fingerprints"].items():
        print(f"   {name:<17} {fingerprint}")

    runner = Runner()
    print(f"\n== matched cold full-link headline standings "
          f"({HEADLINE_ROUNDS} balanced rounds; threads={HEADLINE_THREADS}) ==")
    print("memory: cgroup memory.peak when complete; otherwise sampled aggregate RSS")
    print("workload          set      rival bald med/min  rival med/min  R/B speedup 95% CI  "
          " CPU ms B/R     memory MiB B/R out MiB B/R")
    standings = []
    for wl in matrix:
        row = benchmark_cell(
            runner, wl, HEADLINE_ROUNDS, HEADLINE_THREADS,
            f"headline-t{HEADLINE_THREADS}",
        )
        standings.append(row)
        print_cell(row)
    population_summaries = []
    for population in ("trained", "held-out"):
        for competitor in COMPETITORS:
            summary = aggregate_speedup(standings, population, competitor)
            population_summaries.append(summary)
            low, high = summary["ci95"]
            print(f"{population:>18} equal-workload geomean "
                  f"{competitor.title()}/Bald: "
                  f"{summary['geomean_over_bald']:.3f}x [{low:.3f},{high:.3f}]")

    by_name = {w.name: w for w in matrix}
    headline_by_name = {row["workload"]: row for row in standings}
    scale_names = ("w8-gc", "w10-rust-dbg", "rust-release", "cxx-release", "archive-100")
    print(f"\n== native-default cold full-link policy diagnostic "
          f"({SCALING_ROUNDS} balanced rounds) ==")
    print("workload          threads rival  bald median  rival median  paired Rival/Bald [95% CI]")
    default_policy = []
    for name in scale_names:
        row = benchmark_cell(
            runner, by_name[name], SCALING_ROUNDS, None, "native-default"
        )
        default_policy.append(row)
        for competitor in COMPETITORS:
            comparison = row["comparisons"][competitor]
            low, high = comparison["ci95"]
            print(f"{name:<17} {'native':>7} {competitor:<5} "
                  f"{row['bald']['wall_median_ms']:11.2f} "
                  f"{row[competitor]['wall_median_ms']:12.2f} "
                  f"{comparison['speedup_over_bald']:10.3f} "
                  f"[{low:5.3f},{high:5.3f}]")

    thread_counts = tuple(dict.fromkeys((1, HEADLINE_THREADS, cpus)))
    print(f"\n== matched cold full-link thread scaling "
          f"({SCALING_ROUNDS} balanced rounds at endpoints; "
          f"{HEADLINE_ROUNDS}-round headline rows reused at "
          f"{HEADLINE_THREADS}; threads={thread_counts}) ==")
    print("workload          threads rival  bald median  rival median  paired Rival/Bald [95% CI]")
    scaling = []
    for name in scale_names:
        for threads in thread_counts:
            if threads == HEADLINE_THREADS:
                row = headline_by_name[name]
            else:
                row = benchmark_cell(
                    runner, by_name[name], SCALING_ROUNDS, threads, f"t{threads}"
                )
            scaling.append(row)
            for competitor in COMPETITORS:
                comparison = row["comparisons"][competitor]
                low, high = comparison["ci95"]
                print(f"{name:<17} {threads:>7} {competitor:<5} "
                      f"{row['bald']['wall_median_ms']:11.2f} "
                      f"{row[competitor]['wall_median_ms']:12.2f} "
                      f"{comparison['speedup_over_bald']:10.3f} "
                      f"[{low:5.3f},{high:5.3f}]")

    assert_manifest_inputs_unchanged(list(resolved_manifests.values()))
    provenance["load_average_end"] = list(os.getloadavg())
    provenance["host_controls_end"] = host_controls()
    print(f"  load_average_end: {provenance['load_average_end']}")
    report = {"schema": "bald.performance-scorecard", "version": 8,
              "provenance": provenance, "standings": standings,
              "population_summaries": population_summaries,
              "default_policy": default_policy,
              "scaling": scaling}
    RESULT_JSON.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\nscorecard JSON: {RESULT_JSON}")
    print("scope: this host only; broad superiority requires the identical command on another CPU family.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
