#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Canonical Bald-versus-Wild-versus-Mold scorecard.

There are deliberately no workload, run-count, linker, or thread-count
switches. A competitive result is only comparable when every invocation runs
the same matrix:

* "trained" set: the six workloads the performance gate and the PGO corpus
  use;
* held-out set: C++ release/function-sections, Rust release, a shared library,
  the Rust compiler's driver library, Zed's debug executable, Bevy's
  dynamic-linking library, Mold's own debug executable (a mid-size C++
  link), custom output sections, and 1/25/100-percent
  archive extraction;
* fixed four-thread headline standings over the complete matrix;
* native-default policy diagnostics plus matched 1, 4, and all-CPU scaling on
  the representative large workloads.

Every sample is a cold full link (unique output, BALD_CACHE=0) with balanced
seeded arm order, and every output is run. Caller latency stops at
linker-parent exit; completion time and cgroup CPU continue through descendant
drain. Untimed tracing content-addresses every file the linkers open. Inputs
are warm in the page cache.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import glob
import hashlib
import json
import shutil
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_env
import bench_exec
import bench_manifest
import bench_rwargs as rwargs
import bench_host
import bench_stats

ROOT = Path(__file__).resolve().parent.parent
REF = Path("/home/user/reference")
BENCH = Path(os.environ.get("BALD_BENCH_ROOT", str(REF / "bench")))
MOLD_REPO = REF / "mold"
W6_DIR = BENCH / "llvm-driver"
WILD_REPO = REF / "wild"
BALD = ROOT / "target" / "release" / "bald"
WILD = WILD_REPO / "target" / "release" / "wild"
MOLD = MOLD_REPO / "target" / "release" / "mold"
W10_RSP = Path(os.environ.get("BALD_W10_RSP", str(BENCH / "rgd" / "link.rsp")))
# A Wild save of the Rust compiler's librustc_driver link (`bench-rustc.py save`).
RUSTC_DRIVER = BENCH / "rustc-driver"
# Wild saves of Zed's debug link, Bevy's dynamic_linking dylib and Mold
# 2.42.1's debug link (`bench-apps.py build` then `save`).
ZED_DEBUG = BENCH / "zed-debug"
BEVY_DYLIB = BENCH / "bevy-dylib"
MOLD_DEBUG = BENCH / "mold-debug"
BALD_STAMP = ROOT / "target" / "release" / "bald.release-stamp"
# Outputs go to the checkout's own disk, as a build's would; tmpfs would hide
# the filesystem work linkers differ on (see clanker-docs/BENCHMARKS.md).
OUTD = ROOT / "target" / "bench-scorecard-output"
RESULT_JSON = Path("/tmp/bald-scorecard.json")
HEADLINE_THREADS = 4
# Rows run in blocks of four rounds, each placing every linker in every
# position once. A row may stop after a block once each comparison is a win
# or loss at that look's stricter level, spending the 5% error budget as the
# large-C++ runner does; clear rows take four rounds, close ones the maximum.
ROUND_BLOCK = 4
HEADLINE_ROUNDS = 16
SCALING_ROUNDS = 8
INTERIM_ALPHA = {4: 0.005, 8: 0.01}
FINAL_ALPHA = 0.035
BOOTSTRAPS = 4000
LINKERS = ("bald", "wild", "mold")
COMPETITORS = ("wild", "mold")
LINKER_ENV_PREFIXES = bench_env.SCRUB_PREFIXES
LINKER_ENV_EXACT = bench_env.SCRUB_EXACT
CUSTOM_SECTION_COUNT = 12_288


def reference_toolchain() -> str:
    """Bald's pinned toolchain, which build-reference-linker.sh builds Wild
    and Mold with."""
    for line in (ROOT / "rust-toolchain.toml").read_text().splitlines():
        name, separator, value = line.partition("=")
        if separator and name.strip() == "channel":
            return value.strip().strip("\"'")
    raise RuntimeError("rust-toolchain.toml has no channel")


@dataclasses.dataclass(frozen=True)
class Workload:
    name: str
    population: str
    cwd: Path
    args: tuple[str, ...]
    verify: tuple[str, int | None]
    needs_entry: bool = False
    run_with: Path | None = None
    capture_tool: str = "scripts/bench-real.sh"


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
    musl = Path(f"/usr/lib/{platform.machine()}-linux-musl")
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
        Workload("w6-nogc", "trained", W6_DIR,
                 (f"@{BENCH / 'llvm-link.rsp'}", "--no-gc-sections"), ("version", None)),
        Workload("w8-gc", "trained", W6_DIR,
                 (f"@{BENCH / 'llvm-gc-link.rsp'}",), ("version", None)),
        Workload("w10-rust-dbg", "trained", BENCH,
                 (f"@{W10_RSP}",), ("version", None)),
        Workload("w7-fsections", "held-out", BENCH / "fs", w7, ("exit", 26), True),
        Workload("cxx-release", "held-out", BENCH / "cpp-rel", cxxr, ("exit", 26), True),
        Workload("rust-release", "held-out", BENCH,
                 (), ("version", None), run_with=BENCH / "rg" / "run-with"),
        Workload("shared-dso", "held-out", BENCH / "dso-rel", dso,
                 ("dso", expected(BENCH / "dso-rel" / "score.expected"))),
        Workload("rustc-driver", "held-out", BENCH, (), ("rustc-driver", None),
                 run_with=RUSTC_DRIVER / "run-with",
                 capture_tool="scripts/bench-rustc.py save"),
        Workload("zed-debug", "held-out", BENCH, (), ("help", None),
                 run_with=ZED_DEBUG / "run-with",
                 capture_tool="scripts/bench-apps.py build --app zed-debug, then save"),
        Workload("bevy-dylib", "held-out", BENCH, (), ("bevy-dylib", None),
                 run_with=BEVY_DYLIB / "run-with",
                 capture_tool="scripts/bench-apps.py build --app bevy-dylib, then save"),
        Workload("mold-debug", "held-out", BENCH, (), ("version", None),
                 run_with=MOLD_DEBUG / "run-with",
                 capture_tool="scripts/bench-apps.py build --app mold-debug, then save"),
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
    if not (MOLD_REPO / "Cargo.toml").is_file():
        raise SystemExit(
            f"scorecard: no Mold checkout at {MOLD_REPO}; run scripts/setup.sh"
        )
    bald_source_before = bench_manifest.source_tree_fingerprint(ROOT)
    run_checked([str(ROOT / "scripts" / "bench-setup.sh")], env=env)
    run_checked([str(ROOT / "scripts" / "build-release.sh")], env=env)
    bald_source_after = bench_manifest.source_tree_fingerprint(ROOT)
    if bald_source_before != bald_source_after:
        raise SystemExit("scorecard: Bald source tree changed while artifacts were built")
    for workload in workload_matrix():
        if workload.run_with is None:
            continue
        if not workload.run_with.is_file():
            raise SystemExit(
                f"scorecard: missing held-out capture {workload.run_with}; "
                f"capture it with {workload.capture_tool}"
            )
        try:
            rwargs.load(str(workload.run_with))
        except (OSError, ValueError) as error:
            raise SystemExit(
                f"scorecard: unusable held-out capture {workload.run_with}: {error}"
            ) from error
        captured, host = capture_machine(workload.run_with), HOST_MACHINES.get(platform.machine())
        if captured is not None and host is not None and captured != host:
            raise SystemExit(
                f"scorecard: held-out capture {workload.run_with} is for ELF machine "
                f"{captured}, not this {platform.machine()} host; capture it here with "
                f"{workload.capture_tool}"
            )
    if not BALD.is_file() or not BALD_STAMP.is_file():
        raise SystemExit("scorecard: release Bald build or its stamp is missing")
    if BALD.stat().st_mtime_ns > BALD_STAMP.stat().st_mtime_ns:
        raise SystemExit("scorecard: Bald binary is newer than its build stamp; "
                         "run scripts/build-release.sh")
    # Every rival is a plain release build too: no profile-guided
    # optimisation on either side of a comparison.
    fingerprints = {}
    for name, repo, binary, excluded in (
        ("wild", WILD_REPO, WILD, (WILD_REPO / "target",)),
        ("mold", MOLD_REPO, MOLD,
         (MOLD_REPO / "target",)),
    ):
        linker_env = dict(env)
        linker_env.update({
            f"BALD_{name.upper()}_REPO": str(repo),
        })
        before = bench_manifest.source_tree_fingerprint(repo, excluded_roots=excluded)
        run_checked([str(ROOT / "scripts" / "build-reference-linker.sh"), name],
                    env=linker_env)
        after = bench_manifest.source_tree_fingerprint(repo, excluded_roots=excluded)
        if before != after:
            raise SystemExit(
                f"scorecard: {name.capitalize()} source tree changed while its artifact was built"
            )
        if not binary.is_file():
            raise SystemExit(f"scorecard: {name.capitalize()} binary missing after build: {binary}")
        fingerprints[name] = after
    return {
        "bald_source_sha256": bald_source_after,
        "wild_source_sha256": fingerprints["wild"],
        "mold_source_sha256": fingerprints["mold"],
    }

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
    parent = bench_manifest.current_cgroup()
    if parent is None:
        raise SystemExit("scorecard: cgroup v2 is required")
    needed = ("cgroup.procs", "cpu.stat")
    missing = [name for name in needed if not (parent / name).exists()]
    if missing or not os.access(parent, os.W_OK):
        raise SystemExit("scorecard: delegated cgroup CPU/memory accounting is required; "
                         f"missing={missing}, parent={parent}")
    return parent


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

    Sampling starts only once a member has execed the linker: before that the
    child is a copy of this Python harness (a false ~13 MiB floor).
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
    binaries = {"bald": BALD, "wild": WILD, "mold": MOLD}
    binary = binaries[linker]
    cmd = [str(binary)]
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
                               env=bench_env.cold_link_environment())
            if p.returncode != value:
                return False
            return kind == "exit" or elf_section_count(out) >= CUSTOM_SECTION_COUNT
        if kind == "version":
            p = subprocess.run([str(out), "--version"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30,
                               env=bench_env.cold_link_environment())
            return p.returncode == 0
        if kind == "help":
            # Zed declines to run as root unless told to.
            p = subprocess.run([str(out), "--help"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30,
                               env=dict(bench_env.cold_link_environment(), ZED_ALLOW_ROOT="true"))
            return p.returncode == 0
        if kind == "rustc-driver":
            return rustc_driver_loads(out)
        if kind == "bevy-dylib":
            return saved_library_loads(out, BEVY_DYLIB, "runtime/libstd-*.so")
        if kind == "dso":
            probe = ("import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); "
                     "f=lib.score; f.restype=ctypes.c_uint; "
                     "raise SystemExit(0 if f()==int(sys.argv[2]) else 1)")
            p = subprocess.run([sys.executable, "-c", probe, str(out), str(value)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30, env=bench_env.cold_link_environment())
            return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    raise AssertionError(kind)


# ELF machine numbers of the hosts a capture can be made on.
HOST_MACHINES = {"x86_64": 62, "aarch64": 183, "riscv64": 243}


def capture_machine(run_with: Path) -> int | None:
    """The ELF machine of a capture's first object file: each capture is a
    native link of the host it was made on, and a row must link and run its
    own architecture's output."""
    for argument in rwargs.argv(str(run_with), [], "/dev/null"):
        path = Path(argument)
        if path.suffix == ".o" and path.is_file():
            with path.open("rb") as source:
                header = source.read(20)
            if header[:4] == b"\x7fELF" and len(header) == 20:
                return int.from_bytes(header[18:20], "little" if header[5] == 1 else "big")
    return None


def rustc_driver_loads(out: Path) -> bool:
    """Load a linked librustc_driver with its LLVM and resolve the export
    the capture recorded. The driver's initial-exec TLS needs static TLS
    room that a process loading it late only has when glibc reserves it."""
    return saved_library_loads(out, RUSTC_DRIVER, "**/libLLVM*.so",
                               GLIBC_TUNABLES="glibc.rtld.optional_static_tls=1048576")


def saved_library_loads(out: Path, saved: Path, dependency: str, **extra_env: str) -> bool:
    """Load a linked shared library with the library its save holds at the
    `dependency` glob, and resolve the export the save recorded."""
    found = sorted(saved.glob(dependency))
    export = (saved / "export").read_text().strip()
    if not found or not export:
        return False
    env = dict(bench_env.cold_link_environment(), LD_LIBRARY_PATH=str(found[0].parent), **extra_env)
    probe = "import ctypes,sys; getattr(ctypes.CDLL(sys.argv[1]), sys.argv[2])"
    p = subprocess.run([sys.executable, "-c", probe, str(out), export],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=60, env=env)
    return p.returncode == 0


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


def build_env() -> dict[str, str]:
    """Remove ambient compiler choices while preserving tool/cache locations."""
    env = bench_env.cold_link_environment()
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
    plugins, or members of thin archives.
    """
    OUTD.mkdir(parents=True, exist_ok=True)
    arms = {}
    for linker in LINKERS:
        out = OUTD / f"manifest.{wl.name}.{linker}"
        cache = Path(str(out) + ".bald-cache")
        trace = OUTD / f"manifest.{wl.name}.{linker}.strace"
        for path in (out, cache, trace):
            path.unlink(missing_ok=True)
        shutil.rmtree(f"{out}.bald-cache.d", ignore_errors=True)
        traced_argv = command(linker, wl, out, None)
        try:
            returncode, stderr, paths = bench_manifest.trace_command_inputs(
                traced_argv,
                cwd=wl.cwd,
                environment=bench_env.cold_link_environment(),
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
        shutil.rmtree(f"{out}.bald-cache.d", ignore_errors=True)
    combined = hashlib.sha256()
    combined.update(b"bald.scorecard-input-arms\0")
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
        """Prepare a small cgroup-joined launcher, arm sampling, then exec.

        A ready/go pipe holds the child until the sampler runs, so short links
        are observed. The small shell avoids charging the Python image's
        teardown to the linker.
        """
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        try:
            child = bench_exec.launch(
                argv, cwd=cwd, environment=env, stderr=stderr_fd,
                ready_fd=ready_w, go_fd=go_r, cgroup=cgroup,
            )
        except OSError:
            for fd in (ready_r, ready_w, go_r, go_w):
                os.close(fd)
            raise
        pid = child.pid

        os.close(ready_w)
        os.close(go_r)
        ready = os.read(ready_r, 1)
        os.close(ready_r)
        if ready != b"R":
            os.close(go_w)
            _, status = os.waitpid(pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            return (
                os.waitstatus_to_exitcode(status), 0.0, 0.0, False,
                0, 0, 0, 0, None, None,
            )

        # Subtract the launcher's cgroup-join and pipe setup. Wall
        # starts at the ready/go boundary below; CPU must start there too.
        before_total, before_user, before_system = bench_manifest.cgroup_cpu_usec(cgroup)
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
            _, status = os.waitpid(pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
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
        os.write(go_w, b"G\n")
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
        child.returncode = os.waitstatus_to_exitcode(status)
        drained = bench_manifest.drain_cgroup(cgroup)
        if not drained:
            kill = cgroup / "cgroup.kill"
            if kill.exists():
                kill.write_text("1")
                bench_manifest.drain_cgroup(cgroup)
        completion_ms = (time.perf_counter() - start) * 1000.0
        total, user, system = bench_manifest.cgroup_cpu_usec(cgroup)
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
        bench_exec.remove_output(out)
        argv = command(linker, wl, out, threads)
        env = bench_env.cold_link_environment()

        with tempfile.TemporaryFile(mode="w+") as err:
            (rc, wall_ms, completion_ms, drained, total, user, system,
             peak_rss, cgroup_memory_start, cgroup_memory_peak) = self.fork_exec(
                 argv, wl.cwd, env, cgroup, err.fileno())
            err.seek(0)
            stderr = err.read()

        output_ok = rc == 0 and verify_output(wl, out)
        ok = rc == 0 and drained and peak_rss > 0 and output_ok
        output_mib = out.stat().st_size / (1024 * 1024) if out.exists() else 0.0
        if ok:
            bench_exec.remove_output(out)
        try:
            remove_cgroup(cgroup)
        except RuntimeError as error:
            raise SystemExit(f"scorecard: {error}") from error
        if not ok:
            rendered = shlex.join(argv)
            raise SystemExit(f"scorecard: {linker} {wl.name} failed verification\n"
                             f"returncode={rc}, drained={drained}, "
                             f"peak_rss={peak_rss}, output_verified={output_ok}\n"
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
    bald: list[Sample], competitor: list[Sample], level: float = 1 - FINAL_ALPHA
) -> tuple[float, float, float]:
    """Competitor/Bald paired geometric mean and its Student-t interval."""
    return bench_stats.paired_ratio(
        [sample.wall_ms for sample in bald],
        [sample.wall_ms for sample in competitor],
        level=level,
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
    arm_orders = []
    while len(arm_orders) < rounds:
        block = bench_stats.balanced_arm_orders(
            LINKERS, min(ROUND_BLOCK, rounds - len(arm_orders)),
            f"{wl.name}:{label}:{len(arm_orders) // ROUND_BLOCK}",
        )
        for i, order in enumerate(block, start=len(arm_orders)):
            for linker in order:
                # Not while another process keeps the host busy (see bench_host).
                bench_host.wait_for_quiet_host()
                rows[linker].append(runner.run(linker, wl, f"{label}-{i}", threads))
        arm_orders += block
        alpha = INTERIM_ALPHA.get(len(arm_orders))
        if len(arm_orders) < rounds and alpha and all(
            bench_stats.verdict(paired_speedup(
                rows["bald"], rows[competitor], bench_stats.interim_level(alpha)
            )) in ("win", "loss")
            for competitor in COMPETITORS
        ):
            break
    comparisons = {}
    for competitor in COMPETITORS:
        speedup, low, high = paired_speedup(rows["bald"], rows[competitor])
        comparisons[competitor] = {
            "speedup_over_bald": speedup,
            "ci": [low, high],
            "ci_level": 1 - FINAL_ALPHA,
            "verdict": bench_stats.verdict((speedup, low, high)),
            "p": bench_stats.one_sided_p(
                [sample.wall_ms for sample in rows["bald"]],
                [sample.wall_ms for sample in rows[competitor]],
            ),
            "estimand": bench_stats.ESTIMAND.replace(
                "B_wall/A_wall", f"{competitor.title()}_wall/Bald_wall"
            ),
        }
    result = {
        "workload": wl.name,
        "population": wl.population,
        "threads": threads,
        "rounds": len(arm_orders),
        "max_rounds": rounds,
        "arm_orders": [list(order) for order in arm_orders],
        **{linker: sample_summary(rows[linker]) for linker in LINKERS},
        "comparisons": comparisons,
    }
    return result


def print_cell(row: dict) -> None:
    bald = row["bald"]
    for competitor in COMPETITORS:
        contender = row[competitor]
        comparison = row["comparisons"][competitor]
        low, high = comparison["ci"]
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
    return result


def headline_family_verdicts(rows: list[dict], alpha: float = 0.05) -> dict:
    """Spend across stopping looks and adjust both directions jointly."""
    budgets = {**INTERIM_ALPHA, HEADLINE_ROUNDS: FINAL_ALPHA}
    total = sum(budgets.values())
    comparisons = []
    for row in rows:
        look = row["rounds"]
        if row["max_rounds"] != HEADLINE_ROUNDS or look not in budgets:
            raise ValueError("headline stopped outside its predeclared looks")
        for value in row["comparisons"].values():
            value["family_p"] = {
                direction: min(1.0, p * total / budgets[look])
                for direction, p in value["p"].items()
            }
            comparisons.append(value)
    rejected = bench_stats.holm([
        value["family_p"][direction]
        for value in comparisons for direction in ("win", "loss")
    ], alpha)
    wins = losses = 0
    for value, win, loss in zip(comparisons, rejected[::2], rejected[1::2]):
        win = win and value["verdict"] == "win"
        loss = loss and value["verdict"] == "loss"
        value["family_verdict"] = "win" if win else "loss" if loss else "not established"
        wins += win
        losses += loss
    return {
        "alpha": alpha, "method": "look-spending/joint-directions.v1",
        "look_weights": {str(n): budget / total for n, budget in budgets.items()},
        "requires_individual_verdict": True,
        "comparisons": len(comparisons), "wins": wins, "losses": losses,
    }


def main() -> int:
    if len(sys.argv) != 1:
        raise SystemExit("usage: scripts/bench-scorecard.py  (the canonical matrix has no options)")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    output_filesystem = filesystem_type(OUTD)
    if output_filesystem in ("tmpfs", "ramfs"):
        raise SystemExit(f"scorecard: {OUTD} is on {output_filesystem}; the canonical "
                         "matrix times outputs on a disk-backed filesystem")
    try:
        output_space = bench_host.assert_output_space(OUTD)
    except RuntimeError as error:
        raise SystemExit(f"scorecard: {error}") from error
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
        "output_filesystem": output_filesystem,
        "output_space_start": output_space,
        "load_average_start": list(os.getloadavg()),
        "host_controls_start": host_controls(),
        "bald_rustc": subprocess.run(["rustc", "--version", "--verbose"], capture_output=True,
                                     text=True, check=True).stdout.strip(),
        "wild_rustc": subprocess.run(["rustup", "run", reference_toolchain(), "rustc", "--version", "--verbose"],
                                     capture_output=True, text=True, check=True).stdout.strip(),
        "bald_git": git_identity(ROOT),
        "bald_source_sha256": preparation["bald_source_sha256"],
        "bald_sha256": sha256(BALD),
        "wild_git": git_identity(WILD_REPO),
        "wild_source_sha256": preparation["wild_source_sha256"],
        "wild_sha256": sha256(WILD),
        "mold_compiler": subprocess.run(
            ["rustup", "run", reference_toolchain(), "rustc", "-Vv"], capture_output=True,
                                   text=True, check=True).stdout.strip(),
        "mold_git": git_identity(MOLD_REPO),
        "mold_source_sha256": preparation["mold_source_sha256"],
        "mold_sha256": sha256(MOLD),
        "protocol": ("small-shell ready/go direct exec; source-bound plain release builds, "
                     "no PGO for any linker; "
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
                "omitted: Wild and Mold expose no compatible incremental-link mode"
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
                bench_env.cold_link_environment()
            ),
            "build_environment_sha256": bench_manifest.environment_fingerprint(build_env()),
        },
        "input_fingerprints": {
            name: manifest["sha256"]
            for name, manifest in resolved_manifests.items()
        },
        "resolved_input_manifests": resolved_manifests,
    }
    print("\n== provenance ==")
    for key in ("timestamp_utc", "host", "kernel", "machine", "cpu", "available_cpus",
                "cpu_affinity", "output_directory", "output_filesystem", "load_average_start",
                "bald_rustc", "wild_rustc", "mold_compiler",
                "bald_git", "bald_source_sha256", "bald_sha256",
                "wild_git", "wild_source_sha256", "wild_sha256",
                "mold_git", "mold_source_sha256", "mold_sha256"):
        print(f"{key:>18}: {provenance[key]}")
    print(f"{'protocol':>18}: {provenance['protocol']}")
    print(" input fingerprints:")
    for name, fingerprint in provenance["input_fingerprints"].items():
        print(f"   {name:<17} {fingerprint}")

    runner = Runner()
    print(f"\n== matched cold full-link headline standings "
          f"(up to {HEADLINE_ROUNDS} balanced rounds; threads={HEADLINE_THREADS}) ==")
    print("memory: cgroup memory.peak when complete; otherwise sampled aggregate RSS")
    print("workload          set      rival bald med/min  rival med/min  R/B speedup 96.5% CI"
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
    scale_names = ("w8-gc", "w10-rust-dbg", "rust-release", "rustc-driver", "cxx-release",
                   "archive-100")
    print(f"\n== native-default cold full-link policy diagnostic "
          f"(up to {SCALING_ROUNDS} balanced rounds) ==")
    print("workload          threads rival  bald median  rival median  paired Rival/Bald [96.5% CI]")
    default_policy = []
    for name in scale_names:
        row = benchmark_cell(
            runner, by_name[name], SCALING_ROUNDS, None, "native-default"
        )
        default_policy.append(row)
        for competitor in COMPETITORS:
            comparison = row["comparisons"][competitor]
            low, high = comparison["ci"]
            print(f"{name:<17} {'native':>7} {competitor:<5} "
                  f"{row['bald']['wall_median_ms']:11.2f} "
                  f"{row[competitor]['wall_median_ms']:12.2f} "
                  f"{comparison['speedup_over_bald']:10.3f} "
                  f"[{low:5.3f},{high:5.3f}]")

    thread_counts = tuple(dict.fromkeys((1, HEADLINE_THREADS, cpus)))
    print(f"\n== matched cold full-link thread scaling "
          f"(up to {SCALING_ROUNDS} balanced rounds at endpoints; "
          f"{HEADLINE_ROUNDS}-round headline rows reused at "
          f"{HEADLINE_THREADS}; threads={thread_counts}) ==")
    print("workload          threads rival  bald median  rival median  paired Rival/Bald [96.5% CI]")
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
                low, high = comparison["ci"]
                print(f"{name:<17} {threads:>7} {competitor:<5} "
                      f"{row['bald']['wall_median_ms']:11.2f} "
                      f"{row[competitor]['wall_median_ms']:12.2f} "
                      f"{comparison['speedup_over_bald']:10.3f} "
                      f"[{low:5.3f},{high:5.3f}]")

    assert_manifest_inputs_unchanged(list(resolved_manifests.values()))
    provenance["load_average_end"] = list(os.getloadavg())
    provenance["host_controls_end"] = host_controls()
    print(f"  load_average_end: {provenance['load_average_end']}")
    # Suite-wide claims ("wins every row") at a 5% family-wise error rate.
    headline_family = headline_family_verdicts(standings)
    print(f"family-wise (look spending + joint Holm, 5%): {headline_family['wins']} "
          f"of {headline_family['comparisons']} headline comparisons are wins, "
          f"{headline_family['losses']} losses")
    report = {"schema": "bald.performance-scorecard",
              "provenance": provenance, "standings": standings,
              "headline_family": headline_family,
              "population_summaries": population_summaries,
              "default_policy": default_policy,
              "scaling": scaling}
    RESULT_JSON.write_text(json.dumps(report, indent=2) + "\n")
    print(f"\nscorecard JSON: {RESULT_JSON}")
    print("scope: this host only; broad superiority requires the identical command on another CPU family.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
