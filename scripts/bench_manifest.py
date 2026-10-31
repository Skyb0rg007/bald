"""Content-addressed provenance helpers for benchmark artifacts and inputs."""

from __future__ import annotations

import functools
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Iterable, Sequence
from pathlib import Path


_FILE_DIGESTS: dict[str, tuple[tuple[int, int, int, int, int], str]] = {}
_STRACE_RESULT = re.compile(r"= [0-9]+<(.+)>$")
_PSEUDO_FILESYSTEMS = ("/proc/", "/sys/")
# Timestamps come from a coarse kernel clock, so two same-size writes a few
# milliseconds apart can leave a file's identity unchanged. Only cache files
# whose last change is older than this.
_RACY_WINDOW_NS = 2_000_000_000


def _stat_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def load_digest_cache(path: Path) -> None:
    """Seed the digest cache from a previous run's verified hashes.

    An entry is reused only while the file keeps its device, inode, size,
    mtime and ctime. Any write updates ctime, which an unprivileged process
    cannot set back, and `sha256` only caches files whose ctime is older than
    the timestamp granularity, so an unchanged identity proves unchanged
    content.
    """
    try:
        entries = json.loads(gzip.decompress(path.read_bytes()))
    except (OSError, ValueError):
        return
    for name, (identity, digest) in entries.items():
        _FILE_DIGESTS.setdefault(name, (tuple(identity), digest))


def save_digest_cache(path: Path) -> None:
    entries = {name: [list(identity), digest] for name, (identity, digest) in _FILE_DIGESTS.items()}
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(gzip.compress(json.dumps(entries).encode(), mtime=0))
    temporary.replace(path)


@functools.lru_cache(maxsize=None)
def _real_directory(directory: str) -> str:
    parent, name = os.path.split(directory)
    if not name or name in (".", "..") or os.path.islink(directory):
        return os.path.realpath(directory)
    return os.path.join(_real_directory(parent), name)


def _resolve(path: str) -> str:
    # Path.resolve checks every component in Python; for a corpus of 200k
    # inputs that took minutes. A path whose last component is not a link
    # resolves to its resolved parent plus that name, so each directory is
    # checked once.
    path = os.path.abspath(path)
    directory, name = os.path.split(path)
    if not name or os.path.islink(path):
        return os.path.realpath(path)
    return os.path.join(_real_directory(directory), name)


def cached_digest(path: str, metadata: os.stat_result) -> str | None:
    """The verified digest of `path`, whose current `metadata` the caller
    read, if its identity is unchanged since it was hashed."""
    cached = _FILE_DIGESTS.get(_resolve(path))
    if cached is not None and cached[0] == _stat_identity(metadata):
        return cached[1]
    return None


def sha256(path: Path, *, fresh: bool = False) -> str:
    """Hash a file, caching only while its kernel identity remains unchanged."""
    path = Path(_resolve(path))
    for _ in range(3):
        before = path.stat()
        identity = _stat_identity(before)
        cached = _FILE_DIGESTS.get(str(path))
        if not fresh and cached is not None and cached[0] == identity:
            return cached[1]
        digest = hashlib.sha256()
        with path.open("rb") as source:
            opened = _stat_identity(os.fstat(source.fileno()))
            for block in iter(lambda: source.read(1 << 20), b""):
                digest.update(block)
            after = _stat_identity(os.fstat(source.fileno()))
        try:
            path_after = _stat_identity(path.stat())
        except OSError:
            continue
        if identity == opened == after == path_after:
            value = digest.hexdigest()
            if max(identity[3], identity[4]) < time.time_ns() - _RACY_WINDOW_NS:
                _FILE_DIGESTS[str(path)] = (identity, value)
            return value
    raise RuntimeError(f"file changed while it was hashed: {path}")


def source_tree_fingerprint(
    repository: Path, *, excluded_roots: Iterable[Path] = ()
) -> str:
    """Hash the actual tracked and nonignored untracked worktree contents."""
    repository = repository.resolve()
    excluded = []
    for root in excluded_roots:
        root = root.resolve()
        try:
            excluded.append(root.relative_to(repository))
        except ValueError:
            pass

    def is_excluded(relative: Path) -> bool:
        return any(relative == root or root in relative.parents for root in excluded)

    names = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=repository,
        check=True,
        capture_output=True,
    ).stdout.split(b"\0")
    digest = hashlib.sha256()
    digest.update(b"bald.benchmark-source-tree\0")
    for raw_name in sorted(name for name in names if name):
        relative = os.fsdecode(raw_name)
        if is_excluded(Path(relative)):
            continue
        path = repository / relative
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            # A concurrent edit makes the snapshot unusable.  Include an
            # explicit tombstone so the before/after stability check fails.
            digest.update(raw_name + b"\0missing\0")
            continue
        digest.update(raw_name + b"\0")
        # File type and permission bits are both part of the actual worktree.
        # In particular, changing a build/training script's executable bit can
        # change whether the recorded recipe is runnable without changing a
        # single byte.
        digest.update(f"{metadata.st_mode & 0o177777:o}".encode() + b"\0")
        if path.is_symlink():
            digest.update(os.fsencode(os.readlink(path)))
        elif path.is_file():
            with path.open("rb") as source:
                for block in iter(lambda: source.read(1 << 20), b""):
                    digest.update(block)
        elif path.is_dir():
            # Gitlink/submodule entries are directories in the worktree.
            revision = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=path,
                check=True,
                capture_output=True,
            ).stdout.strip()
            digest.update(revision)
        digest.update(b"\0")
    return digest.hexdigest()


def parse_strace_inputs(trace: Path, excluded: Iterable[Path] = ()) -> list[Path]:
    """Extract successfully opened regular files from a ``strace -yy`` log."""
    excluded_paths = {path.resolve() for path in excluded}
    result: set[Path] = set()
    for line in trace.read_text(errors="replace").splitlines():
        match = _STRACE_RESULT.search(line)
        if match is None:
            continue
        text = match.group(1).removesuffix(" (deleted)")
        if not text.startswith("/") or text.startswith(_PSEUDO_FILESYSTEMS):
            continue
        path = Path(text)
        try:
            resolved = path.resolve(strict=True)
            if resolved in excluded_paths or not resolved.is_file():
                continue
        except OSError:
            continue
        result.add(resolved)
    return sorted(result, key=os.fspath)


def trace_command_inputs(
    command: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    trace: Path,
    excluded: Iterable[Path] = (),
    timeout: float = 300.0,
) -> tuple[int, str, list[Path]]:
    """Run an untimed command and return every regular file it successfully opens."""
    tracer = shutil.which("strace")
    if tracer is None:
        raise RuntimeError("strace is required for resolved benchmark input manifests")
    completed = subprocess.run(
        [
            tracer,
            "-f",
            "-qq",
            "-yy",
            "-s",
            "65535",
            "-e",
            "trace=open,openat,openat2",
            "-e",
            "status=successful",
            "-o",
            str(trace),
            "--",
            *command,
        ],
        cwd=cwd,
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return completed.returncode, completed.stderr, parse_strace_inputs(trace, excluded)


def file_identities(paths: Iterable[Path]) -> dict[str, dict[str, int | str]]:
    result = {}
    for path in sorted({path.resolve() for path in paths}, key=os.fspath):
        result[str(path)] = {"bytes": path.stat().st_size, "sha256": sha256(path)}
    return result


def changed_file_identities(
    identities: dict[str, dict[str, int | str]],
) -> list[str]:
    """Return paths that no longer have the recorded size and content."""
    changed = []
    for path_text, expected in sorted(identities.items()):
        path = Path(path_text)
        try:
            size = path.stat().st_size
            digest = sha256(path)
        except (OSError, RuntimeError):
            changed.append(path_text)
            continue
        if size != expected["bytes"] or digest != expected["sha256"]:
            changed.append(path_text)
    return changed


def cgroup2_root() -> Path:
    """Return the cgroup v2 mount: /sys/fs/cgroup on a unified host, or the
    `unified` hierarchy that hybrid (v1 controllers) hosts mount beneath it."""
    root = Path("/sys/fs/cgroup")
    hybrid = root / "unified"
    if not (root / "cgroup.procs").exists() and (hybrid / "cgroup.procs").exists():
        return hybrid
    return root


def current_cgroup() -> Path | None:
    """Return this process's unified cgroup directory when cgroup v2 exists."""
    try:
        entry = next(
            line for line in Path("/proc/self/cgroup").read_text().splitlines()
            if line.startswith("0::")
        )
    except (OSError, StopIteration):
        return None
    relative = entry.partition("::")[2].lstrip("/")
    return cgroup2_root() / relative


def cgroup_cpu_usec(cgroup: str | os.PathLike[str]) -> tuple[int, int, int]:
    """Return (total, user, system) CPU microseconds charged to a cgroup."""
    values: dict[str, int] = {}
    for line in (Path(cgroup) / "cpu.stat").read_text().splitlines():
        key, _, value = line.partition(" ")
        if key in ("usage_usec", "user_usec", "system_usec"):
            values[key] = int(value)
    return values["usage_usec"], values["user_usec"], values["system_usec"]


def drain_cgroup(cgroup: str | os.PathLike[str], timeout: float = 30.0) -> bool:
    """Wait until no process, including forked teardown, remains in a cgroup."""
    processes = Path(cgroup) / "cgroup.procs"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not processes.read_text().strip():
            return True
        time.sleep(0.0005)
    return False


def linux_host_controls(cgroup: Path | None = None) -> dict[str, object]:
    """Capture effective cgroup, CPU-frequency, and scheduler controls."""
    if cgroup is None:
        cgroup = current_cgroup()

    def read(path: Path) -> str | None:
        try:
            return path.read_text().strip()
        except OSError:
            return None

    cgroup_chain = []
    root = cgroup2_root()
    current = cgroup.resolve() if cgroup is not None else None
    while current is not None:
        values = {
            name.replace(".", "_"): read(current / name)
            for name in (
                "cgroup.type",
                "cpu.max",
                "cpu.pressure",
                "cpu.stat",
                "cpu.weight",
                "cpuset.cpus.effective",
                "cpuset.mems.effective",
                "io.pressure",
                "memory.events",
                "memory.high",
                "memory.max",
                "memory.pressure",
                "memory.swap.max",
                "pids.events",
                "pids.max",
            )
        }
        values["path"] = str(current)
        cgroup_chain.append(values)
        if current == root or root not in current.parents:
            break
        current = current.parent

    affinity = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None
    cpu_root = Path("/sys/devices/system/cpu")
    frequency_policies = {}
    for cpu in affinity or []:
        policy = cpu_root / f"cpu{cpu}" / "cpufreq"
        frequency_policies[str(cpu)] = {
            "policy_path": str(policy.resolve()) if policy.is_dir() else None,
            **{
                name: read(policy / name)
                for name in (
                    "scaling_driver", "scaling_governor",
                    "scaling_min_freq", "scaling_max_freq",
                    "cpuinfo_min_freq", "cpuinfo_max_freq",
                    "affected_cpus", "related_cpus",
                )
            },
        }
    governors = sorted({
        value
        for path in Path("/sys/devices/system/cpu").glob(
            "cpu[0-9]*/cpufreq/scaling_governor"
        )
        if (value := read(path)) is not None
    })
    drivers = sorted({
        value
        for path in Path("/sys/devices/system/cpu").glob(
            "cpu[0-9]*/cpufreq/scaling_driver"
        )
        if (value := read(path)) is not None
    })
    proc_stat = read(Path("/proc/stat"))
    return {
        "cgroup": str(cgroup) if cgroup is not None else None,
        "cgroup_chain_leaf_to_root": cgroup_chain,
        "cpu_affinity": affinity,
        "cpu_frequency_policies": frequency_policies,
        "cpu_online": read(Path("/sys/devices/system/cpu/online")),
        "smt_control": read(Path("/sys/devices/system/cpu/smt/control")),
        "scaling_governors": governors,
        "scaling_drivers": drivers,
        "boost": read(Path("/sys/devices/system/cpu/cpufreq/boost")),
        "intel_no_turbo": read(Path("/sys/devices/system/cpu/intel_pstate/no_turbo")),
        "amd_pstate_status": read(Path("/sys/devices/system/cpu/amd_pstate/status")),
        "clocksource": read(
            Path("/sys/devices/system/clocksource/clocksource0/current_clocksource")
        ),
        "transparent_hugepage": read(
            Path("/sys/kernel/mm/transparent_hugepage/enabled")
        ),
        "transparent_hugepage_defrag": read(
            Path("/sys/kernel/mm/transparent_hugepage/defrag")
        ),
        "buddyinfo": read(Path("/proc/buddyinfo")),
        "memory_compaction_host_counters": {
            fields[0]: int(fields[1])
            for line in (read(Path("/proc/vmstat")) or "").splitlines()
            if len(fields := line.split()) == 2
            and fields[0].startswith(("compact_", "thp_fault_"))
        },
        "memory_available": next(
            (line for line in (read(Path("/proc/meminfo")) or "").splitlines()
             if line.startswith("MemAvailable:")), None,
        ),
        "proc_stat_cpu": next(
            (line for line in (proc_stat or "").splitlines() if line.startswith("cpu ")),
            None,
        ),
        "cpu_pressure": read(Path("/proc/pressure/cpu")),
        "memory_pressure": read(Path("/proc/pressure/memory")),
        "io_pressure": read(Path("/proc/pressure/io")),
    }


def environment_fingerprint(environment: dict[str, str]) -> str:
    """Hash an effective environment without disclosing arbitrary values."""
    digest = hashlib.sha256()
    digest.update(b"bald.benchmark-environment\0")
    for name, value in sorted(environment.items()):
        digest.update(name.encode(errors="surrogateescape") + b"=")
        digest.update(value.encode(errors="surrogateescape") + b"\0")
    return digest.hexdigest()


def manifest_fingerprint(
    *, cwd: Path, argv: Sequence[str], identities: dict[str, dict[str, int | str]]
) -> str:
    digest = hashlib.sha256()
    digest.update(b"bald.resolved-input-manifest\0")
    digest.update(str(cwd.resolve()).encode(errors="surrogateescape") + b"\0")
    for argument in argv:
        digest.update(argument.encode(errors="surrogateescape") + b"\0")
    for path, identity in sorted(identities.items()):
        digest.update(path.encode(errors="surrogateescape") + b"\0")
        digest.update(str(identity["bytes"]).encode() + b"\0")
        digest.update(str(identity["sha256"]).encode() + b"\0")
    return digest.hexdigest()
