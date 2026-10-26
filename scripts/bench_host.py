"""Reject obvious compiler interference before accepting wall-time samples."""

import os
import time
from pathlib import Path


def assert_no_compilers():
    # This detects builds, not every possible source of host interference.
    # Keep the probe outside the timed boundary and check both sides of it.
    proc = Path("/proc")
    if not proc.is_dir():
        return
    found = []
    for process in proc.glob("[0-9]*"):
        try:
            name = (process / "comm").read_text().strip()
            if name in {
                "cargo",
                "rustc",
                "cc1",
                "cc1plus",
                "lto1",
                # The reference LLD runs as rust-lld under its flavor names.
                "ld.lld",
                "lld-link",
                "wasm-ld",
                "ld64.lld",
                "rust-lld",
                "lld",
            }:
                # Exited, unreaped children have no executable work left.
                # A stopped or sleeping compiler can resume, so reject it.
                state = (process / "stat").read_text().rsplit(")", 1)[1].split()[0]
                if state in {"Z", "X"}:
                    continue
                found.append(f"{process.name}:{name}")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            pass
    if found:
        raise RuntimeError(
            "compiler interference invalidates this timing run: " + ", ".join(found)
        )


def _cpu_times() -> tuple[int, int]:
    """(busy, total) jiffies summed over every CPU."""
    line = Path("/proc/stat").read_text().split("\n", 1)[0]
    # user nice system idle iowait irq softirq steal; guest time is already
    # counted in user.
    fields = [int(value) for value in line.split()[1:9]]
    idle = fields[3] + fields[4]
    return sum(fields) - idle, sum(fields)


def busy_cores(window: float = 0.1) -> float:
    """CPUs kept busy by other processes over `window` seconds, sampled while
    the harness itself waits between links."""
    busy, total = _cpu_times()
    time.sleep(window)
    busy_after, total_after = _cpu_times()
    if total_after == total:
        return 0.0
    return (busy_after - busy) / (total_after - total) * (os.cpu_count() or 1)


def wait_for_quiet_host(limit: float = 1.0, timeout: float = 120.0) -> float:
    """Before a timed link: wait while other processes keep more than `limit`
    CPUs busy (another build, a teardown still running), up to `timeout`
    seconds. Returns the busy CPUs last measured, for the sample's record.
    A quiet host costs one 0.1 s look."""
    deadline = time.monotonic() + timeout
    while True:
        busy = busy_cores()
        if busy <= limit or time.monotonic() > deadline:
            return busy
        time.sleep(0.5)


def assert_quiet_host(limit: float = 1.0, timeout: float = 30.0) -> float:
    """Wait outside the timer; reject a busy timeout instead of scoring it."""
    busy = wait_for_quiet_host(limit=limit, timeout=timeout)
    if busy > limit:
        raise RuntimeError(
            f"host remained busy after {timeout:g}s: {busy:.3f} CPUs > {limit:g}"
        )
    return busy


# A nearly full ext4 disk slowed fresh-output writes by 20-40% on the i9
# (2026-10-04, at 94% full): the allocator's work, not the linkers'.
MIN_FREE_FRACTION = 0.10
MIN_FREE_BYTES = 20 << 30


def assert_output_space(path: Path, minimum_free_bytes=MIN_FREE_BYTES, *, pending_bytes=0) -> dict:
    """Keep 10% and the byte reserve free after a pending output is written."""
    space = os.statvfs(path)
    free = space.f_bavail * space.f_frsize
    total = space.f_blocks * space.f_frsize
    if minimum_free_bytes < 0:
        raise ValueError("minimum free space must be nonnegative")
    if pending_bytes < 0:
        raise ValueError("pending output size must be nonnegative")
    remaining = free - pending_bytes
    if remaining < minimum_free_bytes or remaining < total * MIN_FREE_FRACTION:
        raise RuntimeError(
            f"{path}: only {free >> 30} GiB of {total >> 30} GiB free; output timings need "
            f"{MIN_FREE_FRACTION:.0%} and {minimum_free_bytes / (1 << 30):g} GiB free "
            f"after writing {pending_bytes / (1 << 30):g} GiB"
        )
    return {"free_bytes": free, "total_bytes": total, "pending_bytes": pending_bytes}
