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
                "ld.lld",
                "rust-lld",
                "lld",
            }:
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
