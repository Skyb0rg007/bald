"""Reject obvious compiler interference before accepting wall-time samples."""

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
