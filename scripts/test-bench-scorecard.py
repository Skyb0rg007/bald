#!/usr/bin/env python3
"""Focused accounting-boundary checks for the canonical scorecard."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
from pathlib import Path


def load_scorecard():
    path = Path(__file__).with_name("bench-scorecard.py")
    spec = importlib.util.spec_from_file_location("bench_scorecard", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves postponed annotations through sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def main() -> None:
    scorecard = load_scorecard()
    saved = dict(os.environ)
    try:
        os.environ.update({
            "MAKEFLAGS": "--jobserver-auth=3,4",
            "CARGO_MAKEFLAGS": "--jobserver-auth=5,6",
            "BALD_CACHE": "1",
            "BALD_THREADS": "7",
            "WILD_THREADS": "9",
            "MIMALLOC_PURGE_DELAY": "0",
            "LD_PRELOAD": "/does/not/exist.so",
        })
        environment = scorecard.linker_env(False)
        for key in (
            "MAKEFLAGS", "CARGO_MAKEFLAGS", "BALD_THREADS", "WILD_THREADS",
            "MIMALLOC_PURGE_DELAY", "LD_PRELOAD",
        ):
            assert key not in environment
        assert environment["BALD_CACHE"] == "0"
        incremental_environment = scorecard.linker_env(True)
        assert "BALD_CACHE" not in incremental_environment
    finally:
        os.environ.clear()
        os.environ.update(saved)

    try:
        parent = scorecard.parent_cgroup()
        cgroup = parent / f"bscore-test-{os.getpid()}"
        cgroup.mkdir()
    except (OSError, SystemExit) as error:
        print(f"skipping: delegated cgroup unavailable ({error})")
        print("bench-scorecard: environment accounting OK")
        return

    try:
        with tempfile.TemporaryFile() as error_file:
            result = scorecard.Runner.fork_exec(
                ["/bin/sleep", "0.02"],
                Path("/"),
                scorecard.linker_env(False),
                cgroup,
                error_file.fileno(),
            )
        rc, wall_ms, drained, cpu_us, _, _, peak_rss = result
        assert rc == 0 and drained
        assert 10.0 <= wall_ms < 1000.0, wall_ms
        assert 0 < peak_rss < 8 * 1024 * 1024, peak_rss
        # This catches charging the forked Python child's setup to the sample.
        assert cpu_us < 20_000, cpu_us
    finally:
        kill = cgroup / "cgroup.kill"
        if (cgroup / "cgroup.procs").read_text().strip() and kill.exists():
            kill.write_text("1")
            scorecard.drain(cgroup)
        scorecard.remove_cgroup(cgroup)

    print("bench-scorecard: OK")


if __name__ == "__main__":
    main()
