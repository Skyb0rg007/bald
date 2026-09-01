#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused checks for compiler-capture replay argument rewriting."""

from __future__ import annotations

import importlib.util
from pathlib import Path


SCRIPT = Path(__file__).with_name("route-replay-compiler.py")
SPEC = importlib.util.spec_from_file_location("route_replay_compiler", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {SCRIPT}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def main() -> None:
    rewrite = MODULE.replay_arguments
    assert rewrite(
        [
            "-B/sysroot/gcc-ld",
            "-fuse-ld=lld",
            "-Wl,-Bdynamic",
            "first.o",
            "-o",
            "old-output",
        ]
    ) == ["-Wl,-Bdynamic", "first.o"]
    assert rewrite(
        ["-B", "/sysroot/gcc-ld", "-fuse-ld", "lld", "-oold", "second.o"]
    ) == ["second.o"]
    print("route-replay-compiler: OK")


if __name__ == "__main__":
    main()
