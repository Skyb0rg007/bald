#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused checks for compiler-capture replay argument rewriting."""

from __future__ import annotations

from script_support import load_script


MODULE = load_script("route-replay-compiler.py")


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
