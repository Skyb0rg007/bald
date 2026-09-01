#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay one compiler capture through a selected linker directory.

This is the companion to ``route-capture-compiler.py``.  It removes the
capture's original output and compiler-driver linker selection, supplies a
GCC-compatible ``-B`` linker directory, appends caller-supplied arguments,
changes to the captured working directory, and replaces itself with the
recorded compiler.  It is designed to be the command passed to
``route-production-sweep.py --compiler-driver``; that harness supplies Bald
controls and a fresh output on every invocation.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def replay_arguments(arguments: list[str]) -> list[str]:
    """Remove options that the replay harness must replace.

    Modern rustc passes both a sysroot ``-B.../gcc-ld`` directory and
    ``-fuse-ld=lld`` to GCC.  Merely prepending the experiment's ``-B`` path
    leaves those later options authoritative and silently replays through
    rust-lld instead of the selected linker.
    """
    result: list[str] = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument == "-o" and index + 1 < len(arguments):
            index += 2
            continue
        if argument.startswith("-o") and len(argument) > 2:
            index += 1
            continue
        if argument in {"-B", "-fuse-ld"} and index + 1 < len(arguments):
            index += 2
            continue
        if argument.startswith("-B") and len(argument) > 2:
            index += 1
            continue
        if argument.startswith("-fuse-ld="):
            index += 1
            continue
        result.append(argument)
        index += 1
    return result


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--linker-dir", type=Path, required=True)
    parser.add_argument("argument", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.argument and args.argument[0] == "--":
        args.argument.pop(0)
    return args


def main() -> int:
    args = parse_args()
    with args.capture.open(encoding="utf-8") as source:
        capture = json.load(source)
    if capture.get("schema") != "bald.compiler-capture":
        raise RuntimeError("capture has an unexpected schema")

    compiler = Path(capture["compiler"])
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        raise RuntimeError(f"recorded compiler is not executable: {compiler}")
    linker_dir = args.linker_dir.resolve()
    if not (linker_dir / "ld").exists() and not (linker_dir / "ld.lld").exists():
        raise RuntimeError(f"linker directory contains no ld entry: {linker_dir}")

    captured_arguments = capture.get("arguments")
    if not isinstance(captured_arguments, list) or not all(
        isinstance(value, str) for value in captured_arguments
    ):
        raise RuntimeError("capture arguments are malformed")
    command = [
        str(compiler),
        f"-B{linker_dir}",
        *replay_arguments(captured_arguments),
        *args.argument,
    ]
    os.chdir(capture["cwd"])
    os.execvpe(str(compiler), command, os.environ)
    raise AssertionError("execvpe returned")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, RuntimeError, TypeError, json.JSONDecodeError) as error:
        print(f"route-replay-compiler: {error}", file=sys.stderr)
        raise SystemExit(1)
