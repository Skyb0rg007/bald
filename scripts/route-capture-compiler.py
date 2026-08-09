#!/usr/bin/env python3
"""Transparently record compiler-driver argv for routing experiments.

Set ``BALD_CAPTURE_COMPILER`` to the real compiler and
``BALD_CAPTURE_DIR`` to an external record directory, then use this script as
``CC``, ``CXX``, or Cargo's target linker.  Each invocation writes one atomic
JSON record before replacing itself with the real compiler.  Successful build
completion is therefore the status check; the records intentionally contain
no source contents or environment values.

The recorded compiler argv can be replayed by
``route-production-sweep.py --compiler-driver`` after removing its original
``-o`` output pair and placing Bald at the front of the compiler's linker
search path.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def output_path(arguments: list[str]) -> str | None:
    output: str | None = None
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument == "-o" and index + 1 < len(arguments):
            output = arguments[index + 1]
            index += 2
            continue
        if argument.startswith("-o") and len(argument) > 2:
            output = argument[2:]
        index += 1
    return output


def is_link(arguments: list[str], output: str | None) -> bool:
    compile_only = {"-c", "-E", "-S", "-M", "-MM", "-fsyntax-only"}
    return output is not None and not any(arg in compile_only for arg in arguments)


def write_record(directory: Path, record: dict[str, object]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    prefix = f"compiler-{time.time_ns()}-{os.getpid()}"
    for suffix in range(1000):
        path = directory / f"{prefix}-{suffix}.json"
        try:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError:
            continue
        with os.fdopen(descriptor, "w", encoding="utf-8") as destination:
            json.dump(record, destination, sort_keys=True)
            destination.write("\n")
        return path
    raise RuntimeError("could not allocate a unique compiler-capture record")


def main() -> int:
    real_text = os.environ.get("BALD_CAPTURE_COMPILER")
    directory_text = os.environ.get("BALD_CAPTURE_DIR")
    if not real_text or not directory_text:
        print(
            "route-capture-compiler: BALD_CAPTURE_COMPILER and "
            "BALD_CAPTURE_DIR are required",
            file=sys.stderr,
        )
        return 2

    real = Path(real_text).resolve()
    wrapper = Path(sys.argv[0]).resolve()
    if real == wrapper:
        print("route-capture-compiler: real compiler resolves to wrapper", file=sys.stderr)
        return 2
    if not real.is_file() or not os.access(real, os.X_OK):
        print(f"route-capture-compiler: compiler is not executable: {real}", file=sys.stderr)
        return 2

    arguments = sys.argv[1:]
    output = output_path(arguments)
    record = {
        "schema": "bald.compiler-capture",
        "version": 1,
        "recorded_unix_ns": time.time_ns(),
        "pid": os.getpid(),
        "cwd": os.getcwd(),
        "compiler": str(real),
        "arguments": arguments,
        "output": output,
        "link": is_link(arguments, output),
    }
    write_record(Path(directory_text), record)

    environment = os.environ.copy()
    environment.pop("BALD_CAPTURE_COMPILER", None)
    environment.pop("BALD_CAPTURE_DIR", None)
    os.execve(real, [str(real), *arguments], environment)
    raise AssertionError("execve returned")


if __name__ == "__main__":
    raise SystemExit(main())
