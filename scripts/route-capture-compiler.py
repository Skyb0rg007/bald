#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Transparently record compiler-driver argv for routing experiments.

Set ``BALD_CAPTURE_COMPILER`` to the real compiler and
``BALD_CAPTURE_DIR`` to an external record directory, then use this script as
``CC``, ``CXX``, or Cargo's target linker.  Each invocation writes one atomic
JSON record before replacing itself with the real compiler.  Successful build
completion is therefore the status check; the records intentionally contain
no source contents or environment values.

Set ``BALD_CAPTURE_PRESERVE`` to one or more shell globs separated by the
platform path separator (``:`` on Unix).  Globs match either the complete
output path or its basename, so a multi-binary Rust package can preserve, for
example, ``pueue-*:*pueued-*`` without depending on its target directory.

The recorded compiler argv can be replayed by
``route-production-sweep.py --compiler-driver`` after removing its original
``-o`` output pair and placing Bald at the front of the compiler's linker
search path.
"""

from __future__ import annotations

import fnmatch
import json
import os
import shutil
import subprocess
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


def should_preserve(output: str, patterns: str) -> bool:
    """Match any path-separator-delimited glob against a path or basename."""
    basename = Path(output).name
    return any(
        fnmatch.fnmatch(output, pattern) or fnmatch.fnmatch(basename, pattern)
        for pattern in patterns.split(os.pathsep)
        if pattern
    )


def copy_link_input(source: Path, destination: Path) -> None:
    """Copy one link input, materializing thin archives on the way.

    A thin archive contains paths to object files rather than the object bytes.
    Copying only that archive makes the captured replay depend on the build tree
    and, once moved, resolves relative member paths beside the copied archive.
    Repack its members into a regular archive so the capture is self-contained.
    """
    if source.suffix != ".a":
        shutil.copy2(source, destination)
        return
    with source.open("rb") as archive:
        header = archive.read(8)
    if header != b"!<thin>\n":
        shutil.copy2(source, destination)
        return

    archiver = shutil.which("ar")
    if archiver is None:
        raise RuntimeError(f"cannot preserve thin archive without ar: {source}")
    listed = subprocess.run(
        [archiver, "t", str(source)],
        check=True,
        capture_output=True,
        text=True,
    )
    members = [Path(line) for line in listed.stdout.splitlines() if line]
    if not members:
        raise RuntimeError(f"selected thin archive has no members: {source}")
    resolved = [member if member.is_absolute() else source.parent / member for member in members]
    missing = [member for member in resolved if not member.is_file()]
    if missing:
        raise RuntimeError(
            f"thin archive member does not exist: {missing[0]} (from {source})"
        )
    subprocess.run(
        [archiver, "crsP", str(destination), *(str(member) for member in resolved)],
        check=True,
        capture_output=True,
        text=True,
    )


def preserve_inputs(
    directory: Path, record_id: str, arguments: list[str]
) -> tuple[list[str], Path]:
    input_directory = directory / f"{record_id}-inputs"
    input_directory.mkdir(parents=True, exist_ok=False)
    rewritten: list[str] = []
    copied = 0
    input_suffixes = {".a", ".dylib", ".lo", ".o", ".obj", ".rlib", ".so"}
    for index, argument in enumerate(arguments):
        source = Path(argument)
        if not source.is_absolute():
            source = Path.cwd() / source
        if source.is_file() and (
            source.suffix in input_suffixes or ".so." in source.name
        ):
            destination = input_directory / f"{index:04d}-{source.name}"
            copy_link_input(source, destination)
            rewritten.append(str(destination))
            copied += 1
        else:
            rewritten.append(argument)
    if copied == 0:
        raise RuntimeError("selected link had no preservable input files")
    return rewritten, input_directory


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

    # Preserve the spelling used to select a multicall driver. Resolving
    # clang++ to clang changes the driver's language mode and omits the C++
    # runtime libraries from links even though both names reach one binary.
    real = Path(real_text)
    if not real.is_absolute():
        real = Path.cwd() / real
    real = real.absolute()
    wrapper = Path(sys.argv[0]).resolve()
    if real.resolve() == wrapper:
        print("route-capture-compiler: real compiler resolves to wrapper", file=sys.stderr)
        return 2
    if not real.is_file() or not os.access(real, os.X_OK):
        print(f"route-capture-compiler: compiler is not executable: {real}", file=sys.stderr)
        return 2

    arguments = sys.argv[1:]
    output = output_path(arguments)
    recorded_ns = time.time_ns()
    record_id = f"compiler-{recorded_ns}-{os.getpid()}"
    preserve_pattern = os.environ.get("BALD_CAPTURE_PRESERVE")
    recorded_arguments = arguments
    preserved_directory: Path | None = None
    if (
        preserve_pattern
        and output is not None
        and is_link(arguments, output)
        and should_preserve(output, preserve_pattern)
    ):
        recorded_arguments, preserved_directory = preserve_inputs(
            Path(directory_text), record_id, arguments
        )
    record = {
        "schema": "bald.compiler-capture",
        "version": 1,
        "recorded_unix_ns": recorded_ns,
        "pid": os.getpid(),
        "cwd": os.getcwd(),
        "compiler": str(real),
        "arguments": recorded_arguments,
        "original_arguments": arguments if preserved_directory is not None else None,
        "output": output,
        "link": is_link(arguments, output),
        "preserved_input_directory": (
            str(preserved_directory) if preserved_directory is not None else None
        ),
    }
    write_record(Path(directory_text), record)

    environment = os.environ.copy()
    environment.pop("BALD_CAPTURE_COMPILER", None)
    environment.pop("BALD_CAPTURE_DIR", None)
    environment.pop("BALD_CAPTURE_PRESERVE", None)
    os.execve(real, [str(real), *arguments], environment)
    raise AssertionError("execve returned")


if __name__ == "__main__":
    raise SystemExit(main())
