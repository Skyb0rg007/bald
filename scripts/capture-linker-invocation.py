#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Untimed compiler-probe shim: record the final linker's argv, then exec it.

This is an implementation detail of bench-captured-apps.py.  The compiler
driver is needed once to expand its implicit startup files, libraries and LTO
plugin options.  It is not part of the timed link: subsequent samples execute
the recorded linker command directly.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path


CAPTURE_ENV_EXACT = {
    "COLLECT_GCC",
    "COLLECT_GCC_OPTIONS",
    "COLLECT_LTO_WRAPPER",
    "COMPILER_PATH",
    "GCC_EXEC_PREFIX",
    "LIBRARY_PATH",
    "OFFLOAD_TARGET_DEFAULT",
    "OFFLOAD_TARGET_NAMES",
}


def main() -> int:
    real_text = os.environ.get("BALD_CAPTURE_LINKER_REAL")
    record_dir_text = os.environ.get("BALD_CAPTURE_LINKER_RECORD_DIR")
    if not real_text or not record_dir_text:
        print(
            "capture-linker-invocation: BALD_CAPTURE_LINKER_REAL and "
            "BALD_CAPTURE_LINKER_RECORD_DIR are required",
            file=sys.stderr,
        )
        return 2
    real = Path(real_text).resolve()
    record_dir = Path(record_dir_text)
    if not real.is_file() or not os.access(real, os.X_OK):
        print(f"capture-linker-invocation: linker is not executable: {real}", file=sys.stderr)
        return 2

    record_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "argv": sys.argv[1:],
        "cwd": os.getcwd(),
        # GCC's LTO wrapper consumes these driver-generated values.  Record
        # only the compiler protocol, not the caller's arbitrary environment.
        "environment": {
            name: value
            for name, value in os.environ.items()
            if name in CAPTURE_ENV_EXACT
        },
    }
    path = record_dir / f"linker-{os.getpid()}.json"
    path.write_text(json.dumps(record, sort_keys=True) + "\n")

    environment = os.environ.copy()
    environment.pop("BALD_CAPTURE_LINKER_REAL", None)
    environment.pop("BALD_CAPTURE_LINKER_RECORD_DIR", None)
    trace_path = environment.pop("BALD_CAPTURE_LINKER_TRACE", None)
    if trace_path is not None:
        tracer = shutil.which("strace")
        if tracer is None:
            print("capture-linker-invocation: strace is required", file=sys.stderr)
            return 2
        os.execve(
            tracer,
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
                trace_path,
                "--",
                str(real),
                *sys.argv[1:],
            ],
            environment,
        )
    os.execve(real, [str(real), *sys.argv[1:]], environment)
    raise AssertionError("execve returned")


if __name__ == "__main__":
    raise SystemExit(main())
