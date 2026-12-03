#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential ELF correctness at giant symbol-table scale.

The ordinary randomized sweep is intentionally small and fast.  This case
instead crosses Bald's giant-global threshold, mixes in exceptional ELF symbol
forms, links both an executable and a GNU-hash DSO, and runs both outputs.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
GENERATOR = ROOT / "scripts" / "gen-scale-symbols.py"
SYMBOLS = 262_144
SPECIAL = {
    "scale_absolute",
    "scale_common",
    "scale_ifunc",
    "scale_merge",
    "scale_probe",
    "scale_tls",
}


def checked(command: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"{result.stderr[-2000:]}"
        )
    return result


def symbol_digest(path: Path, dynamic: bool) -> tuple[int, str, set[str]]:
    command = ["nm", "--defined-only", "--format=posix"]
    if dynamic:
        command.append("--dynamic")
    command.append(str(path))
    result = checked(command)
    count = 0
    digest = hashlib.sha256()
    special = set()
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) < 2:
            continue
        name, kind = columns[0], columns[1]
        if name.startswith("scale_symbol_"):
            count += 1
            digest.update(name.encode("ascii") + b" " + kind.encode("ascii") + b"\n")
        elif name in SPECIAL:
            special.add(name)
    return count, digest.hexdigest(), special


def expect_exit_42(path: Path) -> None:
    result = subprocess.run([str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if result.returncode != 42:
        raise RuntimeError(f"{path} returned {result.returncode}, expected 42")


def expect_dso(path: Path) -> None:
    library = ctypes.CDLL(str(path))
    for name in ("scale_probe", "scale_ifunc"):
        function = getattr(library, name)
        function.restype = ctypes.c_int
        if function() != 42:
            raise RuntimeError(f"{path}: {name} did not return 42")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", type=Path, default=DEFAULT_BALD)
    args = parser.parse_args()
    required = ("cc", "ld", "nm", "readelf")
    missing = [tool for tool in required if shutil.which(tool) is None]
    if missing:
        print(f"skipping: giant ELF differential needs {', '.join(missing)}")
        print("skipping: this is a loud skip, not a pass: no scale links were compared")
        return 0
    if not os.access(args.bald, os.X_OK):
        raise SystemExit(f"build the release binary first ({args.bald} missing)")

    with tempfile.TemporaryDirectory(prefix="bald-scale-") as temporary:
        directory = Path(temporary)
        source = directory / "scale.s"
        obj = directory / "scale.o"
        checked([sys.executable, str(GENERATOR), str(source), "--symbols", str(SYMBOLS)])
        checked(["cc", "-c", "-fPIC", str(source), "-o", str(obj)])

        bald_exe, ref_exe = directory / "bald", directory / "ref"
        checked([str(args.bald), "--flavor", "ld.bfd", "--no-fork", str(obj), "-o", str(bald_exe)])
        checked(["ld", str(obj), "-o", str(ref_exe)])
        expect_exit_42(bald_exe)
        expect_exit_42(ref_exe)

        bald_dso, ref_dso = directory / "bald.so", directory / "ref.so"
        checked([
            str(args.bald), "--flavor", "ld.bfd", "--no-fork", "-shared", "--hash-style=gnu",
            str(obj), "-o", str(bald_dso),
        ])
        checked(["ld", "-shared", "--hash-style=gnu", str(obj), "-o", str(ref_dso)])
        expect_dso(bald_dso)
        expect_dso(ref_dso)

        for dynamic, left, right in (
            (False, bald_exe, ref_exe),
            (True, bald_dso, ref_dso),
        ):
            bald_symbols = symbol_digest(left, dynamic)
            ref_symbols = symbol_digest(right, dynamic)
            if bald_symbols != ref_symbols:
                raise RuntimeError(
                    f"symbol surfaces differ ({dynamic=}): bald={bald_symbols}, ref={ref_symbols}"
                )
            count, _digest, special = bald_symbols
            if count != SYMBOLS or special != SPECIAL:
                raise RuntimeError(
                    f"incomplete symbol surface ({dynamic=}): {count=}, {sorted(special)=}"
                )

        dynamic = checked(["readelf", "-dW", str(bald_dso)]).stdout
        if "GNU_HASH" not in dynamic or "(HASH)" in dynamic:
            raise RuntimeError("Bald DSO did not honor --hash-style=gnu")

    print(
        f"scale: {SYMBOLS} ordinary globals plus TLS/COMMON/ABS/MERGE/IFUNC; "
        "executable and GNU-hash DSO matched GNU ld and ran"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
