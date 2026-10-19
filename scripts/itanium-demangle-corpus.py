#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build or recheck the Itanium demangling corpus of bald-itanium-demangle.

The corpus (crates/bald-itanium-demangle/tests/data/libiberty.tsv.zst) pairs
each Itanium-mangled name with libiberty's spelling of it, which is what
GNU ld matches `extern "C++"` version-script patterns against. libiberty is
reached through libstdc++'s `__cxa_demangle`, which runs the same code with
the options GNU ld passes (no DMGL_VERBOSE, so `std::string` stays short);
names it rejects are paired with themselves.

    scripts/itanium-demangle-corpus.py generate -o corpus.tsv [-n N] LIB...
        Every libstdc++.so.6 name, plus N (default 9000) names sampled from
        the `_Z` names the other libraries define or reference.
    scripts/itanium-demangle-corpus.py check
        Requires the host's __cxa_demangle to still agree with the corpus.
"""

import argparse
import ctypes
import io
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "crates/bald-itanium-demangle/tests/data/libiberty.tsv.zst"

_libstdcxx = ctypes.CDLL("libstdc++.so.6")
_libc = ctypes.CDLL("libc.so.6")
_cxa = _libstdcxx.__cxa_demangle
_cxa.restype = ctypes.c_void_p
_cxa.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
_libc.free.argtypes = [ctypes.c_void_p]


def demangle(name: bytes) -> bytes:
    """libiberty's spelling of `name`, or `name` when it is rejected. Only
    `_Z` names reach it, so DMGL_TYPES (which __cxa_demangle adds) is moot."""
    if not name.startswith(b"_Z"):
        return name
    status = ctypes.c_int(0)
    pointer = _cxa(name, None, None, ctypes.byref(status))
    if not pointer:
        return name
    text = ctypes.string_at(pointer)
    _libc.free(pointer)
    return text


def names(library: str) -> set[bytes]:
    out = subprocess.run(["nm", "-D", library], capture_output=True, check=True).stdout
    found = set()
    for line in out.splitlines():
        name = line.split()[-1].split(b"@")[0]
        if name.startswith(b"_Z") and b"\t" not in name:
            found.add(name)
    return found


def generate(args) -> int:
    base = sorted(names("/usr/lib/x86_64-linux-gnu/libstdc++.so.6"))
    others = sorted(set().union(*(names(lib) for lib in args.libraries)) - set(base))
    random.seed(1)
    sample = sorted(random.sample(others, min(args.n, len(others))))
    with open(args.output, "wb") as out:
        for name in base + sample:
            out.write(name + b"\t" + demangle(name) + b"\n")
    return 0


def check(_args) -> int:
    text = subprocess.run(["zstd", "-dc", CORPUS], capture_output=True, check=True).stdout
    bad = 0
    for line in io.BytesIO(text):
        mangled, expected = line.rstrip(b"\n").split(b"\t")
        if demangle(mangled) != expected:
            bad += 1
            print(mangled.decode(errors="replace"), file=sys.stderr)
    print(f"{bad} names differ from this host's __cxa_demangle")
    return 1 if bad else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate")
    gen.add_argument("-o", "--output", required=True)
    gen.add_argument("-n", type=int, default=9000)
    gen.add_argument("libraries", nargs="+")
    commands.add_parser("check")
    args = parser.parse_args()
    return generate(args) if args.command == "generate" else check(args)


if __name__ == "__main__":
    raise SystemExit(main())
