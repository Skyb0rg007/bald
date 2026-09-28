#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fuzz `--emit-relocs`: every kept record must describe the bytes written.

`--emit-relocs` keeps the input relocations in the output, rewritten against
the output's sections and symbols. A consumer — the kernel's relocation
pass, an instrumentation tool, a verifier — reads a record and expects to
find exactly what it says at that address: for an absolute record the stored
value is `symbol + addend`, for a PC-relative one that minus the site's own
address. Nothing about a wrong record is visible in a program that runs, so
the check has to be made deliberately.

Each case generates a program with the shapes that make this interesting —
merged string constants (their fragments move), local symbols the linker
drops (their relocations fall back to a section plus an offset), function
pointers, imported calls through the PLT, --gc-sections — links it, and
reads every record back against the bytes. GNU ld's output is put through
the same check, so a disagreement about what the contract means shows up as
the oracle failing rather than as a finding against bald.

Usage: uv run --script scripts/fuzz-emit-relocs.py [seconds] [seed] [--bald PATH]
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from fuzz_support import make_argument_parser, make_runner, make_success_checker, run_cases



ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=60)
require_success = make_success_checker(Finding, HarnessError)


def generate(case, rng):
    """A program with the shapes that make relocation records interesting."""
    n = rng.randint(2, 5)
    lines = ["#include <stddef.h>", "#include <stdio.h>"]
    for i in range(n):
        lines.append(f'static const char *s{i}[3] = {{"str{i}a", "str{i}bb", "shared"}};')
        lines.append(f"static int arr{i}[{rng.randint(2, 6)}] = {{{', '.join(str(rng.randint(1, 99)) for _ in range(6))}}};")
        lines.append(f"static int fn{i}(int x) {{ return x * {i + 2} + arr{i}[0]; }}")
        lines.append(f"int (*fp{i})(int) = fn{i};")
        lines.append(f"struct S{i} {{ int a; const char *n; }};")
        lines.append(f'static struct S{i} tbl{i}[2] = {{{{1, "t{i}"}}, {{2, "shared"}}}};')
    body = " + ".join(
        f"fp{i}({i}) + tbl{i}[{i % 2}].a + (int)(size_t)s{i}[{i % 3}]" for i in range(n)
    )
    lines.append("int global_counter;")
    lines.append(f"int main(void) {{ global_counter = {body};")
    if rng.random() < 0.5:
        lines.append('  printf("%d\\n", global_counter & 1);')
    lines.append("  return global_counter & 1; }")
    (case / "prog.c").write_text("\n".join(lines) + "\n", encoding="utf-8")
    flags = ["-O1" if rng.random() < 0.5 else "-O2"]
    if rng.random() < 0.5:
        flags += ["-ffunction-sections", "-fdata-sections"]
    if rng.random() < 0.5:
        flags.append("-fno-asynchronous-unwind-tables")
    link = ["--emit-relocs"]
    if rng.random() < 0.4:
        link.append("--gc-sections")
    return flags, link


def sections(case, name):
    out = run(["readelf", "-SW", f"{name}.out"], cwd=case)
    require_success(out, "readelf -S")
    secs = []
    for line in out.stdout.decode("utf-8", "replace").splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m and m.group(2) != "NOBITS":
            secs.append((int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16)))
    return secs


def verify(case, name, *, candidate):
    """Every record must match the bytes at the address it names."""
    secs = sections(case, name)
    data = (case / f"{name}.out").read_bytes()

    def at(addr, width):
        for base, off, size in secs:
            if base and base <= addr < base + size:
                raw = data[off + (addr - base) :][:width]
                return int.from_bytes(raw, "little", signed=True)
        return None

    out = run(["readelf", "-rW", f"{name}.out"], cwd=case)
    require_success(out, "readelf -r")
    checked = 0
    for line in out.stdout.decode("utf-8", "replace").splitlines():
        f = line.split()
        if len(f) < 6 or len(f[0]) != 16 or not re.fullmatch(r"[0-9a-f]+", f[0]):
            continue
        site, kind, value = int(f[0], 16), f[2], int(f[3], 16)
        # A call routed through a PLT stub stores the stub's address, not the
        # import's; both linkers do that.
        if value == 0:
            continue
        addend = int(f[-1], 16) * (-1 if f[-2] == "-" else 1)
        if kind == "R_X86_64_64":
            width, want = 8, value + addend
        elif kind in ("R_X86_64_PC32", "R_X86_64_PLT32"):
            width, want = 4, value + addend - site
        else:
            continue
        got = at(site, width)
        if got is None:
            continue
        checked += 1
        if got != want:
            error = Finding if candidate else HarnessError
            raise error(
                f"{name}: record at {site:#x} ({kind}) says {want:#x}, "
                f"the image holds {got:#x}"
            )
    if checked == 0:
        raise HarnessError(f"{name}: no relocations to check")
    return checked


def build(case, linker, name, flags, link, *, candidate=False):
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    ld = directory / "ld"
    if not ld.exists():
        target = Path(linker)
        ld.symlink_to(target if target.is_absolute() else shutil.which(linker))
    result = run(
        ["gcc", f"-B{directory}", *flags, "-o", f"{name}.out", "prog.c",
         *[f"-Wl,{opt}" for opt in link]],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"linking {name}", candidate=candidate)
    result = run([case / f"{name}.out"], cwd=case, candidate=candidate)
    if result.returncode not in (0, 1):
        error = Finding if candidate else HarnessError
        raise error(f"{name}.out exited {result.returncode}")


def fuzz_case(case, bald, rng):
    flags, link = generate(case, rng)
    build(case, "ld", "gnu", flags, link)
    verify(case, "gnu", candidate=False)
    build(case, str(bald), "bald", flags, link, candidate=True)
    return verify(case, "bald", candidate=True)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__, reject_extra=False)


def main():
    budget, seed, bald = parse_args(sys.argv)
    for tool in ("gcc", "ld", "readelf"):
        if not shutil.which(tool):
            print(f"skipping emit-relocs fuzzing: no {tool}")
            return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping emit-relocs fuzzing: x86-64 relocations required")
        return 0
    probe = subprocess.run(
        [str(bald), "--no-fork", "--emit-relocs", "--version"], capture_output=True
    )
    if b"unknown flag" in probe.stderr:
        print("skipping emit-relocs fuzzing: this Bald does not implement --emit-relocs")
        return 0

    records = 0

    def fuzz_one(case, case_rng):
        nonlocal records
        records += fuzz_case(case, bald, case_rng)

    status, cases = run_cases(
        "bald-emit-relocs-", budget, seed, fuzz_one, Finding, HarnessError
    )
    if status:
        return status
    print(f"{cases} --emit-relocs cases, {records} records — all describe the image")
    return 0


if __name__ == "__main__":
    sys.exit(main())
