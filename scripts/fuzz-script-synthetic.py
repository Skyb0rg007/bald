#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz linker scripts that place the linker's own sections.

Covers linker-made sections (`.eh_frame_hdr`, `.got`, `.plt`, `.dynamic`,
`.interp`, `.dynsym`, ...). Each case shuffles a random subset into a
replacing SECTIONS script, giving each one a body (its own pattern, nothing
at all, a dot-only assignment, a symbol, KEEP), an alignment or an explicit
`. = ALIGN(...)`, and leaves the rest to orphan placement.

A C++ PIE (exceptions through `.eh_frame_hdr`, a PLT call, data from a
shared library, a constructor, a thread-local) is linked by GNU ld and by
LLD, and by Bald in each one's mode. A reference that fails to link or run
skips that pair. Bald must then link, run with the same output, pass
`verify-output.py`, and give each allocated section the reference's order,
size, type, flags and, when those agree, address.

Findings are grouped by a signature of the first differences, so one run
reports each kind once, with the smallest case kept under the work
directory's findings/.

Usage: uv run --script scripts/fuzz-script-synthetic.py [seconds] [seed]
           [--bald PATH] [--gnu-ld PATH] [--lld PATH]
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Its verifier runs through BALD_INTERNAL_VERIFY_OUTPUT, which only a build
# with the test-hooks feature reads (`cargo test` builds this one with it).
DEFAULT_BALD = ROOT / "target" / "ci-test" / "bald"

PROGRAM = r"""
#include <cstdio>
#include <stdexcept>
extern int shared_value;
extern "C" int shared_get(void);
static int constructed;
__attribute__((constructor)) static void construct(void) { constructed = 7; }
thread_local int tls_value = 5;
__attribute__((noinline)) static int thrower(int depth) {
    if (depth == 0) throw std::runtime_error("deep");
    return thrower(depth - 1) + 1;
}
int main() {
    int caught = 0;
    try { thrower(3); } catch (const std::exception &) { caught = 1; }
    tls_value += shared_get();
    std::printf("%d %d %d %d\n", caught, constructed, shared_value, tls_value);
    return caught && constructed == 7 && shared_value == 11 ? 0 : 1;
}
"""
LIBRARY = "int shared_value = 11; int shared_get(void) { return shared_value + 1; }\n"
EXPECTED = b"1 7 11 17\n"

# Default script order, in groups that share permissions: a page boundary
# between groups keeps the image loadable whatever the order inside one.
GROUPS = [
    [".interp", ".note.gnu.build-id", ".note.gnu.property", ".hash", ".gnu.hash",
     ".dynsym", ".dynstr", ".gnu.version", ".gnu.version_r", ".rela.dyn", ".rela.plt"],
    [".init", ".plt", ".plt.got", ".plt.sec", ".text", ".fini"],
    [".rodata", ".eh_frame_hdr", ".eh_frame", ".gcc_except_table"],
    [".tdata", ".tbss", ".init_array", ".fini_array", ".data.rel.ro", ".dynamic",
     ".got", ".got.plt", ".data", ".bss"],
]
# Input patterns for sections that collect more than their own name.
PATTERNS = {
    ".text": "*(.text .text.*)",
    ".rodata": "*(.rodata .rodata.*)",
    ".data": "*(.data .data.*)",
    ".bss": "*(.bss .bss.*) *(COMMON)",
    ".tdata": "*(.tdata .tdata.*)",
    ".tbss": "*(.tbss .tbss.*)",
    ".data.rel.ro": "*(.data.rel.ro .data.rel.ro.*)",
    ".init_array": "KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP(*(.init_array))",
    ".fini_array": "KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*))) KEEP(*(.fini_array))",
    ".gcc_except_table": "*(.gcc_except_table .gcc_except_table.*)",
}
# Sections with code or data the program needs: always given a pattern.
NEEDED_INPUTS = {".text", ".rodata", ".data", ".bss", ".tdata", ".tbss", ".init_array",
                 ".fini_array", ".data.rel.ro", ".gcc_except_table", ".init", ".fini"}


class Harness(Exception):
    pass


def run(command, cwd, timeout=60, env=None):
    try:
        return subprocess.run([str(c) for c in command], cwd=cwd, capture_output=True,
                              timeout=timeout, env=dict(os.environ, **(env or {})))
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, -9, b"", b"timeout")


def body(name, rng, coverage):
    pattern = PATTERNS.get(name, f"*({name})")
    forms = ["pattern", "pattern", "symbol"]
    if name not in NEEDED_INPUTS:
        forms += ["empty", "empty", "dot", "keep"]
    form = rng.choice(forms)
    coverage.add(f"body:{form}")
    symbol = f"fz_{name.strip('.').replace('.', '_')}"
    return {
        "pattern": f"{{ {pattern} }}",
        "symbol": f"{{ {symbol} = .; {pattern} }}",
        "empty": "{}",
        "dot": "{ . = . ; }",
        "keep": f"{{ KEEP({pattern}) }}",
    }[form]


def script(rng, coverage):
    lines = ["SECTIONS", "{", "  . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;"]
    for index, group in enumerate(GROUPS):
        if index:
            # Separate permissions, as the default script's ALIGN+offset does.
            lines.append("  . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));")
        names = [n for n in group if n in NEEDED_INPUTS or rng.random() < 0.6]
        if rng.random() < 0.4:
            rng.shuffle(names)
            coverage.add("shuffled")
        for name in names:
            prefix = ""
            if rng.random() < 0.15:
                prefix = f"  . = ALIGN({rng.choice((16, 64, 256, 4096))});\n"
                coverage.add("dot-align")
            align = ""
            if rng.random() < 0.15:
                align = f" ALIGN({rng.choice((8, 32, 128))})"
                coverage.add("output-align")
            lines.append(f"{prefix}  {name}{align} : {body(name, rng, coverage)}")
    lines.append("  /DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def sections(image):
    """Allocated sections: name -> (address, size, type, flags), plus their order."""
    out = run(["readelf", "-SW", image], cwd=image.parent).stdout.decode()
    table = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("[") or "]" not in line:
            continue
        fields = line.split("]", 1)[1].split()
        if len(fields) < 7 or not fields[0].startswith("."):
            continue
        name, kind, addr, _off, size, _es = fields[:6]
        flags = fields[6] if not fields[6].isdigit() else ""
        if "A" not in flags:
            continue
        table[name] = (int(addr, 16), int(size, 16), kind, flags)
    order = sorted(table, key=lambda n: (table[n][0], n))
    return table, order


def differences(reference, candidate):
    """The first differences, coarse to fine: membership, order, geometry."""
    ref, ref_order = reference
    got, got_order = candidate
    missing = sorted(set(ref) - set(got))
    extra = sorted(set(got) - set(ref))
    found = [("missing", n) for n in missing] + [("extra", n) for n in extra]
    common_ref = [n for n in ref_order if n in got]
    common_got = [n for n in got_order if n in ref]
    if common_ref != common_got:
        first = next(i for i, (a, b) in enumerate(zip(common_ref, common_got)) if a != b)
        # Only the reference's first displaced section: one misplaced orphan
        # shifts everything after it.
        found.append(("order", common_ref[first]))
    for name in common_ref:
        for attr, index in (("size", 1), ("type", 2), ("flags", 3)):
            if ref[name][index] != got[name][index]:
                found.append((attr, name))
    if not found:
        for name in common_ref:
            if ref[name][0] != got[name][0]:
                found.append(("addr", name))
                break
    return found


def link(case, objects, script_path, name, linker, lld, extra_env=None):
    driver = case / f"driver-{name}"
    driver.mkdir(exist_ok=True)
    tool = driver / ("ld.lld" if lld else "ld")
    if not tool.exists():
        tool.symlink_to(linker)
    image = case / f"out-{name}"
    command = ["g++", f"-B{driver}/", "-pie", "-Wl,--eh-frame-hdr", "-T", script_path,
               *objects, "-L", case.parent, "-lfzshared", f"-Wl,-rpath,{case.parent}",
               "-o", image]
    if lld:
        command.insert(1, "-fuse-ld=lld")
    result = run(command, cwd=case, env=dict(BALD_CACHE="0", **(extra_env or {})))
    return image, result


def execute(image):
    result = run([image], cwd=image.parent, timeout=10)
    return result.returncode == 0 and result.stdout == EXPECTED, result


def fuzz_case(case, objects, rng, linkers, bald, verifier):
    coverage = set()
    script_path = case / "fuzz.lds"
    script_path.write_text(script(rng, coverage))
    findings = []
    for mode, (reference, lld) in linkers.items():
        ref_image, ref_link = link(case, objects, script_path, f"ref-{mode}", reference, lld)
        if ref_link.returncode or not execute(ref_image)[0]:
            coverage.add(f"skip:{mode}")
            continue
        image, result = link(case, objects, script_path, f"bald-{mode}", bald, lld,
                             {"BALD_INTERNAL_VERIFY_OUTPUT": str(verifier)})
        if result.returncode:
            message = result.stderr.decode("utf-8", "replace").strip().splitlines()
            key = next((m for m in message if "error" in m or "verify-output" in m),
                       message[-1] if message else "link failed")
            # Paths and addresses vary per case; keep the message's shape.
            key = " ".join(w for w in key.split() if "/" not in w and not w.startswith("0x"))
            key = "".join("#" if c.isdigit() else c for c in key)
            findings.append((mode, ("link", key[:120])))
            continue
        ok, ran = execute(image)
        if not ok:
            findings.append((mode, ("run", f"status {ran.returncode}")))
        for kind, what in differences(sections(ref_image), sections(image))[:3]:
            findings.append((mode, (kind, what)))
    return findings, coverage


def main(argv):
    budget, seed = 60.0, 0
    bald = DEFAULT_BALD
    gnu = shutil.which("ld")
    lld = None
    positional = []
    args = iter(argv[1:])
    for arg in args:
        if arg == "--bald":
            bald = Path(next(args)).resolve()
        elif arg == "--gnu-ld":
            gnu = str(Path(next(args)).resolve())
        elif arg == "--lld":
            lld = str(Path(next(args)).resolve())
        else:
            positional.append(arg)
    if positional:
        budget = float(positional[0])
    if len(positional) > 1:
        seed = int(positional[1])
    if lld is None:
        found = run([sys.executable, ROOT / "scripts" / "reference_lld.py", "ld.lld"],
                    cwd=ROOT).stdout.decode().strip()
        lld = found or shutil.which("ld.lld")
    for tool in ("g++", "readelf"):
        if not shutil.which(tool):
            print(f"skipping: {tool} required")
            return 0
    if not bald.exists():
        raise SystemExit(f"{bald} missing: build bald first")
    linkers = {"gnu": (gnu, False)}
    if lld:
        linkers["lld"] = (lld, True)
    verifier = ROOT / "scripts" / "verify-output.py"

    work = Path(tempfile.mkdtemp(prefix="fuzz-script-synthetic-"))
    (work / "main.cc").write_text(PROGRAM)
    (work / "lib.c").write_text(LIBRARY)
    for command in (["gcc", "-shared", "-fPIC", "lib.c", "-o", "libfzshared.so"],
                    ["g++", "-fPIE", "-O1", "-c", "main.cc", "-o", "main.o"]):
        result = run(command, cwd=work)
        if result.returncode:
            raise Harness(result.stderr.decode())
    objects = [work / "main.o"]

    rng = random.Random(seed)
    started = time.monotonic()
    cases = 0
    covered = set()
    seen = {}
    while cases == 0 or time.monotonic() - started < budget:
        case_seed = rng.getrandbits(64)
        case = work / f"case-{cases:06d}"
        case.mkdir()
        findings, coverage = fuzz_case(case, objects, random.Random(case_seed), linkers,
                                       bald, verifier)
        covered |= coverage
        kept = False
        for mode, what in findings:
            key = (mode, *what)
            size = len((case / "fuzz.lds").read_text())
            if key not in seen or size < seen[key][1]:
                # Each kind keeps its number; a smaller case replaces the old.
                number = len(seen)
                if key in seen:
                    number = int(Path(seen[key][2]).name.split("-")[0])
                    shutil.rmtree(seen[key][2], ignore_errors=True)
                target = work / "findings" / f"{number:04d}-{mode}-{what[0]}-{case_seed:016x}"
                target.parent.mkdir(exist_ok=True)
                shutil.copytree(case, target, symlinks=True)
                seen[key] = (case_seed, size, str(target))
                kept = True
        shutil.rmtree(case)
        cases += 1
        if kept:
            print(f"case {cases}: {len(seen)} distinct findings", file=sys.stderr)
    summary = {" | ".join(key): {"seed": f"{s:016x}", "case": path}
               for key, (s, _, path) in sorted(seen.items())}
    (work / "findings.json").write_text(json.dumps(summary, indent=2))
    print(f"{cases} cases, {len(seen)} distinct findings; coverage: {sorted(covered)}")
    print(f"work directory: {work}")
    for key in summary:
        print(f"  {key}")
    return 1 if seen else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
