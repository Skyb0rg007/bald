#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz MEMORY regions and load addresses against GNU ld.

The firmware shape — code in flash, data that RUNS from RAM but is STORED in
flash after the code, a vector table the script writes itself — turns on the
distinction between a section's address and its load address. Nothing about
it can be checked by running the result on the host, and every mistake is
silent: the image links, flashes, and copies the wrong bytes.

So GNU ld is the oracle, and the comparison is exact: the same script and
objects through both linkers must produce the same section addresses, the
same p_paddr on every segment, the same script symbols, and — the thing that
is actually burned — the same `objcopy -O binary` image, byte for byte.

Cases vary the regions, the number of sections and which region each takes
its address and its load address from, alignments, data commands, fills and
NOLOAD.

Usage: uv run --script scripts/fuzz-script-lma.py [seconds] [seed] [--bald PATH]

BALD_REFERENCE_GNU_LD selects the GNU ld executable (default: ld on PATH).
The selected path and version are printed: MEMORY/LMA policies differ between
binutils releases, and a finding must identify the reference it compared.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys

from fuzz_support import (
    make_argument_parser,
    make_runner,
    make_success_checker,
    run_cases,
    write_text as write,
)



ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(
    Finding,
    HarnessError,
    default_timeout=30,
)
require_success = make_success_checker(Finding, HarnessError)


def generate(case, rng):
    """A random firmware-shaped program and the script that places it."""
    chunks = []
    for index in range(rng.randint(2, 5)):
        chunks.append(
            {
                "name": f"chunk_{index}",
                "section": f".fz{index}",
                "align": rng.choice((4, 4, 8, 16, 64)),
                "values": [rng.randint(1, 999) for _ in range(rng.randint(1, 4))],
                # Where it runs, and whether it is stored somewhere else.
                "ram": rng.random() < 0.5,
            }
        )
    lines = ["typedef unsigned long u64;"]
    for c in chunks:
        values = ", ".join(str(v) for v in c["values"])
        lines.append(
            f'__attribute__((section("{c["section"]}"), aligned({c["align"]}), used)) '
            f'int {c["name"]}[{len(c["values"])}] = {{ {values} }};'
        )
    lines.append("void _start(void) { }")
    write(case / "chunks.c", "\n".join(lines) + "\n")

    flash_len = rng.choice((64, 128, 512)) * 1024
    ram_len = rng.choice((32, 64, 128)) * 1024
    script = [
        "MEMORY",
        "{",
        f"  flash (rx) : ORIGIN = 0x08000000, LENGTH = {flash_len}",
        f"  ram  (rwx) : ORIGIN = 0x20000000, LENGTH = {ram_len}",
        "}",
        "_stack_top = ORIGIN(ram) + LENGTH(ram);",
        "SECTIONS",
        "{",
    ]
    # A vector table of the script's own bytes, sometimes with a fill.
    if rng.random() < 0.7:
        fill = rng.choice(("", " =0xff", " =0x00000000"))
        script += [
            "  .vectors : {",
            "    LONG(_stack_top)",
            "    LONG(_start)",
            f"    QUAD(0x{rng.getrandbits(64):016x})",
            f"    . = ALIGN({rng.choice((4, 16, 64))});",
            "    SHORT(0x1234)",
            f"  }} > flash{fill}",
        ]
    script.append("  .text : { *(.text*) } > flash")
    for index, c in enumerate(chunks):
        name = f".out{index}"
        # `: ALIGN(n)` — the spelling that aligns a section INSIDE its
        # region; the pre-colon form is an address, and an address overrides
        # the region (both linkers then reject it as out of range).
        align = rng.choice(("", " ALIGN(16)", " ALIGN(256)"))
        if c["ram"]:
            # Runs from RAM, stored in flash: the case that has a load
            # address of its own.
            script.append(f'  _load{index} = LOADADDR({name});')
            script.append(
                f'  {name} :{align} {{ _start{index} = .; *({c["section"]}) _end{index} = .; }}'
                f" > ram AT> flash"
            )
        else:
            script.append(
                f'  {name} :{align} {{ _start{index} = .; *({c["section"]}) _end{index} = .; }}'
                f" > flash"
            )
    if rng.random() < 0.5:
        script.append("  .bss (NOLOAD) : { *(.bss*) *(COMMON) } > ram")
    script.append("}")
    write(case / "layout.ld", "\n".join(script) + "\n")
    return chunks


def build(case, linker, name, *, candidate=False):
    result = run(
        [
            "gcc",
            "-c",
            "-O1",
            "-fno-pic",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
            "-o",
            "chunks.o",
            "chunks.c",
        ],
        cwd=case,
    )
    require_success(result, "compiling")
    result = run(
        [linker, "-o", f"{name}.out", "-T", "layout.ld", "chunks.o", "-e", "_start"],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"linking {name}", candidate=candidate)


def readelf(case, name, *args):
    result = run(["readelf", *args, f"{name}.out"], cwd=case)
    require_success(result, "readelf")
    return result.stdout.decode("utf-8", "replace")


def sections(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("["):
            continue
        body = line.split("]", 1)
        if len(body) != 2:
            continue
        fields = body[1].split()
        if len(fields) < 5:
            continue
        # name, type, address, offset, size — skip the string tables, whose
        # contents legitimately differ (bald and ld order symbols apart).
        if fields[0] in (".symtab", ".strtab", ".shstrtab", ".comment"):
            continue
        # An empty output section carries no bytes and no address anything
        # can depend on; ld drops them, bald keeps the ones its inputs had.
        if len(fields) >= 5 and fields[4] == "000000":
            continue
        out.append(tuple(fields[:5]))
    return out


def segments(text):
    out = []
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] == ["LOAD"]:
            out.append(tuple(fields[1:6]))
    return out


def symbols(text):
    out = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(":"):
            name = fields[7]
            if name.startswith(("_start", "_end", "_load", "_stack")):
                out[name] = fields[1]
    return out


def compare(case):
    for what, extract, args in (
        ("section addresses", sections, ("-SW",)),
        ("load segments", segments, ("-lW",)),
        ("script symbols", symbols, ("-sW",)),
    ):
        gnu = extract(readelf(case, "gnu", *args))
        bald = extract(readelf(case, "bald", *args))
        if gnu != bald:
            raise Finding(f"{what} differ:\n  ld:   {gnu}\n  bald: {bald}")
    # The image that actually gets flashed, laid out by load address.
    for name in ("gnu", "bald"):
        require_success(
            run(["objcopy", "-O", "binary", f"{name}.out", f"{name}.bin"], cwd=case),
            "objcopy",
        )
    a = (case / "gnu.bin").read_bytes()
    b = (case / "bald.bin").read_bytes()
    if a != b:
        where = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        raise Finding(
            f"the flashed image differs at byte {where} "
            f"(ld {len(a)} bytes, bald {len(b)} bytes)"
        )


def fuzz_case(case, bald, rng, reference="ld"):
    generate(case, rng)
    build(case, reference, "gnu")
    build(case, str(bald), "bald", candidate=True)
    compare(case)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__, reject_extra=False)


def main():
    budget, seed, bald = parse_args(sys.argv)
    for tool in ("gcc", "objcopy", "readelf"):
        if not shutil.which(tool):
            print(f"skipping LMA fuzzing: no {tool}")
            return 0
    configured = os.environ.get("BALD_REFERENCE_GNU_LD")
    reference = shutil.which(configured or "ld")
    if reference is None:
        if configured:
            print(f"BALD_REFERENCE_GNU_LD={configured} is not executable", file=sys.stderr)
            return 2
        print("skipping LMA fuzzing: no ld")
        return 0
    reference = str(Path(reference).resolve())
    version = subprocess.run([reference, "--version"], capture_output=True, text=True)
    lines = version.stdout.splitlines()
    if version.returncode or not lines or "GNU ld" not in lines[0]:
        print(f"GNU reference {reference} did not report GNU ld: {version.stdout}{version.stderr}", file=sys.stderr)
        return 2
    print(f"GNU reference: {reference}: {lines[0]}", flush=True)
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping LMA fuzzing: x86-64 objects required")
        return 0
    probe = subprocess.run(
        [str(bald), "--no-fork", "-T", "/dev/null", "--version"], capture_output=True
    )
    if b"unknown flag: -T" in probe.stderr:
        print("skipping LMA fuzzing: this Bald does not implement SECTIONS")
        return 0

    status, cases = run_cases(
        "bald-script-lma-", budget, seed,
        lambda case, case_rng: fuzz_case(case, bald, case_rng, reference),
        Finding, HarnessError,
    )
    if status:
        return status
    print(f"{cases} MEMORY/LMA cases — identical to GNU ld")
    return 0


if __name__ == "__main__":
    sys.exit(main())
