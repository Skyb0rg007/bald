#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz a linker script that OWNS the layout (`-T`, no INSERT).

`scripts/fuzz-script-sections.py` fuzzes the additive form — a SECTIONS block
INSERTed into the linker's own layout. This one fuzzes the other form, where
the script replaces the layout outright: it names the load address, walks `.`
between the output sections, aligns them, and defines symbols from wherever
the counter has reached. Nothing else decides an address, so every arithmetic
mistake in that walk lands in the image.

Each case builds a freestanding program (its own `_start`, raw syscalls, no
libc — a script this absolute cannot lay a C runtime out), a script that
distributes uniquely named input sections across output sections at addresses
the case chose, and a runtime check of what the script promised: every chunk
readable through its own symbol, every group's span exactly the modeled size,
every group at the modeled ADDRESS — an absolute number the model computes
from the script's own arithmetic, not from the linker's — and the groups in
the script's order.

GNU ld must reproduce the model before Bald is judged against it.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD.

Usage: uv run --script scripts/fuzz-script-replace.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import sys
from pathlib import Path

from fuzz_script_support import (
    checker_program,
    make_builder,
    make_executor,
    run_script_cases,
    script_chunks,
    write_case,
)
from fuzz_support import make_argument_parser, make_runner, make_success_checker
from fuzz_targets import FREESTANDING, split_arguments

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
# Where the image starts. High enough to leave the null page alone, low
# enough that a case's gaps cannot walk into anything else.
BASE = 0x400000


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


def align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def program_source(groups, chunks, discarded):
    return checker_program(groups, chunks, discarded, absolute=True)


def script_source(groups, discarded_sections):
    lines = ["ENTRY(_start)", "SECTIONS", "{", f"  . = {hex(BASE)} + SIZEOF_HEADERS;",
             "  .text : { *(.text .text.*) }"]
    for group in groups:
        lines.append(f'  . = {hex(group["dot"])};')
        align = f" ALIGN({group['align']})" if group["align"] > 1 else ""
        lines.append(f'  {group["name"]}{align} :')
        lines.append("  {")
        lines.append(f'    {group["start"]} = .;')
        for section in group["sections"]:
            lines.append(f"    *({section})")
        lines.append(f'    {group["end"]} = .;')
        lines.append("  }")
    lines.append("  .rodata : { *(.rodata .rodata.*) }")
    lines.append("  .data : { *(.data .data.*) }")
    # POWER's TOC data, placed with the other writable data: as an orphan
    # LLD puts it straight after .text, sharing (and remapping) its page.
    lines.append("  .got : { *(.got) }")
    lines.append("  .toc : { *(.toc) }")
    lines.append("  .bss : { *(.bss .bss.*) *(COMMON) }")
    if discarded_sections:
        lines.append("  /DISCARD/ :")
        lines.append("  {")
        for section in discarded_sections:
            lines.append(f"    *({section})")
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def generate(case, rng):
    chunks = script_chunks(rng)
    discarded = set()
    if len(chunks) > 3 and rng.random() < 0.35:
        discarded.add(rng.choice(chunks)["name"])
    live = [c for c in chunks if c["name"] not in discarded]

    group_count = rng.randint(1, min(3, len(live)))
    order = list(live)
    rng.shuffle(order)
    per_group = [order[i::group_count] for i in range(group_count)]
    groups = []
    # `.` starts each group at an address the case picks: a page boundary, a
    # page plus an odd offset, or a short hop from the previous group. All
    # three exercise a different corner of segment and file-offset assignment.
    dot = BASE + 0x2000
    for index, members in enumerate(per_group):
        if not members:
            continue
        strictest = max(member["align"] for member in members)
        group = {
            "name": f".fuzzout{index}",
            "start": f"fuzz_start_{index}",
            "end": f"fuzz_end_{index}",
            "align": max(rng.choice((1, 1, 16, 32, 4096)), strictest),
            "sections": [member["section"] for member in members],
            "members": members,
        }
        step = rng.choice((0x1000, 0x2000, 0x1000 + 0x40, 0x800))
        group["dot"] = dot
        group["addr"] = align_up(dot, group["align"])
        offset = 0
        for member in members:
            offset = align_up(offset, member["align"])
            offset += 4 * len(member["values"])
        group["span"] = offset
        dot = group["addr"] + offset + step
        groups.append(group)

    write_case(
        case, chunks, groups, discarded, program_source, script_source,
        {
            "discarded": bool(discarded),
            "multi_group": len(groups) > 1,
            "page_align": any(g["align"] >= 4096 for g in groups),
            "odd_address": any(g["dot"] % 0x1000 for g in groups),
        },
        used=True,
    )
    return groups


build = make_builder(run, require_success, ["-fno-pic", "-static", *FREESTANDING])
execute = make_executor(run, Finding, HarnessError, absolute=True)


def fuzz_case(case, bald, rng, target, mode):
    generate(case, rng)
    build(case, target, mode, None, "reference")
    # GNU ld must follow the model; where LLD departs from it, Bald as
    # ld.lld must depart the same way.
    status = execute(case, target, "reference", expected=0 if mode == "gnu" else None)
    build(case, target, mode, str(bald), "bald", candidate=True)
    execute(case, target, "bald", candidate=True, expected=status)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    own, targets = split_arguments(sys.argv)
    budget, seed, bald = parse_args(own)
    return run_script_cases(
        budget, seed, bald, fuzz_case, Finding, HarnessError, argv=targets, replace=True
    )


if __name__ == "__main__":
    sys.exit(main())
