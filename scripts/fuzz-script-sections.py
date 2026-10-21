#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz linker-script SECTIONS layout.

A SECTIONS block decides which input sections land in which output section,
in what order, at what alignment, and what the symbols defined between them
are worth. Every one of those is a silent failure mode: the program still
links and still runs, it just reads the wrong bytes, or a `end - start` span
covers the wrong range.

Each case generates data chunks in uniquely named input sections, a script
that distributes them across output sections in a chosen order with `.`-based
symbols around each group, and a program that checks at runtime what the
script promised: every chunk readable through its own symbol, every group's
span exactly the modeled size, and the groups themselves in the modeled
order. An independent model computes each span from the chunk sizes and
alignments, so a mistake in placement, padding or symbol assignment shows up
as a wrong exit status rather than as a diff nobody reads.

GNU ld must reproduce the model before Bald is judged against it. Cases vary
the number of output sections, their order, per-chunk alignment, the alignment
requested on an output section, and whether a chunk is sent to /DISCARD/.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD.

Usage: uv run --script scripts/fuzz-script-sections.py [seconds] [seed] [--bald PATH]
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
from fuzz_targets import split_arguments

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


def align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def program_source(groups, chunks, discarded):
    return checker_program(groups, chunks, discarded, absolute=False)


def script_source(groups, discarded_sections):
    lines = ["SECTIONS", "{"]
    for group in groups:
        align = f" ALIGN({group['align']})" if group["align"] > 1 else ""
        lines.append(f'  {group["name"]}{align} :')
        lines.append("  {")
        lines.append(f'    {group["start"]} = .;')
        for section in group["sections"]:
            lines.append(f"    *({section})")
        lines.append(f'    {group["end"]} = .;')
        lines.append("  }")
    if discarded_sections:
        lines.append("  /DISCARD/ :")
        lines.append("  {")
        for section in discarded_sections:
            lines.append(f"    *({section})")
        lines.append("  }")
    lines.append("}")
    lines.append("INSERT AFTER .data;")
    return "\n".join(lines) + "\n"


def generate(case, rng):
    chunks = script_chunks(rng)
    # A discarded chunk must not be one the program reads.
    discarded = set()
    if len(chunks) > 3 and rng.random() < 0.35:
        victim = rng.choice(chunks)
        discarded.add(victim["name"])
    live = [c for c in chunks if c["name"] not in discarded]

    group_count = rng.randint(1, min(3, len(live)))
    order = list(live)
    rng.shuffle(order)
    groups = []
    per_group = [order[i::group_count] for i in range(group_count)]
    for index, members in enumerate(per_group):
        if not members:
            continue
        # A member's alignment is absolute, so the span from the group's start
        # symbol is only predictable when the group itself is at least as
        # strictly aligned: otherwise the padding depends on wherever the
        # preceding output sections happened to end.
        strictest = max(member["align"] for member in members)
        groups.append(
            {
                "name": f".fuzzout{index}",
                "start": f"fuzz_start_{index}",
                "end": f"fuzz_end_{index}",
                "align": max(rng.choice((1, 1, 16, 32)), strictest),
                "sections": [member["section"] for member in members],
                "members": members,
            }
        )

    # The span of a group: each input section is placed at its own alignment,
    # in the order the script lists it, and the symbols sit at `.` before the
    # first and after the last.
    for group in groups:
        offset = 0
        for member in group["members"]:
            offset = align_up(offset, member["align"])
            offset += 4 * len(member["values"])
        group["span"] = offset

    write_case(
        case, chunks, groups, discarded, program_source, script_source,
        {
            "discarded": bool(discarded),
            "multi_group": len(groups) > 1,
            "output_align": any(g["align"] > 1 for g in groups),
            "chunk_align": any(c["align"] > 4 for c in chunks),
        },
        used=False,
    )
    return groups


build = make_builder(run, require_success, ["-fno-pie"])
execute = make_executor(run, Finding, HarnessError, absolute=False)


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
        budget, seed, bald, fuzz_case, Finding, HarnessError, argv=targets, replace=False
    )


if __name__ == "__main__":
    sys.exit(main())
