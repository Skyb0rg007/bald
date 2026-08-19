#!/usr/bin/env python3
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

Usage: python3 scripts/fuzz-script-replace.py [seconds] [seed] [--bald PATH]
"""

import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
# Where the image starts. High enough to leave the null page alone, low
# enough that a case's gaps cannot walk into anything else.
BASE = 0x400000


def candidate_env():
    """Bald's environment for a case, alternating the two binning paths.

    Binning has a serial walk and a parallel classify/fold/scatter, and a
    script goes through either depending on how many sections the link has.
    Fuzz cases are small, so without this only the serial one would ever be
    exercised; BALD_BIN_PATH forces the choice.
    """
    path = "parallel" if random.random() < 0.5 else "serial"
    return dict(os.environ, BALD_CACHE="0", BALD_BIN_PATH=path)


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=30):
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=candidate_env() if candidate else None,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        error = Finding if candidate else HarnessError
        raise error(f"hang: {' '.join(str(part) for part in cmd)}") from exc


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, contents):
    Path(path).write_text(contents, encoding="utf-8")


def align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def program_source(groups, chunks, discarded):
    """A freestanding checker: exit status carries which promise broke."""
    live = [c for c in chunks if c["name"] not in discarded]
    lines = [
        "typedef unsigned long u64;",
        "static void sys_exit(int c) {",
        '  __asm__ volatile("syscall" :: "a"(60L), "D"((long)c));',
        "  __builtin_unreachable();",
        "}",
    ]
    for chunk in live:
        lines.append(f'extern int {chunk["name"]}[{len(chunk["values"])}];')
    for group in groups:
        lines.append(f'extern char {group["start"]}[], {group["end"]}[];')
    lines.append("void _start(void) {")
    lines.append("  int bad = 0;")
    for chunk in live:
        for index, value in enumerate(chunk["values"]):
            lines.append(f'  if ({chunk["name"]}[{index}] != {value}) bad |= 1;')
    for group in groups:
        lines.append(
            f'  if ((long)({group["end"]} - {group["start"]}) != {group["span"]}) bad |= 2;'
        )
    for first, second in zip(groups, groups[1:]):
        lines.append(f'  if (!((u64){first["start"]} < (u64){second["start"]})) bad |= 4;')
    # The addresses themselves: the script fixed each group's `.` before it,
    # so the model knows the number the linker must produce.
    for group in groups:
        lines.append(f'  if ((u64){group["start"]} != {group["addr"]}UL) bad |= 8;')
    lines.append("  sys_exit(bad);")
    lines.append("}")
    return "\n".join(lines) + "\n"


def chunk_source(chunks):
    lines = []
    for chunk in chunks:
        values = ", ".join(str(v) for v in chunk["values"])
        lines.append(
            f'__attribute__((section("{chunk["section"]}"), aligned({chunk["align"]}), used)) '
            f'int {chunk["name"]}[{len(chunk["values"])}] = {{ {values} }};'
        )
    return "\n".join(lines) + "\n"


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
    count = rng.randint(3, 7)
    chunks = []
    for index in range(count):
        length = rng.randint(1, 4)
        chunks.append(
            {
                "index": index,
                "name": f"chunk_{index}",
                "section": f".fuzz{index}",
                "align": rng.choice((4, 4, 8, 16, 32)),
                "values": [rng.randint(1, 999) for _ in range(length)],
            }
        )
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

    write(case / "chunks.c", chunk_source(chunks))
    write(case / "main.c", program_source(groups, chunks, discarded))
    write(
        case / "layout.ld",
        script_source(groups, sorted(c["section"] for c in chunks if c["name"] in discarded)),
    )
    manifest = {
        "chunks": chunks,
        "groups": [{k: v for k, v in g.items() if k != "members"} for g in groups],
        "discarded": sorted(discarded),
        "coverage": {
            "discarded": bool(discarded),
            "multi_group": len(groups) > 1,
            "page_align": any(g["align"] >= 4096 for g in groups),
            "odd_address": any(g["dot"] % 0x1000 for g in groups),
        },
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return groups


def build(case, linker, name, *, candidate=False):
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / "ld"
    if not link.exists():
        target = Path(linker)
        link.symlink_to(target if target.is_absolute() else shutil.which(linker))
    result = run(
        [
            "gcc",
            f"-B{directory}",
            "-O1",
            "-no-pie",
            "-fno-pic",
            "-nostdlib",
            "-static",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
            "-o",
            f"{name}.out",
            "main.c",
            "chunks.c",
            "-Wl,-T,layout.ld",
        ],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"linking {name}", candidate=candidate)


def execute(case, name, *, candidate=False):
    result = run([case / f"{name}.out"], cwd=case, candidate=candidate)
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    if result.returncode < 0:
        raise error(f"{name}.out died with signal {-result.returncode}")
    faults = []
    if result.returncode & 1:
        faults.append("a chunk read back the wrong contents")
    if result.returncode & 2:
        faults.append("a group's span was not the modeled size")
    if result.returncode & 4:
        faults.append("groups were not in the script's order")
    if result.returncode & 8:
        faults.append("a group did not land at the modeled address")
    raise error(f"{name}.out reported: {', '.join(faults)}")


def fuzz_case(case, bald, rng):
    generate(case, rng)
    build(case, "ld", "gnu")
    execute(case, "gnu")
    build(case, str(bald), "bald", candidate=True)
    execute(case, "bald", candidate=True)


def parse_args(argv):
    budget = 60.0
    seed = 0
    bald = DEFAULT_BALD
    positional = []
    index = 1
    while index < len(argv):
        if argv[index] == "--bald":
            index += 1
            if index == len(argv):
                raise SystemExit("--bald requires a path")
            bald = Path(argv[index]).resolve()
        else:
            positional.append(argv[index])
        index += 1
    if positional:
        budget = float(positional[0])
    if len(positional) > 1:
        seed = int(positional[1])
    if len(positional) > 2:
        raise SystemExit(__doc__)
    return budget, seed, bald


def main():
    budget, seed, bald = parse_args(sys.argv)
    if not shutil.which("gcc") or not shutil.which("ld"):
        print("skipping SECTIONS replace fuzzing: no gcc/ld")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping SECTIONS replace fuzzing: x86-64 execution oracle required")
        return 0
    probe = subprocess.run(
        [str(bald), "--no-fork", "-T", "/dev/null", "--version"], capture_output=True
    )
    if b"unknown flag: -T" in probe.stderr:
        print("skipping SECTIONS replace fuzzing: this Bald does not implement SECTIONS")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-script-replace-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    covered = {}
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_case(case, bald, case_rng)
            except HarnessError as exc:
                target = failures / f"harness-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            manifest = json.loads((case / "manifest.json").read_text(encoding="utf-8"))
            for state, reached in manifest["coverage"].items():
                covered[state] = covered.get(state, 0) + int(reached)
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    states = ", ".join(f"{state} {count}" for state, count in sorted(covered.items()))
    print(f"{cases} SECTIONS replace cases — clean [{states}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
