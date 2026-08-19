#!/usr/bin/env python3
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

Usage: python3 scripts/fuzz-script-sections.py [seconds] [seed] [--bald PATH]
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


def chunk_source(chunks):
    lines = []
    for chunk in chunks:
        values = ", ".join(str(v) for v in chunk["values"])
        lines.append(
            f'__attribute__((section("{chunk["section"]}"), aligned({chunk["align"]}))) '
            f'int {chunk["name"]}[{len(chunk["values"])}] = {{ {values} }};'
        )
    return "\n".join(lines) + "\n"


def program_source(groups, chunks, discarded):
    live = [c for c in chunks if c["name"] not in discarded]
    lines = ["#include <stdint.h>"]
    for chunk in live:
        lines.append(f'extern int {chunk["name"]}[{len(chunk["values"])}];')
    for group in groups:
        lines.append(f'extern char {group["start"]}[], {group["end"]}[];')
    lines.append("int main(void) {")
    lines.append("  int bad = 0;")
    # Every chunk must still read back exactly what it was given, wherever the
    # script put it.
    for chunk in live:
        for index, value in enumerate(chunk["values"]):
            lines.append(f'  if ({chunk["name"]}[{index}] != {value}) bad |= 1;')
    # Each group's span is what the model computed from sizes and alignments.
    for group in groups:
        lines.append(
            f'  if ((intptr_t)({group["end"]} - {group["start"]}) != {group["span"]}) bad |= 2;'
        )
    # And the groups appear in the order the script listed them.
    for first, second in zip(groups, groups[1:]):
        lines.append(
            f'  if (!((intptr_t){first["start"]} < (intptr_t){second["start"]})) bad |= 4;'
        )
    lines.append("  return bad;")
    lines.append("}")
    return "\n".join(lines) + "\n"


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
            "output_align": any(g["align"] > 1 for g in groups),
            "chunk_align": any(c["align"] > 4 for c in chunks),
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
            "-fno-pie",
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
    if not shutil.which("gcc"):
        print("skipping SECTIONS fuzzing: no gcc")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping SECTIONS fuzzing: x86-64 execution oracle required")
        return 0
    # Bald implements the GROUP/INPUT file-list subset of linker scripts and
    # refuses the rest, so there is nothing here for it to be right or wrong
    # about yet. The model below is validated against GNU ld either way, and
    # this fuzzer starts working the day SECTIONS does.
    probe = subprocess.run(
        [str(bald), "--no-fork", "-T", "/dev/null", "--version"],
        capture_output=True,
    )
    if b"unknown flag: -T" in probe.stderr:
        print("skipping SECTIONS fuzzing: this Bald does not implement SECTIONS")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-script-sections-"))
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
                print(
                    f"harness error at case {cases}, seed {case_seed}: {exc}",
                    file=sys.stderr,
                )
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
    print(f"{cases} SECTIONS cases — clean [{states}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
