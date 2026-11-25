#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz C++ unwinding through GC, ICF and partial links.

A leaf throws one of several types through a call chain across units whose
frames catch it, catch another type, or have no handler; the exit status says
which frame caught. Each case is linked plain, with `--gc-sections`, with
`--icf=all` and through -r, by both linkers, and all images must match the
model.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD.

Usage: uv run --script scripts/fuzz-unwind-semantic.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import shutil
import sys
from pathlib import Path

from fuzz_support import (
    coverage_summary,
    make_argument_parser,
    make_runner,
    make_success_checker,
    run_covered_cases,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import add_target_arguments, driver, pick

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
TYPES = ("Alpha", "Beta", "Gamma")


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=60)
require_success = make_success_checker(Finding, HarnessError)


def types_header():
    lines = ["#pragma once"]
    for name in TYPES:
        lines.append(f"struct {name} {{ int tag; }};")
    return "\n".join(lines) + "\n"


def frame_source(frame, nxt, twins):
    """One frame: call the next one, and maybe catch what comes back."""
    lines = ['#include "types.h"', f"int frame_{nxt}(void);" if nxt is not None else ""]
    body = (
        f"return frame_{nxt}();"
        if nxt is not None
        else f"throw {frame['throws']}{{{frame['index']}}};"
    )
    if frame["catches"]:
        lines.append(
            f'int frame_{frame["index"]}(void) {{\n'
            f"  try {{ {body} }}\n"
            f'  catch (const {frame["catches"]} &) {{ return {frame["index"]} + 1; }}\n'
            f"}}"
        )
    else:
        lines.append(f'int frame_{frame["index"]}(void) {{ {body} }}')
    # Identical twins give ICF something real to fold: same body, same tables.
    for twin in twins:
        lines.append(
            f"int {twin}(void) {{ return 0; }}"
        )
    return "\n".join(line for line in lines if line) + "\n"


def entry_source(count, expected):
    return (
        '#include "types.h"\n'
        "#include <cstdlib>\n"
        "int frame_0(void);\n"
        "int main(void) {\n"
        "  int caught;\n"
        "  try { caught = frame_0(); }\n"
        "  catch (...) { caught = 200; }\n"
        f"  return caught == {expected} ? 0 : 1;\n"
        "}\n"
    )


def generate(case, rng, target, mode):
    depth = rng.randint(2, 5)
    thrown = rng.choice(TYPES)
    frames = []
    for index in range(depth):
        # The deepest frame throws; the others may catch the thrown type, a
        # different one, or nothing.
        if index == depth - 1:
            catches = rng.choice((None, rng.choice(TYPES)))
        else:
            catches = rng.choice((None, thrown, rng.choice(TYPES)))
        frames.append(
            {
                "index": index,
                "catches": catches,
                "throws": thrown,
            }
        )

    # The innermost matching frame wins, and the throwing frame counts: it
    # throws inside its own try.
    winner = None
    for frame in reversed(frames):
        if frame["catches"] == thrown:
            winner = frame["index"]
            break
    expected_caught = 200 if winner is None else winner + 1

    write(case / "types.h", types_header())
    for frame in frames:
        nxt = frame["index"] + 1 if frame["index"] + 1 < depth else None
        twins = [f"twin_{frame['index']}_a", f"twin_{frame['index']}_b"]
        write(case / f"f{frame['index']}.cc", frame_source(frame, nxt, twins))
    write(case / "main.cc", entry_source(depth, expected_caught))

    manifest = {
        "frames": frames,
        "thrown": thrown,
        "winner": winner,
        "expected_caught": expected_caught,
        "arch": target.name,
        "mode": mode,
        "coverage": {
            f"arch_{target.name}": True,
            f"mode_{mode}": True,
            "escapes_to_main": winner is None,
            "caught_midchain": winner is not None and winner > 0,
            "caught_at_top": winner == 0,
            "deep_chain": depth >= 4,
        },
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return [f"f{frame['index']}" for frame in frames] + ["main"]


def compile_units(case, target, stems):
    for stem in stems:
        result = run(
            [target.cxx, "-O1", "-fPIC", "-ffunction-sections", "-fdata-sections",
             "-c", "-o", f"{stem}.o", f"{stem}.cc"],
            cwd=case,
        )
        require_success(result, f"compiling {stem}")


def link(case, target, mode, linker, name, output, stems, options, *, candidate=False):
    objects = [f"{stem}.o" for stem in stems]
    result = run(
        [target.cxx, *driver(case, target, mode, linker, name), "-O1", "-o", output, *objects,
         *(f"-Wl,{option}" for option in options)],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"linking {output}", candidate=candidate)


def link_partial(case, target, mode, linker, name, output, stems, *, candidate=False):
    result = run(
        [target.cxx, *driver(case, target, mode, linker, name), "-O1", "-r", "-nostdlib", "-o", output,
         *(f"{stem}.o" for stem in stems)],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"partial-linking {output}", candidate=candidate)


def execute(case, target, program, *, candidate=False):
    result = run([*target.run, case / program], cwd=case, candidate=candidate, timeout=30)
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    if result.returncode < 0:
        raise error(f"{program} died with signal {-result.returncode} (unwinding aborted)")
    raise error(f"{program} reported the wrong handler (exit {result.returncode})")


def fuzz_case(case, bald, rng, targets, modes):
    target, mode = pick(rng, targets, modes)
    stems = generate(case, rng, target, mode)
    compile_units(case, target, stems)
    for name, linker, candidate in (("reference", None, False), ("bald", str(bald), True)):
        # GNU ld has no identical-code folding, so in that mode the variant is
        # Bald's alone. It needs no reference linker: the oracle is the
        # program's own report of which handler ran, not a comparison
        # between images.
        variants = [("plain", []), ("gc", ["--gc-sections"])]
        if candidate or mode == "lld":
            variants.append(("icf", ["--icf=all"]))
        for label, options in variants:
            output = f"{name}-{label}"
            link(case, target, mode, linker, name, output, stems, options, candidate=candidate)
            execute(case, target, output, candidate=candidate)
        # A partial link first, then the program from that one object: the
        # frame tables have to survive being merged before they are consumed.
        link_partial(case, target, mode, linker, name, f"{name}-partial.o", stems[:-1],
                     candidate=candidate)
        link(case, target, mode, linker, name, f"{name}-rel", [f"{name}-partial", "main"], [],
             candidate=candidate)
        execute(case, target, f"{name}-rel", candidate=candidate)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__, reject_extra=False)


def main():
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    targets = [target for target in targets if shutil.which(target.cxx)]
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    if not targets:
        print("skipping semantic unwind fuzzing: no g++")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")

    status, cases, covered = run_covered_cases(
        "bald-unwind-semantic-", budget, seed, lambda case, rng: fuzz_case(case, bald, rng, targets, modes),
        Finding, HarnessError, "manifest.json",
    )
    if status:
        return status
    print(f"{cases} semantic unwind cases, {cases * 7} images — clean "
          f"[{coverage_summary(covered)}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
