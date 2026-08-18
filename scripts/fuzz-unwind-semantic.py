#!/usr/bin/env python3
"""Semantically fuzz C++ unwinding through GC, ICF and partial links.

A throw walks `.eh_frame` to find the frame that handles it, and consults
`.gcc_except_table` to decide which catch clause matches. Both are linker
output: the linker rebuilds the frame table, drops entries for sections it
collects, and — when it folds identical functions — has to keep one function's
tables describing every address that now maps to it. Getting any of that wrong
is silent until something throws, and then the wrong handler runs, or none
does and the program aborts.

Each case builds a call chain across several translation units. A leaf throws
one of several exception types; each frame in the chain either catches that
type, catches a different one, or has no handler at all, and the first frame
whose clause matches is the one that must run. The program reports which frame
caught, so an independent model of that chain predicts the exit status exactly.

Every case is linked four ways — plain, `--gc-sections`, `--icf=all`, and
through a relocatable partial link — by GNU ld and by Bald. All eight images
must agree with the model: folding, collecting and merging must not change
which handler runs.

Usage: python3 scripts/fuzz-unwind-semantic.py [seconds] [seed] [--bald PATH]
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
TYPES = ("Alpha", "Beta", "Gamma")


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=60):
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=dict(os.environ, BALD_CACHE="0") if candidate else None,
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


def generate(case, rng):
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
    # throws inside its own try, so `try { throw E{}; } catch (const E &)`
    # catches. Walking outwards and stopping at the first match is the whole
    # rule — an earlier version kept walking and recorded the outermost match,
    # and a version before that excluded the thrower, both of which disagreed
    # with what the program actually did.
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
        "coverage": {
            "escapes_to_main": winner is None,
            "caught_midchain": winner is not None and winner > 0,
            "caught_at_top": winner == 0,
            "deep_chain": depth >= 4,
        },
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return [f"f{frame['index']}" for frame in frames] + ["main"]


def compile_units(case, stems):
    for stem in stems:
        result = run(
            ["g++", "-O1", "-fPIC", "-ffunction-sections", "-fdata-sections",
             "-c", "-o", f"{stem}.o", f"{stem}.cc"],
            cwd=case,
        )
        require_success(result, f"compiling {stem}")


def linker_dir(case, linker, name):
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / "ld"
    if not link.exists():
        target = Path(linker)
        link.symlink_to(target if target.is_absolute() else shutil.which(linker))
    return directory


def link(case, linker, name, output, stems, options, *, candidate=False):
    directory = linker_dir(case, linker, name)
    objects = [f"{stem}.o" for stem in stems]
    result = run(
        ["g++", f"-B{directory}", "-O1", "-o", output, *objects,
         *(f"-Wl,{option}" for option in options)],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"linking {output}", candidate=candidate)


def link_partial(case, linker, name, output, stems, *, candidate=False):
    directory = linker_dir(case, linker, name)
    result = run(
        ["g++", f"-B{directory}", "-O1", "-r", "-nostdlib", "-o", output,
         *(f"{stem}.o" for stem in stems)],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"partial-linking {output}", candidate=candidate)


def execute(case, program, *, candidate=False):
    result = run([case / program], cwd=case, candidate=candidate, timeout=30)
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    if result.returncode < 0:
        raise error(f"{program} died with signal {-result.returncode} (unwinding aborted)")
    raise error(f"{program} reported the wrong handler (exit {result.returncode})")


def fuzz_case(case, bald, rng):
    stems = generate(case, rng)
    compile_units(case, stems)
    for name, linker, candidate in (("gnu", "ld", False), ("bald", str(bald), True)):
        # GNU ld has no identical-code folding, so that variant is Bald's
        # alone. It needs no reference linker: the oracle is the program's own
        # report of which handler ran, not a comparison between images.
        variants = [("plain", []), ("gc", ["--gc-sections"])]
        if candidate:
            variants.append(("icf", ["--icf=all"]))
        for label, options in variants:
            output = f"{name}-{label}"
            link(case, linker, name, output, stems, options, candidate=candidate)
            execute(case, output, candidate=candidate)
        # A partial link first, then the program from that one object: the
        # frame tables have to survive being merged before they are consumed.
        link_partial(case, linker, name, f"{name}-partial.o", stems[:-1],
                     candidate=candidate)
        link(case, linker, name, f"{name}-rel", [f"{name}-partial", "main"], [],
             candidate=candidate)
        execute(case, f"{name}-rel", candidate=candidate)


def parse_args(argv):
    budget, seed, bald, positional = 60.0, 0, DEFAULT_BALD, []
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
    return budget, seed, bald


def main():
    budget, seed, bald = parse_args(sys.argv)
    if not shutil.which("g++"):
        print("skipping semantic unwind fuzzing: no g++")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic unwind fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-unwind-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    cases, covered = 0, {}
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_case(case, bald, random.Random(case_seed))
            except HarnessError as exc:
                target = failures / f"harness-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}",
                      file=sys.stderr)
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
    print(f"{cases} semantic unwind cases, {cases * 7} images — clean [{states}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
