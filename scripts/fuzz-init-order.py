#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz static initialization and finalization order.

Nothing about `.init_array` ordering is checkable by eye. The linker sorts
prioritized sections (`.init_array.00101`) ahead of the plain ones, keeps
input order inside each priority, builds `.fini_array` the same way for the
runtime to walk backwards, and does all of that through archive extraction,
partial links and `--gc-sections`. Get any of it wrong and a C++ program
initializes in the wrong order — it still links, still runs, and reads
uninitialized state at some later point that looks nothing like a linker bug.

Each case generates translation units whose constructors and destructors
announce themselves, links them in a shuffled order through a randomly chosen
combination of archives, a relocatable staging step and section GC, and
compares the program's actual output against a model that computes the exact
expected sequence from the priorities and the link order. Archive members are
only extracted when something references them, so a unit whose only content is
a constructor contributes nothing unless it is referenced or pulled in whole —
which the model tracks, because getting that wrong silently drops
initialization.

GNU ld must reproduce the model before Bald is judged against it.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD. The reference must reproduce the model before Bald is judged.

Usage: uv run --script scripts/fuzz-init-order.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import sys
from pathlib import Path

from fuzz_support import (
    coverage_summary,
    make_argument_parser,
    make_runner,
    make_success_checker,
    run_covered_cases,
)
from fuzz_targets import add_target_arguments, driver, pick

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=60)
require_success = make_success_checker(Finding, HarnessError)


def generate(case, rng, target, mode):
    """Build the sources and decide the link shape; return the model."""
    unit_count = rng.randint(2, 4)
    units = []
    for index in range(unit_count):
        entries = []
        for slot in range(rng.randint(1, 3)):
            # A priority of None is a plain constructor: it lands in
            # `.init_array` itself, which the linker places after every
            # prioritized section regardless of the numbers involved.
            # 65535 is GCC's DEFAULT_INIT_PRIORITY: it is spelled as a
            # priority and compiles to the plain `.init_array`, so the model
            # must treat it as unprioritized. Keeping it in the generated
            # source exercises that the linker agrees.
            priority = rng.choice((None, None, 101, 150, 200, 500, 65535))
            modelled = None if priority == 65535 else priority
            for kind in ("ctor", "dtor"):
                if kind == "dtor" and rng.random() < 0.4:
                    continue
                entries.append(
                    {
                        "kind": kind,
                        "unit": index,
                        "slot": slot,
                        "priority": modelled,
                        "written_priority": priority,
                        "name": f"u{index}_{kind}{slot}",
                    }
                )
        units.append({"index": index, "entries": entries})

    for unit in units:
        lines = ["#include <stdio.h>"]
        for entry in unit["entries"]:
            # "ctor"/"dtor" are not attribute names — GCC ignores an
            # unknown attribute with a warning, which once made every
            # generated program empty and the model instantly wrong. The
            # compile is warning-fatal below so that cannot pass quietly.
            written = entry["written_priority"]
            attr = {"ctor": "constructor", "dtor": "destructor"}[entry["kind"]] + (
                f"({written})" if written is not None else ""
            )
            lines.append(
                f'__attribute__(({attr})) static void {entry["name"]}(void) '
                f'{{ puts("{entry["name"]}"); fflush(stdout); }}'
            )
        # Every unit exports one function, so a case can force extraction of
        # an archive member by referencing it from main.
        lines.append(f'int unit{unit["index"]}_touch(void) {{ return {unit["index"]}; }}')
        (case / f"u{unit['index']}.c").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Link shape. Archived units are only extracted when referenced or when
    # the whole archive is taken.
    archived = set()
    whole_archive = False
    if unit_count > 2 and rng.random() < 0.5:
        archived = {rng.randrange(unit_count)}
        whole_archive = rng.random() < 0.5
    touched = {u["index"] for u in units if rng.random() < 0.5}
    staged = rng.random() < 0.3
    gc = rng.random() < 0.3
    order = list(range(unit_count))
    rng.shuffle(order)

    main = ["#include <stdio.h>"]
    for index in sorted(touched):
        main.append(f"int unit{index}_touch(void);")
    main.append("int main(void) {")
    main.append("  int sum = 0;")
    for index in sorted(touched):
        main.append(f"  sum += unit{index}_touch();")
    main.append('  puts("main");')
    main.append("  fflush(stdout);")
    main.append("  return sum >= 0 ? 0 : 1;")
    main.append("}")
    (case / "main.c").write_text("\n".join(main) + "\n", encoding="utf-8")

    # Which units actually contribute: an archived unit needs a reference, or
    # --whole-archive. Everything named directly on the command line is in.
    live = {
        unit["index"]
        for unit in units
        if unit["index"] not in archived or whole_archive or unit["index"] in touched
    }

    # The order: prioritized entries first, by priority; then the plain ones.
    # Ties break by link order, then by definition order within the unit.
    # --whole-archive keeps the archive's member order, which here is a single
    # member, so the link position of the archive is what counts.
    position = {unit: place for place, unit in enumerate(order)}

    def sequence(kind):
        entries = [
            entry
            for unit in units
            if unit["index"] in live
            for entry in unit["entries"]
            if entry["kind"] == kind
        ]
        entries.sort(
            key=lambda e: (
                e["priority"] is None,
                e["priority"] if e["priority"] is not None else 0,
                position[e["unit"]],
                e["slot"],
            )
        )
        return [e["name"] for e in entries]

    # Destructors run backwards through `.fini_array`, so the expected output
    # is the reverse of the order the array was built in.
    expected = sequence("ctor") + ["main"] + list(reversed(sequence("dtor")))

    shape = {
        "order": order,
        "archived": sorted(archived),
        "whole_archive": whole_archive,
        "touched": sorted(touched),
        "staged": staged,
        "gc": gc,
        "live": sorted(live),
        "expected": expected,
        "arch": target.name,
        "mode": mode,
        "coverage": {
            f"arch_{target.name}": True,
            f"mode_{mode}": True,
            "archive": bool(archived),
            "whole_archive": whole_archive,
            "unreferenced_archive_member": bool(archived - touched) and not whole_archive,
            "staged": staged,
            "gc": gc,
            "prioritized": any(
                e["priority"] is not None for u in units for e in u["entries"]
            ),
            "plain": any(e["priority"] is None for u in units for e in u["entries"]),
            "default_priority_spelled": any(
                e["written_priority"] == 65535 for u in units for e in u["entries"]
            ),
        },
    }
    (case / "shape.json").write_text(json.dumps(shape, indent=2) + "\n", encoding="utf-8")
    return shape


def link(case, target, linker, name, shape, *, candidate=False):
    base = [target.cc, *driver(case, target, shape["mode"], linker, name), "-O1",
            "-Werror=attributes"]

    inputs = []
    for unit in shape["order"]:
        source = f"u{unit}.c"
        if unit in shape["archived"]:
            member = f"{name}-u{unit}.o"
            require_success(
                run(base + ["-c", "-o", member, source], cwd=case, candidate=candidate),
                f"compiling {source}",
                candidate=candidate,
            )
            archive = f"lib{name}u{unit}.a"
            (case / archive).unlink(missing_ok=True)
            require_success(
                run([target.ar, "rcs", archive, member], cwd=case),
                "ar",
            )
            if shape["whole_archive"]:
                inputs += ["-Wl,--whole-archive", archive, "-Wl,--no-whole-archive"]
            else:
                inputs.append(archive)
        elif shape["staged"]:
            # A partial link merges the priority sections; the final link must
            # still sort what comes out of it.
            stage = f"{name}-stage{unit}.o"
            require_success(
                run(
                    base + ["-r", "-nostdlib", "-o", stage, source],
                    cwd=case,
                    candidate=candidate,
                ),
                f"partial link of {source}",
                candidate=candidate,
            )
            inputs.append(stage)
        else:
            inputs.append(source)

    flags = ["-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"] if shape["gc"] else []
    require_success(
        run(base + ["-o", f"{name}.out", "main.c"] + inputs + flags, cwd=case, candidate=candidate),
        f"linking {name}",
        candidate=candidate,
    )


def execute(case, target, name, shape, *, candidate=False):
    result = run([*target.run, case / f"{name}.out"], cwd=case, candidate=candidate)
    error = Finding if candidate else HarnessError
    if result.returncode != 0:
        raise error(f"{name}.out exited {result.returncode}")
    actual = result.stdout.decode("utf-8", "replace").split()
    if actual != shape["expected"]:
        raise error(
            f"{name}.out ran initializers in the wrong order\n"
            f"  expected: {' '.join(shape['expected'])}\n"
            f"  actual:   {' '.join(actual)}"
        )


def fuzz_case(case, bald, rng, targets, modes):
    target, mode = pick(rng, targets, modes)
    shape = generate(case, rng, target, mode)
    link(case, target, None, "reference", shape)
    execute(case, target, "reference", shape)
    link(case, target, str(bald), "bald", shape, candidate=True)
    execute(case, target, "bald", shape, candidate=True)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    if not targets:
        print("skipping init-order fuzzing: no gcc/ar")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")

    status, cases, covered = run_covered_cases(
        "bald-init-order-", budget, seed,
        lambda case, rng: fuzz_case(case, bald, rng, targets, modes),
        Finding, HarnessError, "shape.json",
    )
    if status:
        return status
    print(f"{cases} init-order cases — clean [{coverage_summary(covered)}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
