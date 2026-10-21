"""Common fixture and process plumbing for linker-script semantic fuzzers."""

import itertools
import json
import subprocess

from fuzz_support import sectioned_arrays, write_text
from fuzz_targets import RUNTIME_C, driver, run_target_cases


def script_chunks(rng):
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
    return chunks


def write_case(case, chunks, groups, discarded, program, script, coverage, *, used=False):
    write_text(case / "chunks.c", sectioned_arrays(chunks, used=used))
    write_text(case / "main.c", program(groups, chunks, discarded))
    write_text(case / "layout.ld", script(groups, sorted(
        chunk["section"] for chunk in chunks if chunk["name"] in discarded)))
    manifest = {
        "chunks": chunks,
        "groups": [{key: value for key, value in group.items() if key != "members"}
                   for group in groups],
        "discarded": sorted(discarded),
        "coverage": coverage,
    }
    write_text(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")


def make_builder(run, require_success, flags):
    def build(case, target, mode, linker, name, *, candidate=False):
        result = run([
            target.cc, *driver(case, target, mode, linker, name), "-O1", "-no-pie", *flags,
            *target.cflags, "-o", f"{name}.out", "main.c", "chunks.c", "-Wl,-T,layout.ld",
        ], cwd=case, candidate=candidate)
        require_success(result, f"linking {name}", candidate=candidate)
    return build


def make_executor(run, finding_error, harness_error, *, absolute=False):
    def execute(case, target, name, *, candidate=False, expected=0):
        """The program's fault bits; with ``expected`` None, only returned."""
        result = run([*target.run, case / f"{name}.out"], cwd=case, candidate=candidate)
        error = finding_error if candidate else harness_error
        if result.returncode < 0:
            raise error(f"{name}.out died with signal {-result.returncode}")
        if absolute:
            # The freestanding checker reports its bits and exits 42.
            if result.returncode != 42 or len(result.stdout) != 8:
                raise error(f"{name}.out failed: exit {result.returncode}")
            status = int.from_bytes(result.stdout, "little")
        else:
            status = result.returncode
        if expected is None or status == expected:
            return status
        checks = [
            (1, "a chunk read back the wrong contents"),
            (2, "a group's span was not the modeled size"),
            (4, "groups were not in the script's order"),
        ]
        if absolute:
            checks.append((8, "a group did not land at the modeled address"))
        faults = [message for bit, message in checks if status & bit]
        raise error(f"{name}.out reported: {', '.join(faults) or 'nothing wrong'}"
                    + ("" if expected == 0 else f" (status {status}, the reference's {expected})"))
    return execute


def checker_program(groups, chunks, discarded, *, absolute=False):
    """Emit runtime checks shared by additive and absolute script cases."""
    live = [chunk for chunk in chunks if chunk["name"] not in discarded]
    lines = [RUNTIME_C] if absolute else ["#include <stdint.h>"]
    for chunk in live:
        lines.append(f'extern int {chunk["name"]}[{len(chunk["values"])}];')
    for group in groups:
        lines.append(f'extern char {group["start"]}[], {group["end"]}[];')
    lines.append("u64 compute(void) {" if absolute else "int main(void) {")
    lines.append("  int bad = 0;")
    for chunk in live:
        for index, value in enumerate(chunk["values"]):
            lines.append(f'  if ({chunk["name"]}[{index}] != {value}) bad |= 1;')
    difference_type = "long" if absolute else "intptr_t"
    address_type = "u64" if absolute else "intptr_t"
    for group in groups:
        lines.append(
            f'  if (({difference_type})({group["end"]} - {group["start"]}) != {group["span"]}) bad |= 2;'
        )
    for first, second in itertools.pairwise(groups):
        lines.append(
            f'  if (!(({address_type}){first["start"]} < ({address_type}){second["start"]})) bad |= 4;'
        )
    if absolute:
        for group in groups:
            lines.append(f'  if ((u64){group["start"]} != {group["addr"]}UL) bad |= 8;')
    lines.append("  return bad;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_script_cases(budget, seed, bald, fuzz_case, finding_error, harness_error, *,
                     replace=False, argv=()):
    """Check tool support, run cases, and report coverage for either script mode.

    ``fuzz_case(case, bald, rng, target, mode)``; ``argv`` holds `--arch` and
    `--mode`, as fuzz_targets.add_target_arguments() takes them.
    """
    label = "SECTIONS replace" if replace else "SECTIONS"
    if bald.exists():
        probe = subprocess.run(
            [str(bald), "--no-fork", "-T", "/dev/null", "--version"], capture_output=True,
            check=False,
        )
        if b"unknown flag: -T" in probe.stderr:
            print(f"skipping {label} fuzzing: this Bald does not implement SECTIONS")
            return 0
    mode = "replace" if replace else "sections"
    return run_target_cases(label, f"bald-script-{mode}-", budget, seed, bald, list(argv),
                            fuzz_case, finding_error, harness_error, tools=("gcc",))
