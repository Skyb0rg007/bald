"""Common fixture and process plumbing for linker-script semantic fuzzers."""

import json
import os
import shutil
import subprocess

from fuzz_support import (
    add_coverage, coverage_summary, linker_driver_directory, run_cases, sectioned_arrays, write_text,
)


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
    def build(case, linker, name, *, candidate=False):
        directory = linker_driver_directory(case, linker, name)
        result = run([
            "gcc", f"-B{directory}", "-O1", "-no-pie", *flags,
            "-o", f"{name}.out", "main.c", "chunks.c", "-Wl,-T,layout.ld",
        ], cwd=case, candidate=candidate)
        require_success(result, f"linking {name}", candidate=candidate)
    return build


def make_executor(run, finding_error, harness_error, *, absolute=False):
    def execute(case, name, *, candidate=False):
        result = run([case / f"{name}.out"], cwd=case, candidate=candidate)
        if result.returncode == 0:
            return
        error = finding_error if candidate else harness_error
        if result.returncode < 0:
            raise error(f"{name}.out died with signal {-result.returncode}")
        checks = [
            (1, "a chunk read back the wrong contents"),
            (2, "a group's span was not the modeled size"),
            (4, "groups were not in the script's order"),
        ]
        if absolute:
            checks.append((8, "a group did not land at the modeled address"))
        faults = [message for bit, message in checks if result.returncode & bit]
        raise error(f"{name}.out reported: {', '.join(faults)}")
    return execute


def checker_program(groups, chunks, discarded, *, absolute=False):
    """Emit runtime checks shared by additive and absolute script cases."""
    live = [chunk for chunk in chunks if chunk["name"] not in discarded]
    lines = [
        "typedef unsigned long u64;",
        "static void sys_exit(int c) {",
        '  __asm__ volatile("syscall" :: "a"(60L), "D"((long)c));',
        "  __builtin_unreachable();",
        "}",
    ] if absolute else ["#include <stdint.h>"]
    for chunk in live:
        lines.append(f'extern int {chunk["name"]}[{len(chunk["values"])}];')
    for group in groups:
        lines.append(f'extern char {group["start"]}[], {group["end"]}[];')
    lines.append("void _start(void) {" if absolute else "int main(void) {")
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
    for first, second in zip(groups, groups[1:]):
        lines.append(
            f'  if (!(({address_type}){first["start"]} < ({address_type}){second["start"]})) bad |= 4;'
        )
    if absolute:
        for group in groups:
            lines.append(f'  if ((u64){group["start"]} != {group["addr"]}UL) bad |= 8;')
    lines.append("  sys_exit(bad);" if absolute else "  return bad;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_script_cases(budget, seed, bald, fuzz_case, finding_error, harness_error, *, replace=False):
    """Check tool support, run cases, and report coverage for either script mode."""
    label = "SECTIONS replace" if replace else "SECTIONS"
    tools = ("gcc", "ld") if replace else ("gcc",)
    if not all(shutil.which(tool) for tool in tools):
        print(f"skipping {label} fuzzing: no {'/'.join(tools)}")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print(f"skipping {label} fuzzing: x86-64 execution oracle required")
        return 0
    probe = subprocess.run(
        [str(bald), "--no-fork", "-T", "/dev/null", "--version"], capture_output=True
    )
    if b"unknown flag: -T" in probe.stderr:
        print(f"skipping {label} fuzzing: this Bald does not implement SECTIONS")
        return 0

    covered = {}

    def fuzz_one(case, case_rng):
        fuzz_case(case, bald, case_rng)
        add_coverage(covered, case / "manifest.json")

    mode = "replace" if replace else "sections"
    status, cases = run_cases(
        f"bald-script-{mode}-", budget, seed, fuzz_one, finding_error, harness_error
    )
    if status:
        return status
    print(f"{cases} {label} cases — clean [{coverage_summary(covered)}]")
    return 0
