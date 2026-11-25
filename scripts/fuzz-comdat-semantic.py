#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz ELF COMDAT selection across direct and partial links.

Each case creates conflicting copies of several multi-section COMDAT groups.
An independent first-in-link-order model predicts the selected function, data,
and local member values. GNU ld validates the generated case; Bald must match
it directly and through every GNU/Bald producer-consumer combination around a
relocatable (`-r`) link. Partial outputs must also preserve exactly the modeled
set of SHT_GROUP signatures.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld.bfd` against GNU ld, or as `ld.lld`
against LLD, which select COMDAT groups by the same first-in-order rule.

Usage: uv run --script scripts/fuzz-comdat-semantic.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import re
import sys
from pathlib import Path

from fuzz_support import (
    make_argument_parser,
    make_runner,
    make_success_checker,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import (
    FREESTANDING,
    RUNTIME_C,
    asm_sum_words,
    direct,
    reference_linker,
    run_target_cases,
    split_arguments,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=10)
require_success = make_success_checker(Finding, HarnessError)


def group_source(copy, target):
    index = copy["group"]
    signature = f"group_{index}"
    data_name = f"group_{index}_data"
    local_name = f".Lgroup_{index}_local"
    binding = ".weak" if copy["binding"] == "weak" else ".globl"
    # On LoongArch a wider alignment is an R_LARCH_ALIGN against a symbol in
    # the object's first such section, which a discarded group takes with it.
    return f"""
.section .text.{signature},"axG",@progbits,{signature},comdat
.p2align {2 if target.name == "loongarch64" else 4}
{binding} {signature}
.type {signature}, @function
{signature}:
{asm_sum_words(target, signature, (data_name, local_name), copy['bias'])}.size {signature}, .-{signature}

.section .rodata.{signature},"aG",@progbits,{signature},comdat
.p2align 2
{binding} {data_name}
.type {data_name}, @object
{data_name}:
  .long {copy['data']}
.size {data_name}, .-{data_name}

.section .rodata.{signature}.local,"aG",@progbits,{signature},comdat
.p2align 2
{local_name}:
  .long {copy['local']}
"""


def entry_source(group_count):
    """`compute()`: each group's value, weighted by its index."""
    lines = [RUNTIME_C, *(f"unsigned int group_{i}(void);" for i in range(group_count))]
    lines += ["u64 compute(void) {", "  u64 sum = 0;"]
    lines += [f"  sum += (u64)group_{i}() * {i % 7 + 1}u;" for i in range(group_count)]
    lines += ["  return sum;", "}"]
    return "\n".join(lines) + "\n"


def assemble(case, target, stem, source):
    write(case / f"{stem}.s", source + '.section .note.GNU-stack,"",@progbits\n')
    result = run([target.cc, "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def make_archive(case, target, members):
    result = run([target.ar, "rcs", "libbundles.a", *members], cwd=case)
    require_success(result, "building COMDAT archive")


def group_signatures(target, path, case, *, candidate=False):
    result = run(
        [target.tool("readelf"), "--section-groups", "--wide", path],
        cwd=case,
        candidate=candidate,
    )
    require_success(
        result,
        f"reading groups from {Path(path).name}",
        candidate=candidate,
    )
    return set(
        re.findall(
            r"\[(group_\d+)\]",
            result.stdout.decode("utf-8", "replace"),
        )
    )


def execute(target, path, case, expected, *, candidate=False):
    result = run([*target.run, path], cwd=case, candidate=candidate)
    if result.returncode == 42 and result.stdout == expected.to_bytes(8, "little"):
        return
    error = Finding if candidate else HarnessError
    raise error(f"{Path(path).name}: exit {result.returncode}, reported "
                f"{result.stdout.hex()}, expected {expected}")


def partial_link(linker, output, inputs, case, *, candidate=False):
    arguments = ["-r", "--build-id=none"] + (["--no-fork"] if candidate else [])
    result = run([linker, *arguments, "-o", output, *inputs], cwd=case, candidate=candidate)
    require_success(result, f"building {output}", candidate=candidate)


def final_link(
    target,
    linker,
    output,
    inputs,
    case,
    expected,
    gc,
    *,
    candidate=False,
    bald_linker=False,
):
    args = ["--build-id=none", "-e", "_start"]
    if gc:
        args.append("--gc-sections")
    if bald_linker:
        args.append("--no-fork")
    result = run(
        [linker, *args, "-o", output, *inputs],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {output}", candidate=candidate)
    execute(target, case / output, case, expected, candidate=candidate)


def generate(case, rng, target, mode):
    group_count = rng.randint(3, 8)
    bundle_count = rng.randint(2, 5)
    bundles = [{"id": index, "copies": []} for index in range(bundle_count)]
    all_copies = []
    for group in range(group_count):
        selected_bundles = rng.sample(
            range(bundle_count),
            rng.randint(2, bundle_count),
        )
        # LLD refuses copies of a group that disagree on binding (no compiler
        # writes them); GNU ld takes them, so only GNU mode mixes them.
        group_binding = rng.choice(("weak", "global"))
        for ordinal, bundle_index in enumerate(selected_bundles):
            copy = {
                "group": group,
                "copy": ordinal,
                "bundle": bundle_index,
                "binding": rng.choice(("weak", "global")) if mode == "gnu" else group_binding,
                "data": rng.randint(1, 61),
                "local": rng.randint(1, 61),
                "bias": rng.randint(1, 61),
            }
            copy["value"] = copy["data"] + copy["local"] + copy["bias"]
            bundles[bundle_index]["copies"].append(copy)
            all_copies.append(copy)

    bundles = [bundle for bundle in bundles if bundle["copies"]]
    rng.shuffle(bundles)
    for bundle in bundles:
        rng.shuffle(bundle["copies"])
        stem = f"bundle-{bundle['id']}"
        assemble(
            case,
            target,
            stem,
            "\n".join(group_source(copy, target) for copy in bundle["copies"]),
        )
        bundle["object"] = f"{stem}.o"

    winners = {}
    for bundle in bundles:
        for copy in bundle["copies"]:
            winners.setdefault(copy["group"], copy)
    if len(winners) != group_count:
        raise HarnessError("generator omitted a COMDAT signature")
    expected = sum(
        (group % 7 + 1) * winners[group]["value"]
        for group in range(group_count)
    )

    write(case / "entry.c", entry_source(group_count))
    require_success(
        run([target.cc, "-O1", *FREESTANDING, "-fno-pic", "-c", "-o", "entry.o", "entry.c"],
            cwd=case),
        "compiling entry.c",
    )
    objects = [bundle["object"] for bundle in bundles]
    split = rng.randint(1, len(objects) - 1)
    prefix = objects[:split]
    suffix = objects[split:]
    prefix_groups = {
        copy["group"]
        for bundle in bundles[:split]
        for copy in bundle["copies"]
    }
    gc = rng.random() < 0.5
    archive_start = rng.randrange(len(objects))
    archive_end = rng.randint(archive_start + 1, len(objects))
    archive_members = objects[archive_start:archive_end]
    make_archive(case, target, archive_members)
    archive_inputs = [
        *objects[:archive_start],
        "--whole-archive",
        "libbundles.a",
        "--no-whole-archive",
        *objects[archive_end:],
    ]
    manifest = {
        "arch": target.name,
        "mode": mode,
        "group_count": group_count,
        "bundles": bundles,
        "objects": objects,
        "split": split,
        "prefix": prefix,
        "suffix": suffix,
        "prefix_groups": sorted(prefix_groups),
        "winners": {str(group): copy for group, copy in winners.items()},
        "expected_sum": expected,
        "gc_sections": gc,
        "archive_start": archive_start,
        "archive_end": archive_end,
        "archive_members": archive_members,
        "archive_inputs": archive_inputs,
        "all_copies": all_copies,
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return (
        objects,
        prefix,
        suffix,
        prefix_groups,
        archive_inputs,
        group_count,
        expected,
        gc,
    )


def fuzz_case(case, bald, rng, target, mode):
    (
        objects,
        prefix,
        suffix,
        prefix_groups,
        archive_inputs,
        group_count,
        expected,
        gc,
    ) = generate(case, rng, target, mode)
    ld = direct(case, mode, reference_linker(target, mode), "reference")
    bald = direct(case, mode, str(bald), "bald")
    direct_inputs = ["entry.o", *objects]
    final_link(target, ld, "gnu-direct", direct_inputs, case, expected, gc)
    final_link(
        target,
        bald,
        "bald-direct",
        direct_inputs,
        case,
        expected,
        gc,
        candidate=True,
        bald_linker=True,
    )

    partial_link(ld, "gnu-partial.o", prefix, case)
    expected_signatures = {f"group_{group}" for group in prefix_groups}
    gnu_signatures = group_signatures(target, "gnu-partial.o", case)
    if gnu_signatures != expected_signatures:
        raise HarnessError(
            f"GNU partial groups {sorted(gnu_signatures)}, model {sorted(expected_signatures)}"
        )

    partial_link(bald, "bald-partial.o", prefix, case, candidate=True)
    bald_signatures = group_signatures(target, "bald-partial.o", case, candidate=True)
    if bald_signatures != expected_signatures:
        raise Finding(
            f"partial groups {sorted(bald_signatures)}, model {sorted(expected_signatures)}"
        )

    combinations = (
        ("gnu-partial.o", ld, "gnu-gnu", False, False),
        ("bald-partial.o", ld, "bald-gnu", True, False),
        ("gnu-partial.o", bald, "gnu-bald", True, True),
        ("bald-partial.o", bald, "bald-bald", True, True),
    )
    for partial, linker, output, candidate, bald_linker in combinations:
        final_link(
            target,
            linker,
            output,
            ["entry.o", partial, *suffix],
            case,
            expected,
            gc,
            candidate=candidate,
            bald_linker=bald_linker,
        )

    archive_direct = ["entry.o", *archive_inputs]
    final_link(target, ld, "gnu-archive-direct", archive_direct, case, expected, gc)
    final_link(
        target,
        bald,
        "bald-archive-direct",
        archive_direct,
        case,
        expected,
        gc,
        candidate=True,
        bald_linker=True,
    )

    partial_link(ld, "gnu-archive-partial.o", archive_inputs, case)
    # Every generated signature occurs in the flattened whole-archive link.
    all_signatures = {f"group_{group}" for group in range(group_count)}
    gnu_archive_signatures = group_signatures(target, "gnu-archive-partial.o", case)
    if gnu_archive_signatures != all_signatures:
        raise HarnessError(
            "GNU archive partial groups "
            f"{sorted(gnu_archive_signatures)}, model {sorted(all_signatures)}"
        )

    partial_link(
        bald,
        "bald-archive-partial.o",
        archive_inputs,
        case,
        candidate=True,
    )
    bald_archive_signatures = group_signatures(target, 
        "bald-archive-partial.o", case, candidate=True
    )
    if bald_archive_signatures != all_signatures:
        raise Finding(
            "archive partial groups "
            f"{sorted(bald_archive_signatures)}, model {sorted(all_signatures)}"
        )

    archive_combinations = (
        ("gnu-archive-partial.o", ld, "archive-gnu-gnu", False, False),
        ("bald-archive-partial.o", ld, "archive-bald-gnu", True, False),
        ("gnu-archive-partial.o", bald, "archive-gnu-bald", True, True),
        ("bald-archive-partial.o", bald, "archive-bald-bald", True, True),
    )
    for partial, linker, output, candidate, bald_linker in archive_combinations:
        final_link(
            target,
            linker,
            output,
            ["entry.o", partial],
            case,
            expected,
            gc,
            candidate=candidate,
            bald_linker=bald_linker,
        )


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    own, targets = split_arguments(sys.argv)
    budget, seed, bald = parse_args(own)
    return run_target_cases(
        "semantic COMDAT", "bald-comdat-semantic-", budget, seed, bald, targets,
        fuzz_case, Finding, HarnessError,
    )


if __name__ == "__main__":
    sys.exit(main())
