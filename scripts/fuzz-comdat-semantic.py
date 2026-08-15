#!/usr/bin/env python3
"""Semantically fuzz ELF COMDAT selection across direct and partial links.

Each case creates conflicting copies of several multi-section COMDAT groups.
An independent first-in-link-order model predicts the selected function, data,
and local member values. GNU ld validates the generated case; Bald must match
it directly and through every GNU/Bald producer-consumer combination around a
relocatable (`-r`) link. Partial outputs must also preserve exactly the modeled
set of SHT_GROUP signatures.

Usage: python3 scripts/fuzz-comdat-semantic.py [seconds] [seed] [--bald PATH]
"""

import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=10):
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


def group_source(copy):
    index = copy["group"]
    signature = f"group_{index}"
    data_name = f"group_{index}_data"
    local_name = f".Lgroup_{index}_local"
    binding = ".weak" if copy["binding"] == "weak" else ".globl"
    return f"""
.section .text.{signature},"axG",@progbits,{signature},comdat
.p2align 4
{binding} {signature}
.type {signature}, @function
{signature}:
  mov {data_name}(%rip), %eax
  add {local_name}(%rip), %eax
  add ${copy['bias']}, %eax
  ret
.size {signature}, .-{signature}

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
    lines = [
        ".text",
        ".globl _start",
        ".type _start, @function",
        "_start:",
        "  xor %ebx, %ebx",
    ]
    for index in range(group_count):
        weight = index % 7 + 1
        lines.extend(
            (
                f"  call group_{index}",
                f"  imul ${weight}, %eax",
                "  add %eax, %ebx",
            )
        )
    lines.extend(
        (
            "  mov %ebx, %edi",
            "  mov $60, %eax",
            "  syscall",
            ".size _start, .-_start",
        )
    )
    return "\n".join(lines) + "\n"


def assemble(case, stem, source):
    write(case / f"{stem}.s", source)
    result = run(["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def make_archive(case, members):
    result = run(["ar", "rcs", "libbundles.a", *members], cwd=case)
    require_success(result, "building COMDAT archive")


def group_signatures(path, case, *, candidate=False):
    result = run(
        ["readelf", "--section-groups", "--wide", path],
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


def execute(path, case, expected, *, candidate=False):
    result = run([path], cwd=case, candidate=candidate)
    if result.returncode == expected:
        return
    error = Finding if candidate else HarnessError
    if result.returncode < 0:
        detail = f"signal {-result.returncode}"
    else:
        detail = f"exit {result.returncode}"
    raise error(f"{Path(path).name} returned {detail}, expected {expected}")


def partial_link(linker, output, inputs, case, *, candidate=False):
    args = ["-r", "--build-id=none"]
    if candidate:
        args.append("--no-fork")
    result = run(
        [linker, *args, "-o", output, *inputs],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {output}", candidate=candidate)


def final_link(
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
    execute(case / output, case, expected, candidate=candidate)


def generate(case, rng):
    group_count = rng.randint(3, 8)
    bundle_count = rng.randint(2, 5)
    bundles = [{"id": index, "copies": []} for index in range(bundle_count)]
    all_copies = []
    for group in range(group_count):
        selected_bundles = rng.sample(
            range(bundle_count),
            rng.randint(2, bundle_count),
        )
        for ordinal, bundle_index in enumerate(selected_bundles):
            copy = {
                "group": group,
                "copy": ordinal,
                "bundle": bundle_index,
                "binding": rng.choice(("weak", "global")),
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
            stem,
            "\n".join(group_source(copy) for copy in bundle["copies"]),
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
    ) & 0xFF

    assemble(case, "entry", entry_source(group_count))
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
    make_archive(case, archive_members)
    archive_inputs = [
        *objects[:archive_start],
        "--whole-archive",
        "libbundles.a",
        "--no-whole-archive",
        *objects[archive_end:],
    ]
    manifest = {
        "group_count": group_count,
        "bundles": bundles,
        "objects": objects,
        "split": split,
        "prefix": prefix,
        "suffix": suffix,
        "prefix_groups": sorted(prefix_groups),
        "winners": {str(group): copy for group, copy in winners.items()},
        "expected_exit": expected,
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


def fuzz_case(case, bald, rng):
    (
        objects,
        prefix,
        suffix,
        prefix_groups,
        archive_inputs,
        group_count,
        expected,
        gc,
    ) = generate(case, rng)
    direct_inputs = ["entry.o", *objects]
    final_link("ld", "gnu-direct", direct_inputs, case, expected, gc)
    final_link(
        bald,
        "bald-direct",
        direct_inputs,
        case,
        expected,
        gc,
        candidate=True,
        bald_linker=True,
    )

    partial_link("ld", "gnu-partial.o", prefix, case)
    expected_signatures = {f"group_{group}" for group in prefix_groups}
    gnu_signatures = group_signatures("gnu-partial.o", case)
    if gnu_signatures != expected_signatures:
        raise HarnessError(
            f"GNU partial groups {sorted(gnu_signatures)}, model {sorted(expected_signatures)}"
        )

    partial_link(bald, "bald-partial.o", prefix, case, candidate=True)
    bald_signatures = group_signatures("bald-partial.o", case, candidate=True)
    if bald_signatures != expected_signatures:
        raise Finding(
            f"partial groups {sorted(bald_signatures)}, model {sorted(expected_signatures)}"
        )

    combinations = (
        ("gnu-partial.o", "ld", "gnu-gnu", False, False),
        ("bald-partial.o", "ld", "bald-gnu", True, False),
        ("gnu-partial.o", bald, "gnu-bald", True, True),
        ("bald-partial.o", bald, "bald-bald", True, True),
    )
    for partial, linker, output, candidate, bald_linker in combinations:
        final_link(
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
    final_link("ld", "gnu-archive-direct", archive_direct, case, expected, gc)
    final_link(
        bald,
        "bald-archive-direct",
        archive_direct,
        case,
        expected,
        gc,
        candidate=True,
        bald_linker=True,
    )

    partial_link("ld", "gnu-archive-partial.o", archive_inputs, case)
    # Every generated signature occurs in the flattened whole-archive link.
    all_signatures = {f"group_{group}" for group in range(group_count)}
    gnu_archive_signatures = group_signatures("gnu-archive-partial.o", case)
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
    bald_archive_signatures = group_signatures(
        "bald-archive-partial.o", case, candidate=True
    )
    if bald_archive_signatures != all_signatures:
        raise Finding(
            "archive partial groups "
            f"{sorted(bald_archive_signatures)}, model {sorted(all_signatures)}"
        )

    archive_combinations = (
        ("gnu-archive-partial.o", "ld", "archive-gnu-gnu", False, False),
        ("bald-archive-partial.o", "ld", "archive-bald-gnu", True, False),
        ("gnu-archive-partial.o", bald, "archive-gnu-bald", True, True),
        ("bald-archive-partial.o", bald, "archive-bald-bald", True, True),
    )
    for partial, linker, output, candidate, bald_linker in archive_combinations:
        final_link(
            linker,
            output,
            ["entry.o", partial],
            case,
            expected,
            gc,
            candidate=candidate,
            bald_linker=bald_linker,
        )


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
    missing = [
        tool for tool in ("cc", "ar", "ld", "readelf") if not shutil.which(tool)
    ]
    if missing:
        print("skipping semantic COMDAT fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic COMDAT fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-comdat-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    gc_cases = 0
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
                print(
                    f"[{cases}] finding, seed {case_seed}: {exc}",
                    file=sys.stderr,
                )
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            manifest = json.loads((case / "manifest.json").read_text(encoding="utf-8"))
            gc_cases += int(manifest["gc_sections"])
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    print(
        f"{cases} semantic COMDAT cases "
        f"({gc_cases} gc-sections, {cases - gc_cases} ordinary) — clean"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
