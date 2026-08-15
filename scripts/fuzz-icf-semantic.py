#!/usr/bin/env python3
"""Differentially fuzz valid ELF identical-code-folding graphs.

Each case builds a graph of independently sectioned functions and read-only
objects. An independent partition-refinement model predicts which symbols may
share an address under --icf=all or --icf=safe. Bald must agree exactly with
its documented structural policy, including SHT_LLVM_ADDRSIG under `safe`,
merge fragments, and read-only data under `all`. LLD and Gold independently
validate that the generated links execute correctly; their more conservative
or output-equivalence-based folding policies are not treated as identical.

Usage: python3 scripts/fuzz-icf-semantic.py [seconds] [random-seed] [--bald PATH]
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
            [str(x) for x in cmd],
            cwd=cwd,
            env=dict(os.environ, BALD_CACHE="0") if candidate else None,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        error = Finding if candidate else HarnessError
        raise error(f"hang: {' '.join(str(x) for x in cmd)}") from exc


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, contents):
    Path(path).write_text(contents, encoding="utf-8")


def assemble(case, stem, source):
    write(case / f"{stem}.s", source)
    result = run(
        ["clang", "-c", "-o", f"{stem}.o", f"{stem}.s"],
        cwd=case,
    )
    require_success(result, f"assembling {stem}")


def symbol_name(item):
    prefix = "node" if item["kind"] == "text" else "data"
    return f"{prefix}_{item['index']}"


def item_source(item, significant):
    name = symbol_name(item)
    if item["kind"] == "text":
        lines = [
            f'.section .text.{name},"ax",@progbits',
            ".p2align 4",
            f".globl {name}",
            f".type {name}, @function",
            f"{name}:",
            f"  mov ${item['body'] + 1}, %eax",
            "  ret",
        ]
    else:
        lines = [
            f'.section .rodata.{name},"a",@progbits',
            ".p2align 3",
            f".globl {name}",
            f".type {name}, @object",
            f"{name}:",
            f"  .long {item['body'] + 17}",
            f"  .long {0x49CF0000 + item['body']}",
        ]
    for target, addend, style in item["edges"]:
        target_name = symbol_name(target)
        if addend > 0:
            target_name += f"+{addend}"
        elif addend < 0:
            target_name += str(addend)
        if style == "abs64":
            lines.append(f"  .quad {target_name}")
        elif style == "abs32":
            lines.append(f"  .long {target_name}")
        elif style == "pc32":
            # Keep a relocation even for a same-section self-edge. A source
            # expression such as `target-.` is otherwise resolved completely
            # by the assembler and no longer has the modeled structure.
            lines.extend(
                (
                    "  .long 0",
                    f"  .reloc .-4, R_X86_64_PC32, {target_name}",
                )
            )
        else:
            raise HarnessError(f"unknown relocation style {style}")
    if item["literal"] is not None:
        contents, addend = item["literal"]
        target_name = f".Lliteral_{item['index']}"
        if addend > 0:
            target_name += f"+{addend}"
        elif addend < 0:
            target_name += str(addend)
        lines.append(f"  .quad {target_name}")
    lines.append(f".size {name}, .-{name}")
    if item["literal"] is not None:
        contents, _addend = item["literal"]
        lines.extend(
            (
                '.section .rodata.str1.1,"aMS",@progbits,1',
                f".Lliteral_{item['index']}:",
                f'  .asciz "{contents}"',
            )
        )
    if significant:
        lines.append(f".addrsig_sym {name}")
    return "\n".join(lines)


def entry_source(items):
    lines = [
        '.section .text.entry,"ax",@progbits',
        ".globl _start",
        ".type _start, @function",
        "_start:",
        "  xor %ebx, %ebx",
    ]
    expected = 0
    for item in items:
        weight = item["index"] % 7 + 1
        name = symbol_name(item)
        if item["kind"] == "text":
            lines.append(f"  call {name}")
            value = item["body"] + 1
        else:
            lines.append(f"  mov {name}(%rip), %eax")
            value = item["body"] + 17
        lines.extend((f"  imul ${weight}, %eax", "  add %eax, %ebx"))
        expected += weight * value
    lines.extend(
        (
            "  mov %ebx, %edi",
            "  mov $60, %eax",
            "  syscall",
            ".size _start, .-_start",
        )
    )
    return "\n".join(lines) + "\n", expected & 0xFF


def intern(signatures):
    ids = {}
    classes = []
    for signature in signatures:
        if signature not in ids:
            ids[signature] = len(ids)
        classes.append(ids[signature])
    return classes


def modeled_classes(items, mode, significant):
    eligible = {
        item["index"]
        for item in items
        if (
            item["kind"] == "text"
            and (mode == "all" or item["index"] not in significant)
        )
        or (mode == "all" and item["kind"] == "data")
    }
    bases = [
        (
            item["kind"],
            item["body"],
            tuple(style for _target, _addend, style in item["edges"]),
            item["literal"] is not None,
        )
        for item in items
    ]
    eligible_order = sorted(eligible)
    classes = intern([bases[index] for index in eligible_order])
    positions = {item: pos for pos, item in enumerate(eligible_order)}
    for _round in range(len(items) + 1):
        signatures = []
        for index in eligible_order:
            targets = []
            for target, addend, _style in items[index]["edges"]:
                target_index = target["index"]
                if target_index in eligible:
                    target_key = ("class", classes[positions[target_index]])
                else:
                    target_key = ("stable", target_index)
                targets.append((target_key, addend))
            literal = items[index]["literal"]
            if literal is not None:
                contents, addend = literal
                targets.append((("merge", contents), addend))
            signatures.append((bases[index], tuple(targets)))
        refined = intern(signatures)
        if refined == classes:
            break
        classes = refined
    else:
        raise HarnessError("ICF model did not reach a fixed point")

    labels = [("unique", item["index"]) for item in items]
    for index in eligible_order:
        labels[index] = ("class", classes[positions[index]])
    return labels


def normalize_partition(values, names):
    groups = {}
    for name, value in zip(names, values):
        groups.setdefault(value, []).append(name)
    return sorted(tuple(group) for group in groups.values())


def symbol_addresses(path, case, names, *, candidate=False):
    result = run(["readelf", "-sW", path], cwd=case, candidate=candidate)
    require_success(result, f"reading symbols from {Path(path).name}", candidate=candidate)
    wanted = set(names)
    found = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[-1] in wanted and re.fullmatch(r"[0-9a-fA-F]+", fields[1]):
            found[fields[-1]] = int(fields[1], 16)
    missing = wanted - found.keys()
    if missing:
        error = Finding if candidate else HarnessError
        raise error(f"missing symbols in {Path(path).name}: {sorted(missing)}")
    return [found[name] for name in names]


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


def build_graph(rng, mode):
    type_count = rng.randint(5, 9)
    specs = []
    specs.append(
        {"kind": "text", "body": rng.randrange(4), "edges": [], "literal": None}
    )
    specs.append(
        {"kind": "data", "body": rng.randrange(4), "edges": [], "literal": None}
    )
    specs.append(
        {
            "kind": "text",
            "body": rng.randrange(4),
            "edges": [
                (
                    0,
                    rng.choice((-1, 0, 1, 4)),
                    rng.choice(("abs64", "abs32", "pc32")),
                )
            ],
            "literal": ("equal-literal", 0),
        }
    )
    while len(specs) < type_count:
        specs.append(
            {
                "kind": "text" if rng.random() < 0.7 else "data",
                "body": rng.randrange(4),
                "edges": [
                    (
                        rng.randrange(type_count),
                        rng.choice((-1, 0, 0, 1, 4)),
                        rng.choice(("abs64", "abs64", "abs32", "pc32")),
                    )
                    for _ in range(rng.randint(0, 3))
                ],
                "literal": (
                    (rng.choice(("equal-literal", "other-literal", "third-literal")),
                     rng.choice((-1, 0, 0, 1)))
                    if rng.random() < 0.45
                    else None
                ),
            }
        )

    instances = []
    by_type = []
    for type_index, spec in enumerate(specs):
        count = 3 if type_index == 0 else 2 if type_index in (1, 2) else rng.randint(1, 3)
        group = []
        for _ in range(count):
            item = {
                "index": len(instances),
                "type": type_index,
                "kind": spec["kind"],
                "body": spec["body"],
                "edges": [],
                "literal": spec["literal"],
            }
            instances.append(item)
            group.append(item)
        by_type.append(group)

    significant = set()
    if mode == "safe":
        significant.add(by_type[0][0]["index"])
        for item in instances:
            if item["type"] != 0 and item["kind"] == "text" and rng.random() < 0.18:
                significant.add(item["index"])

    for item in instances:
        spec = specs[item["type"]]
        for target_type, addend, style in spec["edges"]:
            choices = by_type[target_type]
            if mode == "safe" and target_type == 0 and item["type"] == 2:
                choices = [target for target in choices if target["index"] not in significant]
            item["edges"].append((rng.choice(choices), addend, style))
    return specs, instances, significant


def generate(case, rng, mode):
    specs, items, significant = build_graph(rng, mode)
    group_count = rng.randint(1, min(3, len(items)))
    groups = [[] for _ in range(group_count)]
    shuffled = items[:]
    rng.shuffle(shuffled)
    for position, item in enumerate(shuffled):
        groups[position % group_count].append(item)
    inputs = []
    for group_index, group in enumerate(groups):
        source = [".addrsig"]
        source.extend(item_source(item, item["index"] in significant) for item in group)
        stem = f"items-{group_index}"
        assemble(case, stem, "\n".join(source) + "\n")
        inputs.append(f"{stem}.o")
    source, expected_exit = entry_source(items)
    assemble(case, "entry", source)
    inputs.insert(0, "entry.o")

    names = [symbol_name(item) for item in items]
    labels = modeled_classes(items, mode, significant)
    expected_partition = normalize_partition(labels, names)
    manifest = {
        "mode": mode,
        "types": specs,
        "items": [
            {
                **{key: value for key, value in item.items() if key != "edges"},
                "edges": [
                    {"target": target["index"], "addend": addend, "style": style}
                    for target, addend, style in item["edges"]
                ],
            }
            for item in items
        ],
        "significant": sorted(significant),
        "expected_partition": expected_partition,
        "expected_exit": expected_exit,
        "inputs": inputs,
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return inputs, names, expected_partition, expected_exit


def link_and_partition(linker, output, mode, inputs, names, case, *, gold=False, candidate=False):
    args = [f"--icf={mode}", "--build-id=none", "-e", "_start"]
    if gold:
        args.append("--icf-iterations=16")
    if candidate:
        args.append("--no-fork")
    result = run(
        [linker, *args, "-o", output, *inputs],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"{Path(linker).name} {mode} link", candidate=candidate)
    addresses = symbol_addresses(output, case, names, candidate=candidate)
    return normalize_partition(addresses, names)


def fuzz_case(case, bald, rng, mode):
    inputs, names, expected_partition, expected_exit = generate(case, rng, mode)
    link_and_partition("ld.lld", "lld-program", mode, inputs, names, case)
    execute(case / "lld-program", case, expected_exit)

    if mode == "all":
        link_and_partition(
            "ld.gold", "gold-program", mode, inputs, names, case, gold=True
        )
        execute(case / "gold-program", case, expected_exit)

    bald_partition = link_and_partition(
        bald,
        "bald-program",
        mode,
        inputs,
        names,
        case,
        candidate=True,
    )
    if bald_partition != expected_partition:
        raise Finding(
            f"partition mismatch: bald {bald_partition}, model {expected_partition}"
        )
    execute(case / "bald-program", case, expected_exit, candidate=True)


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
        tool
        for tool in ("clang", "ld.lld", "ld.gold", "readelf")
        if not shutil.which(tool)
    ]
    if missing:
        print("skipping semantic ICF fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic ICF fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-icf-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    modes = {"all": 0, "safe": 0}
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            mode = "all" if cases % 2 == 0 else "safe"
            case_rng = random.Random(case_seed)
            case = work / f"case-{cases:06d}-{mode}"
            case.mkdir()
            try:
                fuzz_case(case, bald, case_rng, mode)
            except HarnessError as exc:
                target = failures / f"harness-{case_seed}-{mode}"
                os.replace(case, target)
                print(
                    f"harness error at case {cases}, seed {case_seed}, mode {mode}: {exc}",
                    file=sys.stderr,
                )
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{mode}-{digest}"
                os.replace(case, target)
                print(
                    f"[{cases}] finding, seed {case_seed}, mode {mode}: {exc}",
                    file=sys.stderr,
                )
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            cases += 1
            modes[mode] += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    print(
        f"{cases} semantic ICF graph cases "
        f"({modes['all']} all, {modes['safe']} safe) — clean"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
