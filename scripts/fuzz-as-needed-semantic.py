#!/usr/bin/env python3
"""Semantically fuzz positional --as-needed decisions over DSO graphs.

Whether a shared object receives a DT_NEEDED entry is decided at the point it
appears on the link line.  A strong undefined reference from the program can
retain it; a weak one cannot.  Once retained, the DSO's own strong undefined
references can retain later DSOs, while its weak references still cannot.
`--no-as-needed` retains a DSO unconditionally and makes its strong imports
part of the same forward dependency graph.

The symbol-reference graph and input DT_NEEDED graph are independent.  A DSO
may carry an unreferenced dependency, and that dependency may occur before or
after it on the final command line.  Its providers are loaded transitively and
must not also become direct dependencies merely because they are repeated
under --as-needed.  A strong executable reference still promotes one to a
direct dependency.

Each case generates several small libraries and an independent command-line
occurrence sequence.  A library may appear more than once, with each
occurrence independently switching --as-needed: a dropped early occurrence
can be retained later, and an already-indirect occurrence can activate its own
dependencies.  The executable's references live in another positional input,
randomly either a named object or an extracted archive member, so an early DSO
cannot see a demand introduced later.  Every library exports a unique root and
probe; a probe may call roots in later libraries through strong or weak
references.  The executable likewise calls some probes strongly and observes
some roots weakly.  An independent one-pass model computes the exact
de-duplicated retained-library set and runtime checksum.  GNU ld must match
that model before Bald is judged against it.

Libraries are produced by both linkers, then consumed in all four GNU/Bald
producer-consumer combinations.  This checks the candidate's DSO writer and
reader as well as its final --as-needed decision.

Usage: python3 scripts/fuzz-as-needed-semantic.py [seconds] [seed] [--bald PATH]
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
LOADERS = (
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/ld-linux-x86-64.so.2",
)


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=30, env=None):
    child = None
    if candidate or env:
        child = dict(os.environ, **(env or {}))
        if candidate:
            child["BALD_CACHE"] = "0"
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=child,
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
    stderr = result.stderr.decode("utf-8", "replace")[-3000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, contents):
    Path(path).write_text(contents, encoding="utf-8")


def dso_source(dso):
    index = dso["index"]
    lines = [
        ".section .text.root,\"ax\",@progbits",
        ".p2align 4",
        f".globl root_{index}",
        f".type root_{index}, @function",
        f"root_{index}:",
        f"  mov ${dso['root_value']}, %eax",
        "  ret",
        f".size root_{index}, .-root_{index}",
        ".section .text.probe,\"ax\",@progbits",
        ".p2align 4",
        f".globl probe_{index}",
        f".type probe_{index}, @function",
        f"probe_{index}:",
        "  push %r12",
        f"  mov ${dso['probe_value']}, %r12d",
    ]
    for edge_index, edge in enumerate(dso["edges"]):
        target = edge["target"]
        if edge["weak"]:
            lines.extend(
                (
                    f"  .weak root_{target}",
                    f"  mov root_{target}@GOTPCREL(%rip), %rax",
                    "  test %rax, %rax",
                    f"  je .Lskip_{index}_{edge_index}",
                    "  call *%rax",
                    "  add %eax, %r12d",
                    f".Lskip_{index}_{edge_index}:",
                )
            )
        else:
            lines.extend((f"  call root_{target}@PLT", "  add %eax, %r12d"))
    lines.extend(
        (
            "  mov %r12d, %eax",
            "  pop %r12",
            "  ret",
            f".size probe_{index}, .-probe_{index}",
            '.section .note.GNU-stack,"",@progbits',
        )
    )
    return "\n".join(lines) + "\n"


def main_source():
    return """\
.text
.p2align 4
.globl _start
.type _start, @function
_start:
  call regular_probe
  mov %eax, %edi
  and $255, %edi
  mov $60, %eax
  syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""


def regular_source(plan):
    lines = [
        ".text",
        ".p2align 4",
        ".globl regular_probe",
        ".type regular_probe, @function",
        "regular_probe:",
        "  push %rbx",
        "  xor %ebx, %ebx",
    ]
    for index in plan["strong_roots"]:
        lines.extend(
            (
                f"  call probe_{index}@PLT",
                f"  imul ${index % 7 + 1}, %eax",
                "  add %eax, %ebx",
            )
        )
    for slot, index in enumerate(plan["weak_roots"]):
        lines.extend(
            (
                f"  .weak root_{index}",
                f"  mov root_{index}@GOTPCREL(%rip), %rax",
                "  test %rax, %rax",
                f"  je .Lweak_skip_{slot}",
                "  call *%rax",
                f"  imul ${index % 5 + 3}, %eax",
                "  add %eax, %ebx",
                f".Lweak_skip_{slot}:",
            )
        )
    lines.extend(
        (
            "  mov %ebx, %eax",
            "  pop %rbx",
            "  ret",
            ".size regular_probe, .-regular_probe",
            '.section .note.GNU-stack,"",@progbits',
        )
    )
    return "\n".join(lines) + "\n"


def expand_loaded(dsos, loaded, start):
    pending = [start]
    while pending:
        index = pending.pop()
        if index in loaded:
            continue
        loaded.add(index)
        pending.extend(dsos[index]["needed"])


def model(dsos, occurrences, regular_position, strong_roots):
    unresolved = set()
    causes = {}
    resolved = set()
    retained = []
    loaded = set()
    available = set()
    deep_promotions = []
    activations = []
    reasons = {}
    retained_at = {}
    repeated_direct = []
    for position, occurrence in enumerate(occurrences):
        if position == regular_position:
            for index in strong_roots:
                name = f"probe_{index}"
                if name not in resolved:
                    unresolved.add(name)
                    causes[name] = "program"
        dso = dsos[occurrence["dso"]]
        definitions = {f"root_{dso['index']}", f"probe_{dso['index']}"}
        hits = definitions & unresolved
        keep = not occurrence["as_needed"] or bool(hits)
        if not keep:
            # An explicit DSO that is already an immediate dependency does
            # not become direct, but encountering it activates its own
            # immediate DT_NEEDED list for subsequent positional decisions.
            # GNU does not revisit one that appeared before it became
            # available.
            if dso["index"] in available:
                newly_available = set(dso["needed"]) - available
                available.update(dso["needed"])
                if newly_available:
                    activations.append(position)
                for provider in available:
                    name = f"root_{provider}"
                    if causes.get(name) == "dso":
                        unresolved.discard(name)
                        causes.pop(name, None)
            continue
        if dso["index"] in retained_at:
            repeated_direct.append(position)
            continue
        if hits and dso["index"] in loaded and dso["index"] not in available:
            deep_promotions.append(dso["index"])
        retained.append(dso["index"])
        retained_at[dso["index"]] = position
        reasons[dso["index"]] = (
            "unconditional"
            if not occurrence["as_needed"]
            else "dso"
            if all(causes[name] == "dso" for name in hits)
            else "program"
        )
        expand_loaded(dsos, loaded, dso["index"])
        available.add(dso["index"])
        available.update(dso["needed"])
        resolved.update(definitions)
        unresolved.difference_update(definitions)
        for name in definitions:
            causes.pop(name, None)
        # A provider newly reachable through this DSO's own DT_NEEDED list
        # satisfies prior DSO demands without becoming a direct dependency.
        # A program demand remains: GNU promotes that provider to direct.
        for provider in available:
            name = f"root_{provider}"
            if causes.get(name) == "dso":
                unresolved.discard(name)
                causes.pop(name, None)
        for edge in dso["edges"]:
            if not edge["weak"] and edge["target"] not in available:
                name = f"root_{edge['target']}"
                if name not in resolved:
                    unresolved.add(name)
                    causes.setdefault(name, "dso")
    return (
        retained,
        reasons,
        sorted(loaded),
        sorted(available),
        deep_promotions,
        activations,
        retained_at,
        repeated_direct,
    )


def checksum(plan):
    dsos = plan["dsos"]
    loaded = set(plan["loaded"])
    total = 0
    for index in plan["strong_roots"]:
        dso = dsos[index]
        value = dso["probe_value"]
        for edge in dso["edges"]:
            if not edge["weak"] or edge["target"] in loaded:
                value += dsos[edge["target"]]["root_value"]
        total += (index % 7 + 1) * value
    for index in plan["weak_roots"]:
        if index in loaded:
            total += (index % 5 + 3) * dsos[index]["root_value"]
    return total & 255


def generate(case, rng):
    count = rng.randint(4, 7)
    dsos = []
    for index in range(count):
        later = list(range(index + 1, count))
        targets = rng.sample(later, rng.randint(0, min(2, len(later))))
        dsos.append(
            {
                "index": index,
                "soname": f"libneed_{index}.so",
                "root_value": rng.randint(3, 40),
                "probe_value": rng.randint(41, 90),
                "edges": [
                    {
                        "target": target,
                        "weak": rng.random() < 0.4,
                    }
                    for target in sorted(targets)
                ],
                "needed": [],
            }
        )

    # The input dependency graph has its own topological order, independent of
    # final command-line order. That admits both forward and backward
    # DT_NEEDED edges while still letting each producer build providers first.
    build_order = list(range(count))
    rng.shuffle(build_order)
    build_rank = {index: rank for rank, index in enumerate(build_order)}

    # An indirectly loaded DSO must have every strong import declared through
    # its own dependency closure; GNU rejects an undeclared strong dependency
    # there rather than using some later final-link --as-needed candidate. A
    # target is safe to load indirectly when all of its strong-reference
    # providers precede it in the independent build order and are themselves
    # safe. Weak references impose no such requirement.
    indirect_safe = [False] * count
    for index in build_order:
        indirect_safe[index] = all(
            build_rank[edge["target"]] < build_rank[index]
            and indirect_safe[edge["target"]]
            for edge in dsos[index]["edges"]
            if not edge["weak"]
        )

    # Some dependencies coincide with symbol references; others are
    # deliberately unreferenced. --no-as-needed records both kinds.
    for dso in dsos:
        index = dso["index"]
        eligible = [
            target
            for target in range(count)
            if build_rank[target] < build_rank[index] and indirect_safe[target]
        ]
        selected = {
            edge["target"]
            for edge in dso["edges"]
            if edge["target"] in eligible and rng.random() < 0.35
        }
        extras = [target for target in eligible if target not in selected]
        selected.update(rng.sample(extras, rng.randint(0, min(2, len(extras)))))
        dso["needed"] = sorted(selected)

    # Close strong imports for every indirect target. Safety above guarantees
    # each added provider is earlier in build order, so this cannot form a
    # dependency cycle.
    pending = [target for dso in dsos for target in dso["needed"]]
    expanded = set()
    while pending:
        index = pending.pop()
        if index in expanded:
            continue
        expanded.add(index)
        needed = set(dsos[index]["needed"])
        needed.update(
            edge["target"] for edge in dsos[index]["edges"] if not edge["weak"]
        )
        dsos[index]["needed"] = sorted(needed)
        pending.extend(needed)

    strong_roots = sorted(rng.sample(range(count), rng.randint(1, min(3, count))))
    weak_candidates = [index for index in range(count) if index not in strong_roots]
    weak_roots = sorted(
        rng.sample(weak_candidates, rng.randint(0, min(3, len(weak_candidates))))
    )

    # Preserve one base pass in symbol-reference order so every strong import
    # still has a possible later provider, then insert repeated occurrences at
    # arbitrary positions. Modes belong to occurrences, not libraries.
    occurrences = [
        {"dso": index, "as_needed": rng.random() < 0.7}
        for index in range(count)
    ]
    # Bias dependency chains toward the repeat-specific activation state. The
    # prefix is always linkable: the parent is retained before its own ordered
    # base occurrence, while every provider for its strong imports remains in
    # the later base pass.
    activation_candidates = [
        (parent["index"], bridge)
        for parent in dsos
        for bridge in parent["needed"]
        if bridge not in strong_roots
        and set(dsos[bridge]["needed"]) - set(parent["needed"])
    ]
    if activation_candidates and rng.random() < 0.65:
        parent, bridge = rng.choice(activation_candidates)
        occurrences[0:0] = [
            {"dso": bridge, "as_needed": True},
            {"dso": parent, "as_needed": False},
            {"dso": bridge, "as_needed": True},
        ]
    for _ in range(rng.randint(1, min(4, count))):
        repeated = rng.randrange(count)
        # A retained repeat introduces that DSO's strong imports again. Keep
        # repeats with such imports before their ordered base occurrence, so
        # the base occurrences of all providers remain later and GNU has a
        # valid link. Import-free DSOs are safe to repeat anywhere.
        limit = (
            next(
                position
                for position, occurrence in enumerate(occurrences)
                if occurrence["dso"] == repeated
            )
            + 1
            if any(not edge["weak"] for edge in dsos[repeated]["edges"])
            else len(occurrences) + 1
        )
        occurrences.insert(
            rng.randrange(limit),
            {
                "dso": repeated,
                "as_needed": rng.random() < 0.7,
            },
        )

    # The regular object carrying all executable DSO references is itself a
    # positional input. Keep at least one occurrence of every strongly needed
    # provider at or after it so the final link is valid, while allowing
    # earlier occurrences to be dropped (or retained unconditionally).
    last_provider = min(
        max(
            position
            for position, occurrence in enumerate(occurrences)
            if occurrence["dso"] == root
        )
        for root in strong_roots
    )
    regular_position = rng.randint(0, last_provider)
    regular_archive = rng.random() < 0.5

    (
        retained,
        retention_reasons,
        loaded,
        available,
        deep_promotions,
        activations,
        retained_at,
        repeated_direct,
    ) = model(dsos, occurrences, regular_position, strong_roots)
    plan = {
        "dsos": dsos,
        "occurrences": occurrences,
        "regular_position": regular_position,
        "regular_archive": regular_archive,
        "build_order": build_order,
        "strong_roots": strong_roots,
        "weak_roots": weak_roots,
        "retained": retained,
        "loaded": loaded,
        "link_available": available,
        "retention_reasons": retention_reasons,
        "deep_promotions": deep_promotions,
        "activations": activations,
        "retained_at": retained_at,
        "repeated_direct": repeated_direct,
    }
    plan["expected_exit"] = checksum(plan)
    plan["coverage"] = {
        "as_needed": any(occurrence["as_needed"] for occurrence in occurrences),
        "no_as_needed": any(not occurrence["as_needed"] for occurrence in occurrences),
        "weak_program_reference": bool(weak_roots),
        "weak_dso_reference": any(
            edge["weak"] for dso in dsos for edge in dso["edges"]
        ),
        "strong_dso_reference": any(
            not edge["weak"] for dso in dsos for edge in dso["edges"]
        ),
        "transitive_retention": "dso" in retention_reasons.values(),
        "dropped": len(retained) != count,
        "retained_only_by_no_as_needed": any(
            reason == "unconditional" and index not in strong_roots
            for index, reason in retention_reasons.items()
        ),
        "weak_program_provider_dropped": any(
            index not in retained for index in weak_roots
        ),
        "weak_dso_provider_dropped": any(
            dso["index"] in retained
            and any(edge["weak"] and edge["target"] not in loaded for edge in dso["edges"])
            for dso in dsos
        ),
        "input_needed_edge": any(dso["needed"] for dso in dsos),
        "referenced_input_needed_edge": any(
            target in dso["needed"]
            for dso in dsos
            for target in (edge["target"] for edge in dso["edges"])
        ),
        "unreferenced_input_needed_edge": any(
            target not in {edge["target"] for edge in dso["edges"]}
            for dso in dsos
            for target in dso["needed"]
        ),
        "backward_input_needed_edge": any(
            target < dso["index"] for dso in dsos for target in dso["needed"]
        ),
        "forward_input_needed_edge": any(
            target > dso["index"] for dso in dsos for target in dso["needed"]
        ),
        "weak_input_needed_edge": any(
            edge["weak"] and edge["target"] in dso["needed"]
            for dso in dsos
            for edge in dso["edges"]
        ),
        "input_needed_chain": any(
            dsos[target]["needed"] for dso in dsos for target in dso["needed"]
        ),
        "deep_provider_retained_directly": bool(deep_promotions),
        "indirect_dependency_activated": bool(activations),
        "indirect_provider_not_direct": bool(set(loaded) - set(retained)),
        "program_promotes_indirect": any(
            index in strong_roots
            and index in retained
            and any(
                source["index"] in loaded
                and index in source["needed"]
                for source in dsos
            )
            for index in range(count)
        ),
        "weak_program_resolved_indirectly": any(
            index in loaded and index not in retained for index in weak_roots
        ),
        "repeated_input": len({occurrence["dso"] for occurrence in occurrences})
        != len(occurrences),
        "mixed_mode_repeat": any(
            len(
                {
                    occurrence["as_needed"]
                    for occurrence in occurrences
                    if occurrence["dso"] == index
                }
            )
            > 1
            for index in range(count)
        ),
        "dropped_then_retained": any(
            retained_at.get(occurrence["dso"], position) > position
            and occurrence["as_needed"]
            for position, occurrence in enumerate(occurrences)
        ),
        "duplicate_direct_suppressed": bool(repeated_direct),
        "repeat_activates_dependency": any(
            sum(
                prior["dso"] == occurrences[position]["dso"]
                for prior in occurrences[:position]
            )
            for position in activations
        ),
        "regular_after_dso": regular_position > 0,
        "regular_after_provider_occurrence": any(
            occurrence["dso"] in strong_roots
            for occurrence in occurrences[:regular_position]
        ),
        "regular_after_retained_provider": any(
            retained_at.get(root, regular_position) < regular_position
            for root in strong_roots
        ),
        "late_regular_requires_repeat": any(
            any(
                occurrence["dso"] == root
                for occurrence in occurrences[:regular_position]
            )
            and retained_at.get(root, -1) >= regular_position
            for root in strong_roots
        ),
        "regular_archive": regular_archive,
    }
    for dso in dsos:
        write(case / f"dso_{dso['index']}.s", dso_source(dso))
    write(case / "main.s", main_source())
    write(case / "regular.s", regular_source(plan))
    write(case / "manifest.json", json.dumps(plan, indent=2) + "\n")
    return plan


def assemble(case, source, output):
    result = run(["gcc", "-c", "-fpic", "-o", output, source], cwd=case)
    require_success(result, f"assembling {source}")


def build_libraries(case, bald, producer, plan):
    directory = case / producer
    directory.mkdir()
    linker = ["ld"] if producer == "gnu" else [bald, "--no-fork"]
    for index in plan["build_order"]:
        dso = plan["dsos"][index]
        index = dso["index"]
        output = directory / dso["soname"]
        command = [
            *linker,
            "-shared",
            "-soname",
            dso["soname"],
            "-rpath",
            "$ORIGIN",
            "-o",
            output,
            f"dso_{index}.o",
        ]
        expected_needed = []
        for target in dso["needed"]:
            provider = plan["dsos"][target]
            command.extend(("--no-as-needed", directory / provider["soname"]))
            expected_needed.append(provider["soname"])
        result = run(
            command,
            cwd=case,
            candidate=producer == "bald",
        )
        require_success(
            result,
            f"building {producer} {dso['soname']}",
            candidate=producer == "bald",
        )
        actual_needed = needed(output, case)
        if actual_needed != expected_needed:
            error = Finding if producer == "bald" else HarnessError
            raise error(
                f"{producer} {dso['soname']} DT_NEEDED {actual_needed}, "
                f"expected {expected_needed}"
            )


def needed(path, case):
    result = run(["readelf", "-dW", path], cwd=case)
    require_success(result, f"reading dynamic tags from {path}")
    text = result.stdout.decode("utf-8", "replace")
    return re.findall(r"\(NEEDED\).*?\[([^]]+)\]", text)


def link_and_check(case, bald, plan, producer, consumer, loader):
    candidate = producer == "bald" or consumer == "bald"
    linker = ["ld"] if consumer == "gnu" else [bald, "--no-fork"]
    output = case / f"{producer}-libs-{consumer}-link.out"
    command = [
        *linker,
        "-pie",
        "-e",
        "_start",
        "--dynamic-linker",
        loader,
        "-rpath",
        str(case / producer),
        "-o",
        output,
        "main.o",
    ]
    for position, occurrence in enumerate(plan["occurrences"]):
        if position == plan["regular_position"]:
            command.append("libregular.a" if plan["regular_archive"] else "regular.o")
        dso = plan["dsos"][occurrence["dso"]]
        command.extend(
            (
                "--as-needed" if occurrence["as_needed"] else "--no-as-needed",
                case / producer / dso["soname"],
            )
        )
    if plan["regular_position"] == len(plan["occurrences"]):
        command.append("libregular.a" if plan["regular_archive"] else "regular.o")
    result = run(command, cwd=case, candidate=candidate)
    require_success(
        result,
        f"{consumer} final link with {producer} libraries",
        candidate=candidate,
    )

    expected_needed = [plan["dsos"][index]["soname"] for index in plan["retained"]]
    actual_needed = needed(output, case)
    if actual_needed != expected_needed:
        error = Finding if candidate else HarnessError
        raise error(
            f"{producer}-libs/{consumer}-link DT_NEEDED {actual_needed}, "
            f"expected {expected_needed}"
        )

    result = run([output], cwd=case, candidate=candidate)
    if result.returncode != plan["expected_exit"]:
        error = Finding if candidate else HarnessError
        detail = (
            f"signal {-result.returncode}"
            if result.returncode < 0
            else f"exit {result.returncode}"
        )
        raise error(
            f"{producer}-libs/{consumer}-link returned {detail}, "
            f"expected {plan['expected_exit']}; stderr="
            + result.stderr.decode("utf-8", "replace")[-1000:]
        )


def fuzz_case(case, bald, rng, loader):
    plan = generate(case, rng)
    assemble(case, "main.s", "main.o")
    assemble(case, "regular.s", "regular.o")
    if plan["regular_archive"]:
        result = run(["ar", "rcs", "libregular.a", "regular.o"], cwd=case)
        require_success(result, "building regular-input archive")
    for dso in plan["dsos"]:
        assemble(case, f"dso_{dso['index']}.s", f"dso_{dso['index']}.o")
    build_libraries(case, bald, "gnu", plan)
    build_libraries(case, bald, "bald", plan)
    # Establish the model against the system linker first. Any combination
    # involving Bald is a candidate result.
    link_and_check(case, bald, plan, "gnu", "gnu", loader)
    link_and_check(case, bald, plan, "gnu", "bald", loader)
    link_and_check(case, bald, plan, "bald", "gnu", loader)
    link_and_check(case, bald, plan, "bald", "bald", loader)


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
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic --as-needed fuzzing: x86-64 execution oracle required")
        return 0
    if (
        not shutil.which("gcc")
        or not shutil.which("ld")
        or not shutil.which("ar")
        or not shutil.which("readelf")
    ):
        print("skipping semantic --as-needed fuzzing: gcc/binutils unavailable")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    loader = next((path for path in LOADERS if Path(path).exists()), None)
    if loader is None:
        print("skipping semantic --as-needed fuzzing: no x86-64 ELF loader")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-as-needed-semantic-"))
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
                fuzz_case(case, bald, case_rng, loader)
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
    print(f"{cases} semantic --as-needed cases — clean [{states}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
