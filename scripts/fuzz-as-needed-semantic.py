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
cannot see a demand introduced later.  Other regular inputs define a DSO root
or introduce a tentative COMMON symbol at independent positions.  A late real
definition cannot undo an already-retained provider, while COMMON optionally
retains a later real definition.  The generator also replaces early weak and
COMMON definitions with later strong winners, and can put a strong regular
reference before that winner, so final global resolution cannot stand in for
positional history.  A second naked entry is isolated from the ordinary graph
and placed before, between, or after two distinct DSO providers of the same
name.  This checks which provider survives and whether the import appears in
`.dynsym`.  Its regular declaration is deliberately OBJECT while every DSO
definition/reference is FUNC, so a retained direct DSO must supply the emitted
type rather than resolution's first, possibly dropped provider. A transitive
reference makes the name participate but leaves the regular OBJECT type.
Every case also retains an isolated DSO with a naked strong FUNC import, then
supplies only a later naked OBJECT declaration from the executable. GNU keeps
the DSO demand live for provider selection but forgives it if none exists and
publishes the executable declaration with the direct DSO's type.

Every library otherwise exports a unique root, probe, and common candidate; a
probe may call roots in later libraries through strong or weak references.
The executable likewise calls some probes strongly and observes some roots
weakly.  An independent one-pass model computes the exact de-duplicated
retained-library set and runtime checksum.  GNU ld must match that model before
Bald is judged against it.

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
    ]
    for alias in dso["aliases"]:
        target = alias["target"]
        lines.extend(
            (
                ".section .text.root,\"ax\",@progbits",
                ".p2align 4",
                f".globl root_{target}",
                f".type root_{target}, @function",
                f"root_{target}:",
                f"  mov ${alias['value']}, %eax",
                "  ret",
                f".size root_{target}, .-root_{target}",
            )
        )
    lines.extend(
        (
            ".data",
            ".p2align 3",
            f".globl common_{index}",
            f".type common_{index}, @object",
            f".size common_{index}, 8",
            f"common_{index}:",
            f"  .quad {dso['root_value']}",
            ".section .text.probe,\"ax\",@progbits",
            ".p2align 4",
            f".globl probe_{index}",
            f".type probe_{index}, @function",
            f"probe_{index}:",
            "  push %r12",
            f"  mov ${dso['probe_value']}, %r12d",
        )
    )
    for edge_index, edge in enumerate(dso["edges"]):
        target = edge["target"]
        if edge["weak"]:
            lines.extend(
                (
                    f"  .weak root_{target}",
                    f"  .type root_{target}, @function",
                    f"  mov root_{target}@GOTPCREL(%rip), %rax",
                    "  test %rax, %rax",
                    f"  je .Lskip_{index}_{edge_index}",
                    "  call *%rax",
                    "  add %eax, %r12d",
                    f".Lskip_{index}_{edge_index}:",
                )
            )
        else:
            lines.extend(
                (
                    f"  .type root_{target}, @function",
                    f"  call root_{target}@PLT",
                    "  add %eax, %r12d",
                )
            )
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
    if plan["definition_target"] is not None:
        lines.extend(
            (
                f"  call root_{plan['definition_target']}@PLT",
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


def definition_source(plan):
    target = plan["definition_target"]
    binding = f".weak root_{target}" if plan["definition_weak"] else f".globl root_{target}"
    return f"""\
.text
.p2align 4
{binding}
.type root_{target}, @function
root_{target}:
  mov ${plan['dsos'][target]['root_value']}, %eax
  ret
.size root_{target}, .-root_{target}
.section .note.GNU-stack,"",@progbits
"""


def common_source(plan):
    return f"""\
.comm common_{plan['common_target']},8,8
.section .note.GNU-stack,"",@progbits
"""


def weak_definition_source(plan):
    target = plan["definition_target"]
    return f"""\
.text
.p2align 4
.weak root_{target}
.type root_{target}, @function
root_{target}:
  mov ${plan['dsos'][target]['root_value']}, %eax
  ret
.size root_{target}, .-root_{target}
.section .note.GNU-stack,"",@progbits
"""


def common_override_source(plan):
    target = plan["common_target"]
    return f"""\
.data
.p2align 3
.globl common_{target}
.type common_{target}, @object
.size common_{target}, 8
common_{target}:
  .quad {plan['dsos'][target]['root_value']}
.section .note.GNU-stack,"",@progbits
"""


def naked_reference_source(plan):
    return f"""\
.globl root_{plan['naked_target']}
.type root_{plan['naked_target']}, @object
.section .note.GNU-stack,"",@progbits
"""


def duplicate_naked_reference_source(plan):
    return f"""\
.globl root_{plan['duplicate_naked_target']}
.type root_{plan['duplicate_naked_target']}, @object
.section .note.GNU-stack,"",@progbits
"""


def orphan_naked_reference_source():
    return """\
.globl orphan_naked
.type orphan_naked, @object
.section .note.GNU-stack,"",@progbits
"""


def orphan_observer_source():
    return """\
.globl orphan_naked
.type orphan_naked, @function
.section .note.GNU-stack,"",@progbits
"""


def expand_loaded(dsos, loaded, start):
    pending = [start]
    while pending:
        index = pending.pop()
        if index in loaded:
            continue
        loaded.add(index)
        pending.extend(dsos[index]["needed"])


def model(
    dsos,
    occurrences,
    regular_position,
    strong_roots,
    naked_position,
    naked_target,
    duplicate_naked_position,
    duplicate_naked_target,
    weak_definition_position,
    definition_position,
    definition_target,
    common_position,
    common_target,
    common_override_position,
):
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

    def add_cause(name, cause):
        unresolved.add(name)
        causes.setdefault(name, set()).add(cause)

    def clear_cause(name, cause):
        if name not in causes:
            return
        causes[name].discard(cause)
        if not causes[name]:
            causes.pop(name)
            unresolved.discard(name)

    def regular_events(position):
        if position == regular_position:
            for index in strong_roots:
                name = f"probe_{index}"
                if name not in resolved:
                    add_cause(name, "program")
            if definition_target is not None:
                name = f"root_{definition_target}"
                if name not in resolved:
                    add_cause(name, "program")
        if position == naked_position:
            name = f"root_{naked_target}"
            if name not in resolved:
                add_cause(name, "program")
        if position == duplicate_naked_position:
            name = f"root_{duplicate_naked_target}"
            if name not in resolved:
                add_cause(name, "program")
        if definition_target is not None and position == weak_definition_position:
            name = f"root_{definition_target}"
            resolved.add(name)
            unresolved.discard(name)
            causes.pop(name, None)
        if definition_target is not None and position == definition_position:
            name = f"root_{definition_target}"
            resolved.add(name)
            unresolved.discard(name)
            causes.pop(name, None)
        if position == common_position:
            name = f"common_{common_target}"
            if name not in resolved:
                add_cause(name, "common")
            # COMMON is a valid fallback for DSO imports after this point, even
            # while its optional demand remains live for a later real provider.
            clear_cause(name, "dso")
            resolved.add(name)
        if position == common_override_position:
            name = f"common_{common_target}"
            resolved.add(name)
            unresolved.discard(name)
            causes.pop(name, None)

    for position, occurrence in enumerate(occurrences):
        regular_events(position)
        dso = dsos[occurrence["dso"]]
        definitions = {
            f"root_{dso['index']}",
            f"probe_{dso['index']}",
            f"common_{dso['index']}",
        }
        definitions.update(f"root_{alias['target']}" for alias in dso["aliases"])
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
                    clear_cause(name, "dso")
            continue
        if dso["index"] in retained_at:
            repeated_direct.append(position)
            continue
        if hits and dso["index"] in loaded and dso["index"] not in available:
            deep_promotions.append(dso["index"])
        retained.append(dso["index"])
        retained_at[dso["index"]] = position
        hit_causes = set().union(*(causes[name] for name in hits)) if hits else set()
        if not occurrence["as_needed"]:
            reasons[dso["index"]] = "unconditional"
        elif hit_causes == {"dso"}:
            reasons[dso["index"]] = "dso"
        elif hit_causes == {"common"}:
            reasons[dso["index"]] = "common"
        elif hit_causes == {"program"}:
            reasons[dso["index"]] = "program"
        else:
            reasons[dso["index"]] = "mixed"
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
            clear_cause(name, "dso")
        for edge in dso["edges"]:
            if not edge["weak"] and edge["target"] not in available:
                name = f"root_{edge['target']}"
                if name not in resolved:
                    add_cause(name, "dso")
    regular_events(len(occurrences))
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
    regular_roots = (
        {plan["definition_target"]}
        if plan["definition_target"] is not None
        else set()
    )
    total = 0
    for index in plan["strong_roots"]:
        dso = dsos[index]
        value = dso["probe_value"]
        for edge in dso["edges"]:
            if (
                not edge["weak"]
                or edge["target"] in loaded
                or edge["target"] in regular_roots
            ):
                value += dsos[edge["target"]]["root_value"]
        total += (index % 7 + 1) * value
    if plan["definition_target"] is not None:
        total += dsos[plan["definition_target"]]["root_value"]
    for index in plan["weak_roots"]:
        if index in loaded or index in regular_roots:
            total += (index % 5 + 3) * dsos[index]["root_value"]
    return total & 255


def loaded_dso_mentions_root(plan, target):
    """Whether the runtime DSO closure has a dynamic symbol named root_TARGET."""
    for index in plan["loaded"]:
        dso = plan["dsos"][index]
        if dso["index"] == target:
            return True
        if any(alias["target"] == target for alias in dso["aliases"]):
            return True
        if any(edge["target"] == target for edge in dso["edges"]):
            return True
    return False


def direct_dso_mentions_root(plan, target):
    """Whether a direct DT_NEEDED DSO has a dynamic symbol for root_TARGET."""
    for index in plan["retained"]:
        dso = plan["dsos"][index]
        if dso["index"] == target:
            return True
        if any(alias["target"] == target for alias in dso["aliases"]):
            return True
        if any(edge["target"] == target for edge in dso["edges"]):
            return True
    return False


def generate(case, rng):
    # Four to seven DSOs participate in the arbitrary reference/dependency
    # graph. One further ordinary DSO is reserved from incoming dependency
    # edges so COMMON always has a provider that cannot become only indirect.
    graph_count = rng.randint(5, 8)
    dependency_count = graph_count - 1
    count = graph_count + 2
    dsos = []
    for index in range(count):
        later = list(range(index + 1, dependency_count))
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
                "aliases": [],
            }
        )

    # Keep one primary/alternate pair outside the ordinary reference and
    # DT_NEEDED graphs. Both export the primary's root with the same value, so
    # a naked UND between their occurrences isolates positional provider
    # selection and dynsym emission without perturbing runtime checksums.
    duplicate_naked_target = graph_count
    duplicate_naked_provider = graph_count + 1
    dsos[duplicate_naked_provider]["aliases"].append(
        {
            "target": duplicate_naked_target,
            "value": dsos[duplicate_naked_target]["root_value"],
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
            for target in range(dependency_count)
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

    strong_roots = sorted(
        rng.sample(range(graph_count), rng.randint(1, min(3, graph_count)))
    )
    weak_candidates = [
        index for index in range(graph_count) if index not in strong_roots
    ]
    weak_roots = sorted(
        rng.sample(weak_candidates, rng.randint(0, min(3, len(weak_candidates))))
    )

    # Preserve one base pass in symbol-reference order so every strong import
    # still has a possible later provider, then insert repeated occurrences at
    # arbitrary positions. Modes belong to occurrences, not libraries.
    occurrences = [
        {
            "dso": index,
            "as_needed": True if index >= graph_count else rng.random() < 0.7,
        }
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
        repeated = rng.randrange(graph_count)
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

    # Exercise regular definitions that arrive before a requester, between a
    # requester and provider, or after the provider was already retained. A
    # no-as-needed requester at the front makes the ordering observable; the
    # generated definition returns the same value as the DSO root so runtime
    # semantics stay comparable whichever definition wins.
    definition_edges = [
        (dso["index"], edge["target"])
        for dso in dsos
        for edge in dso["edges"]
        if not edge["weak"] and edge["target"] not in dso["needed"]
    ]
    definition_target = None
    definition_source_dso = None
    definition_position = None
    definition_weak = False
    weak_definition_position = None
    if definition_edges and rng.random() < 0.85:
        definition_source_dso, definition_target = rng.choice(definition_edges)
        occurrences.insert(
            0, {"dso": definition_source_dso, "as_needed": False}
        )
        first_provider = next(
            position
            for position, occurrence in enumerate(occurrences)
            if occurrence["dso"] == definition_target
        )
        placement = rng.randrange(3)
        if placement == 0:
            definition_position = 0
        elif placement == 1:
            definition_position = rng.randint(1, first_provider)
        else:
            definition_position = rng.randint(first_provider + 1, len(occurrences))
        definition_weak = rng.random() < 0.25
        # A winning weak definition can precede the final strong winner. Its
        # availability must still affect every DSO encountered between the
        # two, even though ordinary global resolution retains only the strong
        # SymRef.
        if not definition_weak and definition_position > 0 and rng.random() < 0.75:
            weak_definition_position = rng.randrange(definition_position)
        # The regular input calls this target strongly. Do not also emit the
        # same name through its weak-observation loop: `.weak name` changes
        # the binding of the one object-wide undefined symbol, erasing the
        # strong demand rather than creating an independent weak reference.
        if definition_target in weak_roots:
            weak_roots.remove(definition_target)

    # COMMON is an independent optional demand for a real definition. Keep its
    # provider out of the input DT_NEEDED graph: an early dropped provider that
    # later becomes only indirect makes GNU reject the link as "DSO missing
    # from command line", a deterministic error case covered by integration.
    # The executable oracle here varies successful retention and fallback.
    common_candidates = [
        index
        for index in range(graph_count)
        if all(index not in dso["needed"] for dso in dsos)
    ]
    common_target = rng.choice(common_candidates)
    common_position = rng.randint(0, len(occurrences))
    common_override_position = None
    if common_position < len(occurrences) and rng.random() < 0.75:
        later_providers = [
            position
            for position, occurrence in enumerate(occurrences)
            if position >= common_position and occurrence["dso"] == common_target
        ]
        if later_providers:
            first_provider = later_providers[0]
            # Split cases between a strong definition that closes COMMON
            # before a provider and one that arrives only after COMMON has
            # already retained it.
            if first_provider > common_position and rng.random() < 0.5:
                common_override_position = rng.randint(
                    common_position + 1, first_provider
                )
            else:
                common_override_position = rng.randint(
                    first_provider + 1, len(occurrences)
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
    # Like COMMON above, keep the naked demand's provider out of every input
    # DT_NEEDED graph. Otherwise an early dropped provider that later becomes
    # indirect is a deliberate "DSO missing from command line" error rather
    # than a successful runtime oracle.
    naked_target = rng.choice(common_candidates)
    if naked_target in weak_roots:
        weak_roots.remove(naked_target)
    naked_position = rng.randint(0, len(occurrences))
    duplicate_primary_position = next(
        position
        for position, occurrence in enumerate(occurrences)
        if occurrence["dso"] == duplicate_naked_target
    )
    duplicate_provider_position = next(
        position
        for position, occurrence in enumerate(occurrences)
        if occurrence["dso"] == duplicate_naked_provider
    )
    duplicate_naked_placement = rng.randrange(3)
    duplicate_naked_position = (
        duplicate_primary_position
        if duplicate_naked_placement == 0
        else duplicate_provider_position
        if duplicate_naked_placement == 1
        else len(occurrences)
    )

    (
        retained,
        retention_reasons,
        loaded,
        available,
        deep_promotions,
        activations,
        retained_at,
        repeated_direct,
    ) = model(
        dsos,
        occurrences,
        regular_position,
        strong_roots,
        naked_position,
        naked_target,
        duplicate_naked_position,
        duplicate_naked_target,
        weak_definition_position,
        definition_position,
        definition_target,
        common_position,
        common_target,
        common_override_position,
    )
    plan = {
        "dsos": dsos,
        "occurrences": occurrences,
        "regular_position": regular_position,
        "regular_archive": regular_archive,
        "naked_position": naked_position,
        "naked_target": naked_target,
        "duplicate_naked_position": duplicate_naked_position,
        "duplicate_naked_target": duplicate_naked_target,
        "duplicate_naked_provider": duplicate_naked_provider,
        "duplicate_naked_placement": duplicate_naked_placement,
        "weak_definition_position": weak_definition_position,
        "definition_position": definition_position,
        "definition_target": definition_target,
        "definition_source_dso": definition_source_dso,
        "definition_weak": definition_weak,
        "common_position": common_position,
        "common_target": common_target,
        "common_override_position": common_override_position,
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
        "orphan_strong_naked": True,
        "naked_strong_undefined": True,
        "naked_undefined_after_provider": any(
            occurrence["dso"] == naked_target
            for occurrence in occurrences[:naked_position]
        ),
        "naked_undefined_retains_provider": (
            naked_target in retained_at and retained_at[naked_target] >= naked_position
        ),
        "naked_undefined_resolved_later": (
            definition_target == naked_target and naked_position < definition_position
        ),
        "naked_dynsym_undefined": (
            definition_target != naked_target
            and loaded_dso_mentions_root(plan, naked_target)
        ),
        "naked_dynsym_omitted": (
            definition_target != naked_target
            and not loaded_dso_mentions_root(plan, naked_target)
        ),
        "naked_distinct_first_provider": (
            duplicate_naked_target in retained_at
            and duplicate_naked_provider not in retained_at
        ),
        "naked_distinct_alternate_provider": (
            duplicate_naked_target not in retained_at
            and duplicate_naked_provider in retained_at
        ),
        "naked_after_distinct_providers": (
            duplicate_naked_target not in retained_at
            and duplicate_naked_provider not in retained_at
        ),
        "regular_definition": definition_target is not None,
        "final_weak_definition": definition_target is not None and definition_weak,
        "regular_reference_before_definition": (
            definition_target is not None and regular_position < definition_position
        ),
        "regular_reference_retains_before_definition": (
            definition_target is not None
            and regular_position < retained_at.get(definition_target, -1)
            < definition_position
        ),
        "weak_definition_before_strong": weak_definition_position is not None,
        "weak_definition_suppresses_provider": (
            weak_definition_position is not None
            and any(
                occurrence["dso"] == definition_target
                for occurrence in occurrences[
                    weak_definition_position:definition_position
                ]
            )
            and definition_target not in retained_at
        ),
        "definition_before_requester": definition_position == 0,
        "definition_between_requester_and_provider": (
            definition_target is not None
            and definition_position > 0
            and any(
                occurrence["dso"] == definition_target
                for occurrence in occurrences[definition_position:]
            )
        ),
        "definition_after_retained_provider": (
            definition_target is not None
            and retained_at.get(definition_target, len(occurrences) + 1)
            < definition_position
        ),
        "definition_suppresses_provider": (
            definition_target is not None
            and definition_source_dso in retained_at
            and retained_at[definition_source_dso] < definition_position
            and definition_target not in retained_at
        ),
        "common_before_provider": any(
            occurrence["dso"] == common_target
            for occurrence in occurrences[common_position:]
        ),
        "common_after_provider": any(
            occurrence["dso"] == common_target
            for occurrence in occurrences[:common_position]
        ),
        "common_retains_provider": retention_reasons.get(common_target)
        in ("common", "mixed"),
        "common_fallback": common_target not in retained_at,
        "common_displaced_by_strong": common_override_position is not None,
        "displaced_common_retains_provider": (
            common_override_position is not None
            and retained_at.get(common_target, len(occurrences) + 1)
            < common_override_position
        ),
        "strong_closes_common_before_provider": (
            common_override_position is not None
            and common_target not in retained_at
            and any(
                occurrence["dso"] == common_target
                for occurrence in occurrences[common_override_position:]
            )
        ),
    }
    for dso in dsos:
        write(case / f"dso_{dso['index']}.s", dso_source(dso))
    write(case / "main.s", main_source())
    write(case / "regular.s", regular_source(plan))
    write(case / "naked-reference.s", naked_reference_source(plan))
    write(
        case / "duplicate-naked-reference.s",
        duplicate_naked_reference_source(plan),
    )
    write(case / "orphan-naked-reference.s", orphan_naked_reference_source())
    write(case / "orphan-observer.s", orphan_observer_source())
    if definition_target is not None:
        write(case / "definition.s", definition_source(plan))
    if weak_definition_position is not None:
        write(case / "weak-definition.s", weak_definition_source(plan))
    write(case / "common.s", common_source(plan))
    if common_override_position is not None:
        write(case / "common-override.s", common_override_source(plan))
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
    orphan = directory / "liborphan-observer.so"
    result = run(
        [
            *linker,
            "-shared",
            "-soname",
            orphan.name,
            "-o",
            orphan,
            "orphan-observer.o",
        ],
        cwd=case,
        candidate=producer == "bald",
    )
    require_success(
        result,
        f"building {producer} {orphan.name}",
        candidate=producer == "bald",
    )


def needed(path, case):
    result = run(["readelf", "-dW", path], cwd=case)
    require_success(result, f"reading dynamic tags from {path}")
    text = result.stdout.decode("utf-8", "replace")
    return re.findall(r"\(NEEDED\).*?\[([^]]+)\]", text)


def dynamic_symbols(path, case):
    result = run(["readelf", "--dyn-syms", "-W", path], cwd=case)
    require_success(result, f"reading dynamic symbols from {path}")
    symbols = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(":"):
            symbols[fields[7].split("@", 1)[0]] = (
                fields[3],
                fields[4],
                fields[6],
            )
    return symbols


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
        if position == plan["naked_position"]:
            command.append("naked-reference.o")
        if position == plan["duplicate_naked_position"]:
            command.append("duplicate-naked-reference.o")
        if position == plan["weak_definition_position"]:
            command.append("weak-definition.o")
        if position == plan["definition_position"]:
            command.append("definition.o")
        if position == plan["common_position"]:
            command.append("common.o")
        if position == plan["common_override_position"]:
            command.append("common-override.o")
        dso = plan["dsos"][occurrence["dso"]]
        command.extend(
            (
                "--as-needed" if occurrence["as_needed"] else "--no-as-needed",
                case / producer / dso["soname"],
            )
        )
    if plan["regular_position"] == len(plan["occurrences"]):
        command.append("libregular.a" if plan["regular_archive"] else "regular.o")
    if plan["naked_position"] == len(plan["occurrences"]):
        command.append("naked-reference.o")
    if plan["duplicate_naked_position"] == len(plan["occurrences"]):
        command.append("duplicate-naked-reference.o")
    if plan["weak_definition_position"] == len(plan["occurrences"]):
        command.append("weak-definition.o")
    if plan["definition_position"] == len(plan["occurrences"]):
        command.append("definition.o")
    if plan["common_position"] == len(plan["occurrences"]):
        command.append("common.o")
    if plan["common_override_position"] == len(plan["occurrences"]):
        command.append("common-override.o")
    command.extend(
        (
            "--no-as-needed",
            case / producer / "liborphan-observer.so",
            "orphan-naked-reference.o",
        )
    )
    result = run(command, cwd=case, candidate=candidate)
    require_success(
        result,
        f"{consumer} final link with {producer} libraries",
        candidate=candidate,
    )

    expected_needed = [plan["dsos"][index]["soname"] for index in plan["retained"]]
    expected_needed.append("liborphan-observer.so")
    actual_needed = needed(output, case)
    if actual_needed != expected_needed:
        error = Finding if candidate else HarnessError
        raise error(
            f"{producer}-libs/{consumer}-link DT_NEEDED {actual_needed}, "
            f"expected {expected_needed}"
        )

    duplicate_name = f"root_{plan['duplicate_naked_target']}"
    actual_symbols = dynamic_symbols(output, case)
    actual_orphan = actual_symbols.get("orphan_naked")
    expected_orphan = ("FUNC", "GLOBAL", "UND")
    if actual_orphan != expected_orphan:
        error = Finding if candidate else HarnessError
        raise error(
            f"{producer}-libs/{consumer}-link dynsym orphan_naked is "
            f"{actual_orphan!r}, expected {expected_orphan!r}"
        )
    if plan["definition_target"] != plan["naked_target"]:
        naked_name = f"root_{plan['naked_target']}"
        expected_naked_undefined = loaded_dso_mentions_root(
            plan, plan["naked_target"]
        )
        actual_naked = actual_symbols.get(naked_name)
        expected_naked = (
            "FUNC" if direct_dso_mentions_root(plan, plan["naked_target"]) else "OBJECT",
            "GLOBAL",
            "UND",
        )
        if (expected_naked_undefined and actual_naked != expected_naked) or (
            not expected_naked_undefined and actual_naked is not None
        ):
            error = Finding if candidate else HarnessError
            raise error(
                f"{producer}-libs/{consumer}-link dynsym {naked_name} is "
                f"{actual_naked!r}, expected "
                f"{repr(expected_naked) if expected_naked_undefined else 'omitted'}"
            )
    expected_undefined = loaded_dso_mentions_root(
        plan, plan["duplicate_naked_target"]
    )
    actual = actual_symbols.get(duplicate_name)
    expected = (
        "FUNC"
        if direct_dso_mentions_root(plan, plan["duplicate_naked_target"])
        else "OBJECT",
        "GLOBAL",
        "UND",
    )
    if (expected_undefined and actual != expected) or (
        not expected_undefined and actual is not None
    ):
        error = Finding if candidate else HarnessError
        raise error(
            f"{producer}-libs/{consumer}-link dynsym {duplicate_name} is "
            f"{actual!r}, expected "
            f"{repr(expected) if expected_undefined else 'omitted'}"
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
    assemble(case, "naked-reference.s", "naked-reference.o")
    assemble(case, "duplicate-naked-reference.s", "duplicate-naked-reference.o")
    assemble(case, "orphan-naked-reference.s", "orphan-naked-reference.o")
    assemble(case, "orphan-observer.s", "orphan-observer.o")
    if plan["definition_target"] is not None:
        assemble(case, "definition.s", "definition.o")
    if plan["weak_definition_position"] is not None:
        assemble(case, "weak-definition.s", "weak-definition.o")
    assemble(case, "common.s", "common.o")
    if plan["common_override_position"] is not None:
        assemble(case, "common-override.s", "common-override.o")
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
