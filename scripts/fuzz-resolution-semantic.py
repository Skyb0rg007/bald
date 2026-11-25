#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz ELF symbol resolution and archive extraction.

Cases combine weak, common and strong definitions with strong/weak undefined
references and archive-member dependency graphs.  An independent fixed-point
model predicts the extracted members, winning definitions, common size and
alignment, and an exact 64-bit runtime checksum.  GNU ld validates each
generated case; Bald must agree directly and through every GNU/Bald producer-
consumer combination around a relocatable (`-r`) link.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode. In GNU mode, GNU ld validates the model and
Bald, as `ld.bfd`, must match it. LLD resolves archives by other rules (it does
not care where an archive sits), so in LLD mode the oracle is what LLD
does: Bald, as `ld.lld`, must extract, bind and compute what LLD does.

Usage: uv run --script scripts/fuzz-resolution-semantic.py [seconds] [seed] [--bald PATH]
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
    asm_return,
    direct,
    reference_linker,
    run_target_cases,
    split_arguments,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
MASK64 = (1 << 64) - 1


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=10)
require_success = make_success_checker(Finding, HarnessError)


def assemble(case, target, stem, source):
    write(case / f"{stem}.s", source)
    result = run([target.cc, "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def make_archive(case, target, members):
    result = run([target.ar, "rcs", "libcase.a", *members], cwd=case)
    require_success(result, "building resolution archive")


def definition_source(definition, target):
    name = definition["name"]
    kind = definition["kind"]
    if kind == "common":
        return (
            f".type {name}, @object\n"
            f".comm {name},{definition['size']},{definition['align']}\n"
        )

    binding = ".weak" if kind == "weak" else ".globl"
    if definition["type"] == "func":
        return f"""
.section .text.{name},"ax",@progbits
.p2align 4
{binding} {name}
.type {name}, @function
{name}:
{asm_return(target, definition['value'])}.size {name}, {definition['size']}
"""

    padding = definition["size"] - 8
    return f"""
.section .data.{name},"aw",@progbits
.balign {definition['align']}
{binding} {name}
.type {name}, @object
{name}:
  .quad {definition['value']}
  .zero {padding}
.size {name}, .-{name}
"""


def member_source(member, target):
    index = member["index"]
    parts = [
        f".globl member_{index}_marker\n.set member_{index}_marker, {index + 1}\n",
        definition_source(
            {
                "name": f"trigger_{index}",
                "kind": "strong",
                "type": "func",
                "value": member["trigger_value"],
                "size": 6,
                "align": 16,
            },
            target,
        ),
    ]
    if member["deps"]:
        refs = "\n".join(f"  .quad trigger_{dep}" for dep in member["deps"])
        parts.append(
            f"""
.section .data.member_{index}_refs,"aw",@progbits
.p2align 3
{refs}
"""
        )
    parts.extend(definition_source(definition, target) for definition in member["defs"])
    parts.append('.section .note.GNU-stack,"",@progbits\n')
    return "\n".join(parts)


def eager_source(definitions, target):
    return "\n".join(
        [*(definition_source(definition, target) for definition in definitions),
         '.section .note.GNU-stack,"",@progbits\n']
    )


def entry_source(choice_count, data_count, roots, weak_triggers, weights):
    """`compute()` in C: the weighted sum the model predicts, on any target."""
    lines = [
        RUNTIME_C,
        # Commons can be byte-aligned: read them a byte at a time.
        "typedef u64 __attribute__((aligned(1))) unaligned_u64;",
        *(f"unsigned int choice_{index}(void);" for index in range(choice_count)),
        *(f"extern unaligned_u64 data_{index};" for index in range(data_count)),
        *(f"unsigned int trigger_{member}(void);" for member in roots),
        "u64 compute(void) {",
        "  u64 sum = 0;",
        *(f"  sum += (u64)choice_{index}() * {weights['choice'][index]}u;"
          for index in range(choice_count)),
        *(f"  sum += data_{index} * {weights['data'][index]}u;" for index in range(data_count)),
        *(f"  sum += (u64)trigger_{member}() * {weights['root'][index]}u;"
          for index, member in enumerate(roots)),
        "  return sum;",
        "}",
    ]
    if weak_triggers:
        # Pushed and popped: the compiler does not know a top-level asm
        # changed the section, and would emit what follows into it.
        directives = ['.pushsection .data.weak_refs,"aw",@progbits', ".p2align 3"]
        for member in weak_triggers:
            directives += [f".weak trigger_{member}", f".quad trigger_{member}"]
        directives.append(".popsection")
        quoted = (d.replace('"', '\\"') for d in directives)
        lines.append("__asm__(" + " ".join(f'"{d}\\n"' for d in quoted) + ");")
    return "\n".join(lines) + "\n"


def add_definition(container, definition):
    if any(existing["name"] == definition["name"] for existing in container):
        return False
    container.append(definition)
    return True


def function_definition(name, kind, value):
    return {
        "name": name,
        "kind": kind,
        "type": "func",
        "value": value,
        "size": 6,
        "align": 16,
    }


def data_definition(name, kind, value, size, align):
    return {
        "name": name,
        "kind": kind,
        "type": "object",
        "value": value,
        "size": size,
        "align": align,
    }


def common_definition(name, size, align):
    return {
        "name": name,
        "kind": "common",
        "type": "object",
        "value": 0,
        "size": size,
        "align": align,
    }


def live_definitions(eager, members, live):
    definitions = []
    for bundle in eager:
        definitions.extend(bundle)
    for member in members:
        if member["index"] in live:
            definitions.extend(member["defs"])
    return definitions


def resolution_state(definitions):
    state = {}
    for definition in definitions:
        name = definition["name"]
        old = state.get(name)
        kind = definition["kind"]
        rank = {"weak": 1, "common": 2, "strong": 3}[kind]
        if old is None or rank > old["rank"]:
            state[name] = {
                "rank": rank,
                "winner": dict(definition),
                "commons": [dict(definition)] if kind == "common" else [],
            }
        elif kind == "common" and old["rank"] == 2:
            old["commons"].append(dict(definition))
    for entry in state.values():
        if entry["rank"] == 2:
            winner = entry["winner"]
            winner["size"] = max(item["size"] for item in entry["commons"])
            winner["align"] = max(item["align"] for item in entry["commons"])
    return state


def model_extraction(eager, members, strong_refs):
    live = set()
    while True:
        definitions = live_definitions(eager, members, live)
        state = resolution_state(definitions)
        references = set(strong_refs)
        for member in members:
            if member["index"] in live:
                references.update(f"trigger_{dep}" for dep in member["deps"])

        selected = set()
        for name in references:
            if name in state:
                continue
            for member in members:
                if member["index"] in live:
                    continue
                if name == f"trigger_{member['index']}" or any(
                    definition["name"] == name for definition in member["defs"]
                ):
                    selected.add(member["index"])
                    break

        common_names = {
            name for name, entry in state.items() if entry["rank"] == 2
        }
        for name in common_names:
            for member in members:
                if member["index"] in live:
                    continue
                if any(
                    definition["name"] == name
                    and definition["kind"] == "strong"
                    for definition in member["defs"]
                ):
                    selected.add(member["index"])
                    break

        if not selected - live:
            return live, state
        live.update(selected)


def generate(case, rng, target, mode):
    member_count = rng.randint(6, 11)
    poison_count = rng.randint(1, 2)
    poison = set(rng.sample(range(member_count), poison_count))
    ordinary = [index for index in range(member_count) if index not in poison]
    root_count = rng.randint(1, min(3, len(ordinary)))
    roots = rng.sample(ordinary, root_count)
    choice_count = rng.randint(3, 7)
    data_count = rng.randint(3, 7)
    eager_count = rng.randint(2, 3)
    eager = [[] for _ in range(eager_count)]
    members = [
        {
            "index": index,
            "object": f"member-{index}.o",
            "trigger_value": rng.randint(1000, 9000),
            "deps": [],
            "defs": [],
            "poison": index in poison,
        }
        for index in range(member_count)
    ]

    for index in ordinary:
        candidates = [other for other in ordinary if other != index]
        members[index]["deps"] = rng.sample(
            candidates,
            rng.randint(0, min(3, len(candidates))),
        )

    # Every observed function starts with an eager weak definition. A live
    # archive strong overrides it, but a strong definition in a weak-only
    # poison member must not cause extraction.
    for index in range(choice_count):
        add_definition(
            eager[index % eager_count],
            function_definition(
                f"choice_{index}", "weak", rng.randint(10, 900)
            ),
        )

    # Force one reachable strong override and one unreachable poison override.
    add_definition(
        members[roots[0]]["defs"],
        function_definition("choice_0", "strong", rng.randint(1000, 9000)),
    )
    poison_member = min(poison)
    if choice_count > 1:
        add_definition(
            members[poison_member]["defs"],
            function_definition("choice_1", "strong", rng.randint(1000, 9000)),
        )

    for index in range(choice_count):
        name = f"choice_{index}"
        occupied_strong = any(
            definition["name"] == name and definition["kind"] == "strong"
            for member in members
            for definition in member["defs"]
        )
        for member_index in rng.sample(
            range(member_count), rng.randint(0, min(4, member_count))
        ):
            kind = "weak"
            if not occupied_strong and rng.random() < 0.22:
                kind = "strong"
                occupied_strong = True
            add_definition(
                members[member_index]["defs"],
                function_definition(name, kind, rng.randint(10, 9000)),
            )

    # data_0 is always a common upgraded by a real archive definition;
    # data_1 starts weak and becomes common only when the root member is live.
    data_baselines = ["common", "weak"] + [
        rng.choice(("common", "common", "weak"))
        for _ in range(data_count - 2)
    ]
    for index, baseline in enumerate(data_baselines):
        name = f"data_{index}"
        if baseline == "common":
            declaration_count = rng.randint(2, eager_count)
            for eager_index in rng.sample(range(eager_count), declaration_count):
                add_definition(
                    eager[eager_index],
                    common_definition(
                        name,
                        rng.choice((8, 16, 24, 32, 48, 64)),
                        rng.choice((1, 2, 4, 8, 16, 32, 64)),
                    ),
                )
        else:
            add_definition(
                eager[index % eager_count],
                data_definition(
                    name,
                    "weak",
                    rng.randint(10, 900),
                    rng.choice((8, 16, 24, 32)),
                    rng.choice((8, 16, 32)),
                ),
            )

    upgrade_member = rng.choice(ordinary)
    add_definition(
        members[upgrade_member]["defs"],
        data_definition(
            "data_0",
            "strong",
            rng.randint(1000, 9000),
            rng.choice((8, 16, 24, 32)),
            rng.choice((8, 16, 32)),
        ),
    )
    add_definition(
        members[roots[0]]["defs"],
        common_definition(
            "data_1",
            rng.choice((16, 24, 32, 48, 64)),
            rng.choice((8, 16, 32, 64)),
        ),
    )

    for index, baseline in enumerate(data_baselines):
        name = f"data_{index}"
        occupied_strong = any(
            definition["name"] == name and definition["kind"] == "strong"
            for member in members
            for definition in member["defs"]
        )
        for member_index in rng.sample(
            range(member_count), rng.randint(0, min(4, member_count))
        ):
            if any(
                definition["name"] == name
                for definition in members[member_index]["defs"]
            ):
                continue
            kind = rng.choice(("weak", "common", "common"))
            if (
                not occupied_strong
                and index != 1
                and member_index not in poison
                and rng.random() < 0.20
            ):
                kind = "strong"
                occupied_strong = True
            if kind == "common":
                definition = common_definition(
                    name,
                    rng.choice((8, 16, 24, 32, 48, 64)),
                    rng.choice((1, 2, 4, 8, 16, 32, 64)),
                )
            else:
                definition = data_definition(
                    name,
                    kind,
                    rng.randint(10, 9000),
                    rng.choice((8, 16, 24, 32)),
                    rng.choice((8, 16, 32)),
                )
            add_definition(members[member_index]["defs"], definition)

    # GNU does not use a common introduced by an extracted archive member to
    # pull another member's strong definition. Bald's documented mold-style
    # fixpoint does. Keep this differential target in their shared semantic
    # subset: for a weak eager baseline, do not combine archive common and
    # strong definitions. Eager-common upgrades remain fully exercised.
    for index, baseline in enumerate(data_baselines):
        if baseline != "weak":
            continue
        name = f"data_{index}"
        strong = next(
            (
                (member, definition)
                for member in members
                for definition in member["defs"]
                if definition["name"] == name
                and definition["kind"] == "strong"
            ),
            None,
        )
        has_archive_common = any(
            any(
                definition["name"] == name
                and definition["kind"] == "common"
                for definition in member["defs"]
            )
            for member in members
        )
        if strong is not None and has_archive_common:
            _member, definition = strong
            definition["kind"] = "weak"

    weights = {
        "choice": [rng.randrange(3, 100, 2) for _ in range(choice_count)],
        "data": [rng.randrange(3, 100, 2) for _ in range(data_count)],
        "root": [rng.randrange(3, 100, 2) for _ in roots],
    }
    strong_refs = {
        *(f"choice_{index}" for index in range(choice_count)),
        *(f"data_{index}" for index in range(data_count)),
        *(f"trigger_{index}" for index in roots),
    }
    live, state = model_extraction(eager, members, strong_refs)

    winners = {}
    checksum = 0
    for index in range(choice_count):
        winner = state[f"choice_{index}"]["winner"]
        winners[winner["name"]] = winner
        checksum += weights["choice"][index] * winner["value"]
    for index in range(data_count):
        winner = state[f"data_{index}"]["winner"]
        winners[winner["name"]] = winner
        checksum += weights["data"][index] * winner["value"]
    for index, member_index in enumerate(roots):
        checksum += weights["root"][index] * members[member_index]["trigger_value"]
    checksum &= MASK64

    for index, definitions in enumerate(eager):
        assemble(case, target, f"eager-{index}", eager_source(definitions, target))
    for member in members:
        assemble(case, target, f"member-{member['index']}", member_source(member, target))
    write(case / "entry.c",
          entry_source(choice_count, data_count, roots, sorted(poison), weights))
    require_success(
        run([target.cc, "-O1", *FREESTANDING, "-fno-pic", "-c", "-o", "entry.o", "entry.c"],
            cwd=case),
        "compiling entry.c",
    )
    make_archive(case, target, [member["object"] for member in members])

    manifest = {
        "arch": target.name,
        "mode": mode,
        "choice_count": choice_count,
        "data_count": data_count,
        "eager": eager,
        "members": members,
        "roots": roots,
        "weak_only_triggers": sorted(poison),
        "weights": weights,
        "model": {
            "live_members": sorted(live),
            "winners": winners,
            "checksum": checksum,
        },
        "gc_sections": rng.random() < 0.5,
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return manifest


def symbol_rows(target, path, case, *, candidate=False):
    result = run(
        [target.tool("readelf"), "--symbols", "--wide", path],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"reading symbols from {path}", candidate=candidate)
    rows = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        # POWER prints a function's local entry offset as an extra column.
        line = re.sub(r"\[<localentry>: \d+\]", "", line)
        columns = line.split()
        if len(columns) < 8 or not re.fullmatch(r"\d+:", columns[0]):
            continue
        row = {
            "value": int(columns[1], 16),
            "size": int(columns[2]),
            "type": columns[3],
            "bind": columns[4],
            "ndx": columns[6],
        }
        rows.setdefault(columns[7], []).append(row)
    return rows


def one_defined_row(rows, name, error):
    found = [row for row in rows.get(name, []) if row["ndx"] != "UND"]
    if len(found) != 1:
        raise error(f"{name}: expected one defined symbol row, found {found}")
    return found[0]


def markers(rows):
    return sorted(
        name
        for name in rows
        if re.fullmatch(r"member_\d+_marker", name)
        and any(row["ndx"] != "UND" for row in rows[name])
    )


def validate_symbols(target, path, case, manifest, *, partial, candidate=False):
    error = Finding if candidate else HarnessError
    rows = symbol_rows(target, path, case, candidate=candidate)
    expected_markers = sorted(
        f"member_{index}_marker" for index in manifest["model"]["live_members"]
    )
    actual_markers = markers(rows)
    if actual_markers != expected_markers:
        raise error(
            f"{path}: extracted markers {actual_markers}, model {expected_markers}"
        )

    for name, winner in manifest["model"]["winners"].items():
        row = one_defined_row(rows, name, error)
        expected_bind = "WEAK" if winner["kind"] == "weak" else "GLOBAL"
        if row["bind"] != expected_bind or row["size"] != winner["size"]:
            raise error(
                f"{path}: {name} metadata {row}, expected bind "
                f"{expected_bind}, size {winner['size']}"
            )
        if winner["kind"] == "common":
            if partial:
                if row["ndx"] != "COM" or row["value"] != winner["align"]:
                    raise error(
                        f"{path}: {name} common metadata {row}, expected "
                        f"alignment {winner['align']}"
                    )
            elif row["ndx"] in ("COM", "UND") or row["value"] % winner["align"]:
                raise error(
                    f"{path}: allocated common {name} metadata {row}, expected "
                    f"alignment {winner['align']}"
                )
        elif row["ndx"] in ("COM", "UND"):
            raise error(f"{path}: real definition {name} has index {row['ndx']}")


def facts(target, path, case, manifest, *, candidate=False):
    """What a link decided, without its addresses: the LLD-mode oracle."""
    rows = symbol_rows(target, path, case, candidate=candidate)
    names = [f"choice_{i}" for i in range(manifest["choice_count"])] + [
        f"data_{i}" for i in range(manifest["data_count"])]
    decided = {}
    for name in names:
        decided[name] = sorted(
            (row["bind"], row["size"],
             row["ndx"] if row["ndx"] in ("COM", "UND", "ABS") else "defined")
            for row in rows.get(name, []))
    return {"markers": markers(rows), "symbols": decided}


def execute(target, path, case, expected, *, candidate=False):
    result = run([*target.run, case / path], cwd=case, candidate=candidate)
    expected_bytes = expected.to_bytes(8, "little")
    if result.returncode == 42 and result.stdout == expected_bytes:
        return
    error = Finding if candidate else HarnessError
    raise error(
        f"{Path(path).name}: rc={result.returncode}, stdout={result.stdout.hex()}, "
        f"expected={expected_bytes.hex()}, stderr={result.stderr[-500:]!r}"
    )


def link(linker, output, inputs, case, manifest, *, partial, candidate=False,
         bald_linker=False):
    args = ["--build-id=none"]
    args += ["-r"] if partial else ["-e", "_start"]
    if manifest["gc_sections"] and not partial:
        args.append("--gc-sections")
    if bald_linker:
        args.append("--no-fork")
    result = run([linker, *args, "-o", output, *inputs], cwd=case, candidate=candidate)
    require_success(result, f"building {output}", candidate=candidate)


class Oracle:
    """GNU mode: the model, which GNU ld must reproduce. LLD mode: LLD."""

    def __init__(self, target, mode, case, manifest):
        self.target, self.mode, self.case, self.manifest = target, mode, case, manifest
        self.expected = {}

    def check(self, path, *, partial, reference, candidate):
        target, case, manifest = self.target, self.case, self.manifest
        if not partial:
            if self.mode == "gnu" or reference:
                checksum = manifest["model"]["checksum"]
            else:
                checksum = self.expected["checksum"]
            if self.mode == "lld" and reference:
                # LLD's own result, whatever the GNU-rules model says.
                result = run([*target.run, case / path], cwd=case)
                if result.returncode != 42 or len(result.stdout) != 8:
                    raise HarnessError(f"{path}: LLD's program failed ({result.returncode})")
                self.expected["checksum"] = int.from_bytes(result.stdout, "little")
                manifest["coverage_lld_differs"] = (
                    self.expected["checksum"] != manifest["model"]["checksum"])
            else:
                execute(target, path, case, checksum, candidate=candidate)
        if self.mode == "gnu":
            validate_symbols(target, path, case, manifest, partial=partial,
                             candidate=candidate)
            return
        observed = facts(target, path, case, manifest, candidate=candidate)
        key = "partial" if partial else "final"
        if reference:
            self.expected[key] = observed
        elif observed != self.expected[key]:
            raise Finding(f"{path}: {json.dumps(observed)}\n  LLD: "
                          f"{json.dumps(self.expected[key])}")


def fuzz_case(case, bald, rng, target, mode):
    manifest = generate(case, rng, target, mode)
    oracle = Oracle(target, mode, case, manifest)
    reference = direct(case, mode, reference_linker(target, mode), "reference")
    candidate = direct(case, mode, str(bald), "bald")
    inputs = [
        "entry.o",
        *(f"eager-{index}.o" for index in range(len(manifest["eager"]))),
        "libcase.a",
    ]
    link(reference, "ref-direct", inputs, case, manifest, partial=False)
    oracle.check("ref-direct", partial=False, reference=True, candidate=False)
    link(candidate, "bald-direct", inputs, case, manifest, partial=False, candidate=True,
         bald_linker=True)
    oracle.check("bald-direct", partial=False, reference=False, candidate=True)

    link(reference, "ref-partial.o", inputs, case, manifest, partial=True)
    oracle.check("ref-partial.o", partial=True, reference=True, candidate=False)
    link(candidate, "bald-partial.o", inputs, case, manifest, partial=True, candidate=True,
         bald_linker=True)
    oracle.check("bald-partial.o", partial=True, reference=False, candidate=True)

    # Each partial object consumed by each linker: a defect in one cannot
    # hide behind the same defect in the other.
    combinations = (
        ("ref-partial.o", reference, "ref-ref", False, False),
        ("bald-partial.o", reference, "bald-ref", True, False),
        ("ref-partial.o", candidate, "ref-bald", True, True),
        ("bald-partial.o", candidate, "bald-bald", True, True),
    )
    for partial, linker, output, is_candidate, bald_linker in combinations:
        link(linker, output, [partial], case, manifest, partial=False,
             candidate=is_candidate, bald_linker=bald_linker)
        oracle.check(output, partial=False, reference=False, candidate=is_candidate)
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    own, targets = split_arguments(sys.argv)
    budget, seed, bald = parse_args(own)
    return run_target_cases(
        "semantic resolution", "bald-resolution-semantic-", budget, seed, bald, targets,
        fuzz_case, Finding, HarnessError,
    )


if __name__ == "__main__":
    sys.exit(main())
