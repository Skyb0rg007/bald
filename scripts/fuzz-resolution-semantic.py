#!/usr/bin/env python3
"""Semantically fuzz ELF symbol resolution and archive extraction.

Cases combine weak, common and strong definitions with strong/weak undefined
references and archive-member dependency graphs.  An independent fixed-point
model predicts the extracted members, winning definitions, common size and
alignment, and an exact 64-bit runtime checksum.  GNU ld validates each
generated case; Bald must agree directly and through every GNU/Bald producer-
consumer combination around a relocatable (`-r`) link.

Usage: python3 scripts/fuzz-resolution-semantic.py [seconds] [seed] [--bald PATH]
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
MASK64 = (1 << 64) - 1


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


def assemble(case, stem, source):
    write(case / f"{stem}.s", source)
    result = run(["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=case)
    require_success(result, f"assembling {stem}")


def make_archive(case, members):
    result = run(["ar", "rcs", "libcase.a", *members], cwd=case)
    require_success(result, "building resolution archive")


def definition_source(definition):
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
  mov ${definition['value']}, %eax
  ret
.size {name}, .-{name}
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


def member_source(member):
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
            }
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
    parts.extend(definition_source(definition) for definition in member["defs"])
    parts.append('.section .note.GNU-stack,"",@progbits\n')
    return "\n".join(parts)


def eager_source(definitions):
    return "\n".join(
        [*(definition_source(definition) for definition in definitions),
         '.section .note.GNU-stack,"",@progbits\n']
    )


def entry_source(choice_count, data_count, roots, weak_triggers, weights):
    lines = [
        ".text",
        ".globl _start",
        ".type _start, @function",
        "_start:",
        "  xor %ebx, %ebx",
    ]
    for index in range(choice_count):
        lines.extend(
            (
                f"  call choice_{index}",
                "  mov %rax, %rcx",
                f"  imul ${weights['choice'][index]}, %rcx",
                "  add %rcx, %rbx",
            )
        )
    for index in range(data_count):
        lines.extend(
            (
                f"  mov data_{index}(%rip), %rcx",
                f"  imul ${weights['data'][index]}, %rcx",
                "  add %rcx, %rbx",
            )
        )
    for index, member in enumerate(roots):
        lines.extend(
            (
                f"  call trigger_{member}",
                "  mov %rax, %rcx",
                f"  imul ${weights['root'][index]}, %rcx",
                "  add %rcx, %rbx",
            )
        )
    lines.extend(
        (
            "  sub $8, %rsp",
            "  mov %rbx, (%rsp)",
            "  mov $1, %eax",
            "  mov $1, %edi",
            "  mov %rsp, %rsi",
            "  mov $8, %edx",
            "  syscall",
            "  mov $60, %eax",
            "  xor %edi, %edi",
            "  syscall",
            ".size _start, .-_start",
        )
    )
    if weak_triggers:
        lines.append('.section .data.weak_refs,"aw",@progbits')
        lines.append(".p2align 3")
        for member in weak_triggers:
            lines.append(f".weak trigger_{member}")
            lines.append(f".quad trigger_{member}")
    lines.append('.section .note.GNU-stack,"",@progbits')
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


def generate(case, rng):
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
        assemble(case, f"eager-{index}", eager_source(definitions))
    for member in members:
        assemble(case, f"member-{member['index']}", member_source(member))
    assemble(
        case,
        "entry",
        entry_source(choice_count, data_count, roots, sorted(poison), weights),
    )
    make_archive(case, [member["object"] for member in members])

    manifest = {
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


def symbol_rows(path, case, *, candidate=False):
    result = run(
        ["readelf", "--symbols", "--wide", path],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"reading symbols from {path}", candidate=candidate)
    rows = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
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


def validate_symbols(path, case, manifest, *, partial, candidate=False):
    error = Finding if candidate else HarnessError
    rows = symbol_rows(path, case, candidate=candidate)
    expected_markers = {
        f"member_{index}_marker" for index in manifest["model"]["live_members"]
    }
    actual_markers = {
        name
        for name in rows
        if re.fullmatch(r"member_\d+_marker", name)
        and any(row["ndx"] != "UND" for row in rows[name])
    }
    if actual_markers != expected_markers:
        raise error(
            f"{path}: extracted markers {sorted(actual_markers)}, "
            f"model {sorted(expected_markers)}"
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


def execute(path, case, expected, *, candidate=False):
    result = run([path], cwd=case, candidate=candidate)
    expected_bytes = expected.to_bytes(8, "little")
    if result.returncode == 0 and result.stdout == expected_bytes:
        return
    error = Finding if candidate else HarnessError
    raise error(
        f"{Path(path).name}: rc={result.returncode}, stdout={result.stdout.hex()}, "
        f"expected={expected_bytes.hex()}, stderr={result.stderr[-500:]!r}"
    )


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
    manifest,
    *,
    candidate=False,
    bald_linker=False,
):
    args = ["--build-id=none", "-e", "_start"]
    if manifest["gc_sections"]:
        args.append("--gc-sections")
    if bald_linker:
        args.append("--no-fork")
    result = run(
        [linker, *args, "-o", output, *inputs],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {output}", candidate=candidate)
    execute(
        case / output,
        case,
        manifest["model"]["checksum"],
        candidate=candidate,
    )
    validate_symbols(
        output,
        case,
        manifest,
        partial=False,
        candidate=candidate,
    )


def fuzz_case(case, bald, rng):
    manifest = generate(case, rng)
    inputs = [
        "entry.o",
        *(f"eager-{index}.o" for index in range(len(manifest["eager"]))),
        "libcase.a",
    ]
    final_link("ld", "gnu-direct", inputs, case, manifest)
    final_link(
        bald,
        "bald-direct",
        inputs,
        case,
        manifest,
        candidate=True,
        bald_linker=True,
    )

    partial_link("ld", "gnu-partial.o", inputs, case)
    validate_symbols("gnu-partial.o", case, manifest, partial=True)
    partial_link(bald, "bald-partial.o", inputs, case, candidate=True)
    validate_symbols(
        "bald-partial.o", case, manifest, partial=True, candidate=True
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
            [partial],
            case,
            manifest,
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
        print("skipping semantic resolution fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic resolution fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-resolution-semantic-"))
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
            manifest = json.loads(
                (case / "manifest.json").read_text(encoding="utf-8")
            )
            gc_cases += int(manifest["gc_sections"])
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    print(
        f"{cases} semantic resolution cases "
        f"({gc_cases} gc-sections, {cases - gc_cases} ordinary) — clean"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
