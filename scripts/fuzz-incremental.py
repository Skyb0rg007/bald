#!/usr/bin/env python3
"""Fuzz the incremental patcher: a patched link must be a full link.

`soak-incremental.py` drives six fixed target shapes through one kind of edit
— a function body grows or shrinks. That covers the resize ladder, and it is
how the patch paths were built, but almost every other edit a real rebuild
makes is outside it: a symbol appearing or disappearing, a definition changing
binding or visibility, a data object changing size or alignment, a new call
creating a relocation to a symbol that had none.

Each case here builds a random program, links it through the cache, and then
applies random edits one at a time. After every edit the same inputs are
linked from scratch with the cache disabled, and the two outputs must be
byte-identical: whatever the patcher did in place, a full link would have
produced. That is the patcher's whole contract, and it needs no reference
linker to check. Each output is also executed, so a patch that lands
identically but produces a broken program is still caught.

Verdicts are tallied. A run where every cycle fell back to a full link proves
nothing about patching, so the summary reports how many cycles actually took
the patch and null paths.

Usage: python3 scripts/fuzz-incremental.py [seconds] [seed] [--bald PATH]
"""

import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
CFLAGS = ["-O1", "-ffunction-sections", "-fdata-sections", "-fno-pic"]

OPS = (
    "a += x * {k};",
    "a ^= {k};",
    "a -= x + {k};",
    "a |= {k};",
    "a &= 0xffff ^ {k};",
    "a += {k};",
    "a ^= x << ({k} % 5);",
)


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, cache=True, timeout=60):
    env = dict(os.environ)
    if not cache:
        env["BALD_CACHE"] = "0"
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise Finding(f"hang: {' '.join(str(part) for part in cmd)}") from exc


def require_success(result, what, *, candidate=True):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, contents):
    Path(path).write_text(contents, encoding="utf-8")


def body(rng, count):
    return [rng.choice(OPS).format(k=rng.randrange(1, 9999)) for _ in range(count)]


class Unit:
    """One translation unit, as a description that can be edited and rendered."""

    def __init__(self, index):
        self.index = index
        self.name = f"u{index}"
        self.funcs = []
        self.datas = []

    def source(self):
        lines = []
        for data in self.datas:
            attrs = []
            if data["hidden"]:
                attrs.append('__attribute__((visibility("hidden")))')
            if data["align"] > 1:
                attrs.append(f'__attribute__((aligned({data["align"]})))')
            prefix = (" ".join(attrs) + " ") if attrs else ""
            values = ", ".join(str(value) for value in data["values"])
            lines.append(f'{prefix}int {data["name"]}[{len(data["values"])}] = {{ {values} }};')
        for func in self.funcs:
            for callee in func["calls"]:
                lines.append(f"int {callee}(int);")
            attrs = []
            if func["weak"]:
                attrs.append('__attribute__((weak))')
            if func["hidden"]:
                attrs.append('__attribute__((visibility("hidden")))')
            prefix = (" ".join(attrs) + " ") if attrs else ""
            calls = "".join(f' a += {callee}(a);' for callee in func["calls"])
            reads = "".join(
                f' a ^= {data["name"]}[{index % len(data["values"])}];'
                for index, data in enumerate(func["reads"])
            )
            lines.append(
                f'{prefix}int {func["name"]}(int x) {{ int a = x + {func["const"]}; '
                f'{body_text(func)}{calls}{reads} return a; }}'
            )
        return "\n".join(lines) + "\n"


def body_text(func):
    return " ".join(func["body"])


def entry_source(entries):
    calls = " ".join(f"r ^= {name}({index + 1});" for index, name in enumerate(entries))
    declarations = "\n".join(f"int {name}(int);" for name in entries)
    return (
        f"{declarations}\n"
        "void _start(void) {\n"
        f"  int r = 0; {calls}\n"
        '  __asm__ volatile("mov $60, %%eax; mov %0, %%edi; syscall"'
        ' :: "r"(r & 255) : "eax", "edi");\n'
        "}\n"
    )


def compile_unit(case, stem, source):
    write(case / f"{stem}.c", source)
    result = run(["cc", "-c", *CFLAGS, f"{stem}.c"], cwd=case)
    require_success(result, f"compiling {stem}", candidate=False)


def generate(case, rng):
    unit_count = rng.randint(2, 4)
    units = [Unit(index) for index in range(unit_count)]
    entries = []
    for unit in units:
        for slot in range(rng.randint(1, 3)):
            func = {
                "name": f"f{unit.index}_{slot}",
                "body": body(rng, rng.randint(2, 8)),
                "const": rng.randint(1, 40),
                "weak": False,
                "hidden": False,
                "calls": [],
                "reads": [],
            }
            unit.funcs.append(func)
            entries.append(func["name"])
        for slot in range(rng.randint(0, 2)):
            unit.datas.append(
                {
                    "name": f"d{unit.index}_{slot}",
                    "values": [rng.randint(0, 99) for _ in range(rng.randint(1, 4))],
                    "align": rng.choice((1, 1, 4, 16)),
                    "hidden": False,
                }
            )
    # Some functions read their unit's data, so a data edit has to reach code.
    for unit in units:
        for func in unit.funcs:
            if unit.datas and rng.random() < 0.5:
                func["reads"] = [rng.choice(unit.datas)]
    return units, entries


def render(case, units, entries):
    for unit in units:
        compile_unit(case, unit.name, unit.source())
    compile_unit(case, "entry", entry_source(entries))


def link_arguments(bald, units, options):
    objects = [f"{unit.name}.o" for unit in units] + ["entry.o"]
    return [
        str(bald),
        "--no-fork",
        "--incremental",
        "-e",
        "_start",
        "--stats",
        *options,
        "-o",
        "out",
        *objects,
    ]


def verdict(stderr):
    text = stderr.decode("utf-8", "replace")
    if "bald: null-link" in text:
        return "null"
    if "bald: patch-link" in text:
        return "patch"
    return "full"


def check_identity(case, arguments):
    scratch = [part for part in arguments]
    scratch[scratch.index("out")] = "scratch.bin"
    scratch = [part for part in scratch if part != "--stats"]
    result = run(scratch, cwd=case, cache=False)
    require_success(result, "scratch link", candidate=False)
    patched = (case / "out").read_bytes()
    fresh = (case / "scratch.bin").read_bytes()
    if patched != fresh:
        raise Finding(
            "patched output differs from a full link "
            f"({len(patched)} vs {len(fresh)} bytes, "
            f"sha {hashlib.sha256(patched).hexdigest()[:12]} vs "
            f"{hashlib.sha256(fresh).hexdigest()[:12]})"
        )


def execute(case):
    result = run(["./out"], cwd=case, timeout=20)
    if result.returncode < 0:
        raise Finding(f"patched program died with signal {-result.returncode}")


# Weighted toward the edits that stay inside the patch regime. The shape
# edits matter — they are most of what this fuzzer adds over the soak — but
# left uniform they push two thirds of relinks onto the full-link path, which
# tests everything except the patcher.
EDITS = (
    ("body", 5),
    ("const", 5),
    ("data_value", 4),
    ("data_size", 2),
    ("align", 1),
    ("binding", 2),
    ("visibility", 2),
    ("add_call", 2),
    ("drop_call", 2),
    ("add_data", 1),
    ("add_func", 2),
    ("drop_func", 2),
)
EDIT_NAMES = [name for name, _ in EDITS]
EDIT_WEIGHTS = [weight for _, weight in EDITS]


def apply_edit(units, entries, rng):
    """Mutate one unit and report which edit was made."""
    unit = rng.choice([unit for unit in units if unit.funcs])
    func = rng.choice(unit.funcs)
    edit = rng.choices(EDIT_NAMES, weights=EDIT_WEIGHTS)[0]
    if edit == "body":
        # Drift by one op, the way a real edit moves a function: large
        # rewrites leave the patch regime immediately and only ever measure
        # the full-link path.
        if rng.random() < 0.5:
            func["body"].append(rng.choice(OPS).format(k=rng.randrange(1, 9999)))
        elif len(func["body"]) > 2:
            func["body"].pop(rng.randrange(len(func["body"])))
    elif edit == "const":
        func["const"] = rng.randint(1, 40)
    elif edit == "data_value":
        if not unit.datas:
            return "skip"
        data = rng.choice(unit.datas)
        index = rng.randrange(len(data["values"]))
        data["values"][index] = rng.randint(0, 99)
    elif edit == "data_size":
        if not unit.datas:
            return "skip"
        data = rng.choice(unit.datas)
        if rng.random() < 0.5:
            data["values"].append(rng.randint(0, 99))
        elif len(data["values"]) > 1:
            data["values"].pop()
        # A function reading this object indexes modulo its length, so the
        # source stays valid whichever way the size moved.
    elif edit == "align":
        if not unit.datas:
            return "skip"
        rng.choice(unit.datas)["align"] = rng.choice((1, 4, 16, 32))
    elif edit == "binding":
        # The entry point references every function by name, so a weak
        # definition still prevails; what changes is the symbol table entry.
        func["weak"] = not func["weak"]
    elif edit == "visibility":
        func["hidden"] = not func["hidden"]
    elif edit == "add_call":
        # Only ever call further down the unit's list. Calls in both
        # directions are a cycle, and the program recurses until the stack
        # gives out — a broken generator, not a broken link.
        position = unit.funcs.index(func)
        candidates = [
            other["name"]
            for other in unit.funcs[position + 1 :]
            if other["name"] not in func["calls"]
        ]
        if not candidates:
            return "skip"
        func["calls"].append(rng.choice(candidates))
    elif edit == "drop_call":
        if not func["calls"]:
            return "skip"
        func["calls"].pop(rng.randrange(len(func["calls"])))
    elif edit == "add_func":
        # A new definition at the end of the unit, reachable through an
        # existing caller so it cannot be collected: the symbol table, the
        # section list and one caller's relocations all move at once.
        name = f"g{unit.index}_{rng.randrange(100000)}"
        unit.funcs.append(
            {
                "name": name,
                "body": body(rng, rng.randint(2, 6)),
                "const": rng.randint(1, 40),
                "weak": False,
                "hidden": True,
                "calls": [],
                "reads": [],
            }
        )
        caller = rng.choice(unit.funcs[:-1])
        caller["calls"].append(name)
    elif edit == "drop_func":
        # Only an added function can go: the entry point names the originals.
        removable = [
            candidate
            for candidate in unit.funcs
            if candidate["name"].startswith("g")
        ]
        if not removable:
            return "skip"
        victim = rng.choice(removable)
        unit.funcs.remove(victim)
        for other in unit.funcs:
            if victim["name"] in other["calls"]:
                other["calls"].remove(victim["name"])
    elif edit == "add_data":
        slot = len(unit.datas)
        unit.datas.append(
            {
                "name": f"d{unit.index}_{slot}_x{rng.randrange(1000)}",
                "values": [rng.randint(0, 99) for _ in range(rng.randint(1, 3))],
                "align": rng.choice((1, 4, 16)),
                "hidden": False,
            }
        )
    return edit


def fuzz_case(case, bald, rng):
    units, entries = generate(case, rng)
    render(case, units, entries)
    options = []
    if rng.random() < 0.4:
        options.append("--gc-sections")
    if rng.random() < 0.3:
        options.append("-z")
        options.append("now")
    arguments = link_arguments(bald, units, options)
    result = run(arguments, cwd=case)
    require_success(result, "initial link")
    check_identity(case, arguments)
    execute(case)

    tally = {"null": 0, "patch": 0, "full": 0}
    edits = []
    for _ in range(rng.randint(4, 10)):
        # A third of cycles edit two units before relinking. Each drifted file
        # has to pass its own shape check and the combined plan still has to
        # land byte-identical, which is a different regime from one file
        # moving at a time.
        applied = [apply_edit(units, entries, rng)]
        if len(units) > 1 and rng.random() < 0.34:
            applied.append(apply_edit(units, entries, rng))
        edits.extend(applied)
        if all(edit == "skip" for edit in applied):
            continue
        edit = "+".join(sorted(applied))
        render(case, units, entries)
        result = run(arguments, cwd=case)
        require_success(result, f"relink after {edit}")
        tally[verdict(result.stderr)] += 1
        check_identity(case, arguments)
        execute(case)
    write(
        case / "manifest.json",
        json.dumps(
            {
                "units": len(units),
                "entries": entries,
                "options": options,
                "edits": edits,
                "verdicts": tally,
            },
            indent=2,
        )
        + "\n",
    )
    return tally, edits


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
    if not shutil.which("cc"):
        print("skipping incremental fuzzing: no cc")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping incremental fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-incremental-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    cycles = {"null": 0, "patch": 0, "full": 0}
    performed = {}
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                tally, edits = fuzz_case(case, bald, case_rng)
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
            for name, count in tally.items():
                cycles[name] += count
            for edit in edits:
                performed[edit] = performed.get(edit, 0) + 1
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    total = sum(cycles.values())
    kinds = ", ".join(
        f"{edit} {count}" for edit, count in sorted(performed.items()) if edit != "skip"
    )
    print(
        f"{cases} incremental cases, {total} relinks "
        f"({cycles['patch']} patch, {cycles['null']} null, {cycles['full']} full) "
        f"— byte-identical to a full link [{kinds}]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
