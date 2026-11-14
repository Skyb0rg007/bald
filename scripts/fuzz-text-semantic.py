#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz valid GNU version and input linker scripts.

Unlike fuzz-text.py, which mutates arbitrary bytes and looks for crashes, this
fuzzer generates valid scripts and uses GNU ld plus execution as its oracle.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD, whose version-script precedence is its own.

Usage: uv run --script scripts/fuzz-text-semantic.py [seconds] [random-seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""


import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from script_support import load_script

from fuzz_support import (
    make_argument_parser,
    make_case_runner,
    make_success_checker,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import (
    FREESTANDING,
    RUNTIME_C,
    TARGETS,
    Target,
    add_target_arguments,
    asm_return,
    direct,
    reference_linker,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
SYMBOLS = {
    "api_alpha": 3,
    "api_beta": 5,
    "api_gamma": 7,
    "helper_one": 11,
    "helper_two": 13,
    "private_hidden": 17,
}


# The case's target and mode: every tool, link and run below uses them.
TARGET: Target = TARGETS["x86_64"]
MODE = "gnu"

# Share the relocation harness's GNU emulation names for direct cross links.
EMULATIONS = {name: target["emu"] for name, target in load_script("fuzz-relocations.py").ARCHES.items()}

# What the scripts name each target as, and where its loader lives.
FORMATS = {
    "x86_64": ("elf64-x86-64", "i386:x86-64", "/lib64/ld-linux-x86-64.so.2"),
    "aarch64": ("elf64-littleaarch64", "aarch64", "/lib/ld-linux-aarch64.so.1"),
    "riscv64": ("elf64-littleriscv", "riscv", "/lib/ld-linux-riscv64-lp64d.so.1"),
    "loongarch64": ("elf64-loongarch", "loongarch", "/lib64/ld-linux-loongarch-lp64d.so.1"),
    "ppc64le": ("elf64-powerpcle", "powerpc:common64", "/lib64/ld64.so.2"),
}


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, timeout=10, env=None, timeout_error=Finding):
    try:
        return subprocess.run(
            [str(x) for x in cmd],
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise timeout_error(f"hang: {' '.join(str(x) for x in cmd)}") from exc


require_success = make_success_checker(Finding, HarnessError)


def build_fixtures(work, target):
    fixtures = work / f"fixtures-{target.name}"
    fixtures.mkdir()

    def function(name, value):
        # Aligned as a compiler would: POWER's assembler leaves .text at
        # byte alignment otherwise, and LLD places it so.
        return (f".p2align 2\n.globl {name}\n.type {name}, @function\n{name}:\n"
                f"{asm_return(target, value)}.size {name}, .-{name}\n")

    def assemble(stem, source, *extra):
        write(fixtures / f"{stem}.s", ".text\n" + source
              + '.section .note.GNU-stack,"",@progbits\n')
        require_success(
            run([target.cc, *extra, "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=fixtures,
                timeout_error=HarnessError),
            f"building fixture {stem}",
        )

    assemble("exports", "".join(function(name, value) for name, value in SYMBOLS.items()),
             "-fPIC")

    write(
        fixtures / "loader.c",
        """#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc, char **argv) {
  static const char *names[] = {
    "api_alpha", "api_beta", "api_gamma",
    "helper_one", "helper_two", "private_hidden"
  };
  static const int values[] = {3, 5, 7, 11, 13, 17};
  void *h = argc == 2 ? dlopen(argv[1], RTLD_NOW | RTLD_LOCAL) : 0;
  if (!h) { fprintf(stderr, "%s\\n", dlerror()); return 127; }
  int mask = 0;
  for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
    int (*fn)(void) = (int (*)(void))(uintptr_t)dlsym(h, names[i]);
    if (fn) {
      if (fn() != values[i]) return 100 + (int)i;
      mask |= 1 << i;
    }
  }
  return mask;
}
""",
    )
    require_success(
        run(
            [target.cc, "-O2", "-o", "loader", "loader.c", "-ldl"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building DSO loader",
    )

    # The program reports provider_one() + provider_two(): 42.
    write(fixtures / "main.c", RUNTIME_C + "unsigned provider_one(void), provider_two(void);\n"
          "u64 compute(void) { return provider_one() + provider_two(); }\n")
    require_success(
        run([target.cc, "-O1", *FREESTANDING, "-fno-pic", "-c", "-o", "main.o", "main.c"],
            cwd=fixtures, timeout_error=HarnessError),
        "building linker-script fixture main",
    )
    assemble("one", function("provider_one", 19))
    assemble("two", function("provider_two", 23))
    assemble("optional", function("optional_fn", 71))
    require_success(
        run(
            [target.ar, "rcs", "libproviders.a", "one.o", "two.o"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building linker-script archive",
    )
    require_success(
        run(
            [target.ar, "rcs", "libone.a", "one.o"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building dynamic linker-script archive",
    )
    for output, obj in (("libused.so", "two.o"), ("liboptional.so", "optional.o")):
        require_success(
            run(
                [target.gnu_ld, "-shared", "-soname", output, "--build-id=none", "-o", output,
                 obj],
                cwd=fixtures,
                timeout_error=HarnessError,
            ),
            f"building linker-script DSO {output}",
        )
    return fixtures


VERSION_CASES = (
    (None, (("global", ("api_alpha", "api_beta")), ("local", ("*",)))),
    ("V1", (("global", ('"api_alpha"', '"helper_one"')), ("local", ("*",)))),
    ("V1", (("global", ("api_*",)), ("local", ("*",)))),
    ("V1", (("global", ("api_[ab]*", "helper_one")), ("local", ("*",)))),
    ("V1", (("global", ("api_?????", "helper_?ne")), ("local", ("*",)))),
    ("V1", (("global", ("api_*",)), ("local", ("api_gamma", "helper_*", "*")))),
    ("V1", (("global", ("api_alpha", "helper_*")), ("local", ("api_*", "*")))),
    ("V1", (("global", ("api_*",)), ("local", ("api_a*", "*")))),
    ("V1", (("global", ("api_a*",)), ("local", ("api_*", "*")))),
    ("V1", (("global", ("api_?????",)), ("local", ("api_*", "*")))),
    ("V1", (("global", ("api_[ab]*",)), ("local", ("api_a*", "*")))),
    ("V1", (("global", ("api_a*",)), ("local", ("api_[ab]*", "*")))),
    ("V1", (("global", ("helper_???",)), ("local", ("helper_*", "*")))),
)

MULTI_VERSION_CASES = (
    (
        (("global", ("api_*",)),),
        (("global", ("api_a*",)), ("local", ("*",))),
    ),
    (
        (("global", ("api_a*",)),),
        (("global", ("api_*",)), ("local", ("*",))),
    ),
    (
        (("global", ("helper_*",)),),
        (("global", ("helper_???",)), ("local", ("*",))),
    ),
    (
        (("global", ("api_[ab]*",)),),
        (("global", ("api_*",)), ("local", ("*",))),
    ),
    (
        (("global", ("api_alpha", "helper_one")),),
        (("global", ("api_beta", "api_gamma", "helper_two")), ("local", ("*",))),
    ),
)

VERSION_PATTERN_POOL = (
    *SYMBOLS.keys(),
    "*",
    "api_*",
    "helper_*",
    "private_*",
    "*_one",
    "*a*",
    "api_?????",
    "helper_?ne",
    "private_??????",
    "api_[ab]*",
    "api_[a-c]*",
    "api_[!g]*",
    "api_[^g]*",
    "helper_[ot]*",
    "[ahp]*",
)


def render_node(rng, name, clauses, parent=None):
    pieces = []
    if rng.random() < 0.5:
        pieces.append("/* generated node */\n")
    pieces.append((name + " ") if name else "")
    pieces.append("{\n")
    for label, raw_patterns in clauses:
        patterns = list(raw_patterns)
        rng.shuffle(patterns)
        pieces.append(f"  {label}: ")
        for index, pattern in enumerate(patterns):
            if index and rng.random() < 0.35:
                pieces.append(" /* between patterns */ ")
            pieces.append(pattern + "; ")
        pieces.append("\n")
    pieces.append("}")
    if parent:
        pieces.append(" " + parent)
    pieces.append(";\n")
    return "".join(pieces)


def version_script(rng):
    if rng.random() < 0.5:
        node_count = rng.choice((1, 1, 2, 2, 2))
        rendered = []
        available = list(VERSION_PATTERN_POOL)
        rng.shuffle(available)
        for index in range(node_count):
            global_count = rng.randint(1, 4)
            globals_ = tuple(available.pop() for _ in range(global_count))
            locals_ = tuple(available.pop() for _ in range(rng.randint(0, 3)))
            if index == node_count - 1 and rng.random() < 0.7 and "*" in available:
                available.remove("*")
                locals_ += ("*",)
            clauses = [("global", globals_)]
            if locals_:
                clauses.append(("local", locals_))
            name = "V1" if index == 0 else "V2"
            parent = "V1" if index == 1 else None
            rendered.append(render_node(rng, name, clauses, parent))
        names = {"V1", "V2"} if node_count == 2 else {"V1"}
        return "".join(rendered), names

    name, clauses = rng.choice(VERSION_CASES)
    first = render_node(rng, name, clauses)
    # Multiple named nodes exercise version definitions and inheritance. Keep
    # the local catch-all in the last node so every exact export can override
    # it under GNU ld's precedence rules.
    if name and rng.random() < 0.55:
        first_clauses, second_clauses = rng.choice(MULTI_VERSION_CASES)
        first = render_node(
            rng,
            "V1",
            first_clauses,
        )
        second = render_node(
            rng,
            "V2",
            second_clauses,
            "V1",
        )
        return first + second, {"V1", "V2"}
    return first, ({name} if name else set())


def dynamic_symbols(path, cwd, *, candidate=False):
    result = run(
        [TARGET.tool("nm"), "-D", "--defined-only", "--format=posix", path],
        cwd=cwd,
        timeout_error=Finding if candidate else HarnessError,
    )
    require_success(result, f"reading dynamic symbols from {path}", candidate=candidate)
    found = {}
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if not fields:
            continue
        decorated = fields[0]
        base = decorated.split("@", 1)[0]
        if base in SYMBOLS:
            found[base] = decorated
    return found


def version_names(path, expected_names, cwd, *, candidate=False):
    if not expected_names:
        return set()
    result = run(
        [TARGET.tool("readelf"), "--version-info", "--wide", path],
        cwd=cwd,
        timeout_error=Finding if candidate else HarnessError,
    )
    require_success(result, f"reading version definitions from {path}", candidate=candidate)
    text = result.stdout.decode("utf-8", "replace")
    names = set(re.findall(r"\bName: ([^\s]+)", text))
    return names & expected_names


def needed_libraries(path, cwd, *, candidate=False):
    result = run(
        [TARGET.tool("readelf"), "--dynamic", "--wide", path],
        cwd=cwd,
        timeout_error=Finding if candidate else HarnessError,
    )
    require_success(result, f"reading dynamic tags from {path}", candidate=candidate)
    text = result.stdout.decode("utf-8", "replace")
    return set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", text))


def fuzz_version(case, fixtures, bald, rng):
    script, expected_versions = version_script(rng)
    write(case / "versions.map", script)
    common = ["-m", EMULATIONS[TARGET.name], "-shared", "-soname", "libcase.so", "--build-id=none"]
    reference = run(
        [direct(case, MODE, reference_linker(TARGET, MODE), "reference"), *common,
         "-o", "gnu.so", fixtures / "exports.o", "--version-script=versions.map"],
        cwd=case,
        timeout_error=HarnessError,
    )
    require_success(reference, f"{MODE} version-script link")
    env = dict(os.environ, BALD_CACHE="0")
    candidate = run(
        [direct(case, MODE, str(bald), "bald"), "--no-fork", *common, "-o", "bald.so", fixtures / "exports.o", "--version-script=versions.map"],
        cwd=case,
        env=env,
    )
    require_success(candidate, "bald version-script link", candidate=True)

    gnu_symbols = dynamic_symbols("gnu.so", case)
    bald_symbols = dynamic_symbols("bald.so", case, candidate=True)
    if bald_symbols != gnu_symbols:
        raise Finding(f"dynamic-symbol mismatch:\nGNU {gnu_symbols}\nbald {bald_symbols}")
    gnu_versions = version_names("gnu.so", expected_versions, case)
    bald_versions = version_names("bald.so", expected_versions, case, candidate=True)
    if MODE == "gnu" and gnu_versions != expected_versions:
        raise HarnessError(f"GNU omitted generated versions: {expected_versions - gnu_versions}")
    if bald_versions != gnu_versions:
        raise Finding(f"version-definition mismatch: GNU {gnu_versions}, bald {bald_versions}")

    gnu_run = run(
        [*TARGET.run, fixtures / "loader", case / "gnu.so"], cwd=case,
        timeout_error=HarnessError,
    )
    bald_run = run([*TARGET.run, fixtures / "loader", case / "bald.so"], cwd=case)
    if gnu_run.returncode == 127 or gnu_run.returncode < 0:
        raise HarnessError(f"{MODE} DSO failed to load ({gnu_run.returncode}): "
                           + gnu_run.stderr.decode("utf-8", "replace"))
    if gnu_run.returncode >= 100:
        raise HarnessError(f"GNU DSO function oracle failed with {gnu_run.returncode}")
    if bald_run.returncode != gnu_run.returncode:
        raise Finding(
            f"DSO execution mismatch: GNU mask={gnu_run.returncode}, bald={bald_run.returncode}"
        )


def write_linker_scripts(case, rng):
    # Sometimes put every referenced file beside a nested script rather than
    # beside the top-level script. GNU resolves bare entries relative to the
    # script containing them, a detail ordinary argv-only tests cannot cover.
    script_dir = case / "parts" if rng.random() < 0.4 else case
    script_dir.mkdir(exist_ok=True)
    shape = rng.randrange(13)
    dynamic = 7 <= shape <= 10
    expected_needed = set()
    copies = None
    if shape == 0:
        leaf = "INPUT(main.o)\nGROUP(libproviders.a)\n"
    elif shape == 1:
        leaf = f"OUTPUT_FORMAT({FORMATS[TARGET.name][0]})\nINPUT(main.o libproviders.a)\n"
    elif shape == 2:
        # TARGET changes how following input files are interpreted and Bald
        # deliberately rejects it. OUTPUT_ARCH exercises the supported target
        # constraint without turning an acknowledged feature gap into a fuzz
        # finding.
        leaf = (f"OUTPUT_ARCH({FORMATS[TARGET.name][1]})\n"
                "GROUP(main.o AS_NEEDED(libproviders.a))\n")
    elif shape == 3:
        leaf = "INPUT(main.o)\nGROUP(-lproviders)\n"
    elif shape == 4:
        leaf = "/* archive group */\nGROUP ( main.o libproviders.a )\n"
    elif shape == 5:
        leaf = "/* group rescan: archive deliberately precedes its user */\nGROUP(libproviders.a main.o)\n"
    elif shape == 6:
        leaf = "GROUP(libproviders.a main.o libproviders.a)\n"
    elif shape == 7:
        leaf = "INPUT(main.o libone.a AS_NEEDED(libused.so liboptional.so))\n"
        expected_needed = {"libused.so"}
    elif shape == 8:
        leaf = "INPUT(main.o libone.a libused.so AS_NEEDED(liboptional.so))\n"
        expected_needed = {"libused.so"}
    elif shape == 9:
        leaf = "GROUP(main.o libone.a AS_NEEDED(liboptional.so) libused.so)\n"
        expected_needed = {"libused.so"}
    elif shape == 10:
        leaf = "INPUT(main.o libone.a libused.so liboptional.so)\n"
        expected_needed = {"libused.so", "liboptional.so"}
    elif shape == 11:
        leaf = 'GROUP("main object.o" "lib providers.a")\n'
        copies = (("main.o", "main object.o"), ("libproviders.a", "lib providers.a"))
    else:
        leaf = (
            f'OUTPUT_FORMAT("{FORMATS[TARGET.name][0]}")\n'
            'INPUT("main object.o") GROUP("lib providers.a")\n'
        )
        copies = (("main.o", "main object.o"), ("libproviders.a", "lib providers.a"))

    depth = rng.randint(0, 6) if rng.random() < 0.65 else 0
    current = "leaf.ld"
    write(script_dir / current, leaf)
    for index in range(depth):
        parent = f"nested-{index}.ld"
        directive = rng.choice(("INPUT", "GROUP"))
        write(script_dir / parent, f"/* nesting {index} */\n{directive}({current})\n")
        current = parent
    relative = current if script_dir == case else f"parts/{current}"
    write(case / "top.ld", f"INPUT({relative})\n")
    return script_dir, dynamic, expected_needed, copies


def fuzz_linker_script(case, fixtures, bald, rng):
    script_dir, dynamic, expected_needed, copies = write_linker_scripts(case, rng)
    if copies is None:
        names = (
            ("main.o", "libone.a", "libused.so", "liboptional.so")
            if dynamic
            else ("main.o", "libproviders.a")
        )
        copies = tuple((name, name) for name in names)
    for source, destination in copies:
        shutil.copy2(fixtures / source, script_dir / destination)
    # Cross GNU references have a target-specific default; the generic Bald/LLD
    # drivers need the same explicit target before validating nested scripts.
    common = [
        "-m", EMULATIONS[TARGET.name],
        "-o", "program", "-e", "_start", "--build-id=none",
        "-L.", "-Lparts", "top.ld",
    ]
    if dynamic:
        common[0:0] = [
            "--dynamic-linker", FORMATS[TARGET.name][2], "-rpath", str(script_dir),
            "-z", "now",
        ]
    reference = run([direct(case, MODE, reference_linker(TARGET, MODE), "reference"), *common],
                    cwd=case, timeout_error=HarnessError)
    require_success(reference, f"{MODE} input-script link")
    os.replace(case / "program", case / "gnu-program")

    env = dict(os.environ, BALD_CACHE="0")
    candidate = run([direct(case, MODE, str(bald), "bald"), "--no-fork", *common], cwd=case,
                    env=env)
    require_success(candidate, "bald input-script link", candidate=True)
    os.replace(case / "program", case / "bald-program")

    if dynamic:
        relevant = {"libused.so", "liboptional.so"}
        gnu_needed = needed_libraries("gnu-program", case) & relevant
        bald_needed = needed_libraries("bald-program", case, candidate=True) & relevant
        if MODE == "gnu" and gnu_needed != expected_needed:
            raise HarnessError(
                f"GNU DT_NEEDED set {gnu_needed}, expected {expected_needed}"
            )
        if bald_needed != gnu_needed:
            raise Finding(f"DT_NEEDED mismatch: GNU {gnu_needed}, bald {bald_needed}")

    gnu_run = run([*TARGET.run, case / "gnu-program"], cwd=case, timeout_error=HarnessError)
    if gnu_run.returncode != 42 or gnu_run.stdout != (42).to_bytes(8, "little"):
        raise HarnessError(f"{MODE} input-script program returned {gnu_run.returncode}")
    bald_run = run([*TARGET.run, case / "bald-program"], cwd=case)
    if (bald_run.returncode, bald_run.stdout) != (gnu_run.returncode, gnu_run.stdout):
        raise Finding(
            f"input-script execution mismatch: {MODE}={gnu_run.returncode}, "
            f"bald={bald_run.returncode} {bald_run.stdout.hex()}"
        )


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


run_case = make_case_runner(Finding, HarnessError)

def main():
    global TARGET, MODE  # one case at a time
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    targets = [t for t in targets if shutil.which(t.tool("nm"))]
    if not targets:
        print("skipping semantic text fuzzing: no toolchain")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-text-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    counts = {"version": 0, "input": 0}
    started = time.monotonic()
    cases = 0
    fixtures = {}
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            TARGET, MODE = case_rng.choice(targets), case_rng.choice(modes)
            if TARGET.name not in fixtures:
                fixtures[TARGET.name] = build_fixtures(work, TARGET)
            kind = "version" if cases % 2 == 0 else "input"
            case = work / f"case-{cases:06d}"
            case.mkdir()
            fuzz = fuzz_version if kind == "version" else fuzz_linker_script
            status = run_case(case, failures, case_seed, cases,
                              lambda fuzz=fuzz, case=case, rng=case_rng, name=TARGET.name:
                              fuzz(case, fixtures[name], bald, rng),
                              kind=f"{kind}-{TARGET.name}-{MODE}")
            if status:
                return status
            counts[kind] += 1
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    print(
        f"{cases} semantic text cases "
        f"({counts['version']} version scripts, {counts['input']} input scripts) — clean"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
