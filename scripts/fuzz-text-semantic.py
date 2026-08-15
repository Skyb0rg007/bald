#!/usr/bin/env python3
"""Semantically fuzz valid GNU version and input linker scripts.

Unlike fuzz-text.py, which mutates arbitrary bytes and looks for crashes, this
fuzzer generates valid scripts and uses GNU ld plus execution as its oracle.

Usage: python3 scripts/fuzz-text-semantic.py [seconds] [random-seed] [--bald PATH]
"""

import hashlib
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
SYMBOLS = {
    "api_alpha": 3,
    "api_beta": 5,
    "api_gamma": 7,
    "helper_one": 11,
    "helper_two": 13,
    "private_hidden": 17,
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
        )
    except subprocess.TimeoutExpired as exc:
        raise timeout_error(f"hang: {' '.join(str(x) for x in cmd)}") from exc


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    if candidate:
        raise Finding(f"{what} failed ({result.returncode}):\n{stderr}")
    raise HarnessError(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, text):
    Path(path).write_text(text, encoding="utf-8")


def build_fixtures(work):
    fixtures = work / "fixtures"
    fixtures.mkdir()

    functions = []
    for name, value in SYMBOLS.items():
        functions.extend(
            [
                f".globl {name}",
                f".type {name}, @function",
                f"{name}:",
                f"  mov ${value}, %eax",
                "  ret",
                f".size {name}, .-{name}",
            ]
        )
    write(fixtures / "exports.s", ".text\n" + "\n".join(functions) + "\n")
    require_success(
        run(
            ["cc", "-c", "-fPIC", "-o", "exports.o", "exports.s"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building version-script fixture",
    )

    write(
        fixtures / "loader.c",
        """#include <dlfcn.h>
#include <stdint.h>
int main(int argc, char **argv) {
  static const char *names[] = {
    "api_alpha", "api_beta", "api_gamma",
    "helper_one", "helper_two", "private_hidden"
  };
  static const int values[] = {3, 5, 7, 11, 13, 17};
  void *h = argc == 2 ? dlopen(argv[1], RTLD_NOW | RTLD_LOCAL) : 0;
  if (!h) return 127;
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
            ["cc", "-O2", "-o", "loader", "loader.c", "-ldl"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building DSO loader",
    )

    write(
        fixtures / "main.s",
        """.globl _start
.type _start, @function
_start:
  call provider_one
  mov %eax, %edi
  call provider_two
  add %eax, %edi
  mov $60, %eax
  syscall
.size _start, .-_start
""",
    )
    write(
        fixtures / "one.s",
        """.globl provider_one
.type provider_one, @function
provider_one:
  mov $19, %eax
  ret
.size provider_one, .-provider_one
""",
    )
    write(
        fixtures / "two.s",
        """.globl provider_two
.type provider_two, @function
provider_two:
  mov $23, %eax
  ret
.size provider_two, .-provider_two
""",
    )
    write(
        fixtures / "optional.s",
        """.globl optional_fn
.type optional_fn, @function
optional_fn:
  mov $71, %eax
  ret
.size optional_fn, .-optional_fn
""",
    )
    for stem in ("main", "one", "two", "optional"):
        require_success(
            run(
                ["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"],
                cwd=fixtures,
                timeout_error=HarnessError,
            ),
            f"building linker-script fixture {stem}",
        )
    require_success(
        run(
            ["ar", "rcs", "libproviders.a", "one.o", "two.o"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building linker-script archive",
    )
    require_success(
        run(
            ["ar", "rcs", "libone.a", "one.o"],
            cwd=fixtures,
            timeout_error=HarnessError,
        ),
        "building dynamic linker-script archive",
    )
    for output, obj in (("libused.so", "two.o"), ("liboptional.so", "optional.o")):
        require_success(
            run(
                ["ld", "-shared", "-soname", output, "--build-id=none", "-o", output, obj],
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
        ["nm", "-D", "--defined-only", "--format=posix", path],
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
        ["readelf", "--version-info", "--wide", path],
        cwd=cwd,
        timeout_error=Finding if candidate else HarnessError,
    )
    require_success(result, f"reading version definitions from {path}", candidate=candidate)
    text = result.stdout.decode("utf-8", "replace")
    names = set(re.findall(r"\bName: ([^\s]+)", text))
    return names & expected_names


def needed_libraries(path, cwd, *, candidate=False):
    result = run(
        ["readelf", "--dynamic", "--wide", path],
        cwd=cwd,
        timeout_error=Finding if candidate else HarnessError,
    )
    require_success(result, f"reading dynamic tags from {path}", candidate=candidate)
    text = result.stdout.decode("utf-8", "replace")
    return set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", text))


def fuzz_version(case, fixtures, bald, rng):
    script, expected_versions = version_script(rng)
    write(case / "versions.map", script)
    common = ["-shared", "-soname", "libcase.so", "--build-id=none"]
    reference = run(
        ["ld", *common, "-o", "gnu.so", fixtures / "exports.o", "--version-script=versions.map"],
        cwd=case,
        timeout_error=HarnessError,
    )
    require_success(reference, "GNU version-script link")
    env = dict(os.environ, BALD_CACHE="0")
    candidate = run(
        [bald, "--no-fork", *common, "-o", "bald.so", fixtures / "exports.o", "--version-script=versions.map"],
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
    if gnu_versions != expected_versions:
        raise HarnessError(f"GNU omitted generated versions: {expected_versions - gnu_versions}")
    if bald_versions != gnu_versions:
        raise Finding(f"version-definition mismatch: GNU {gnu_versions}, bald {bald_versions}")

    gnu_run = run(
        [fixtures / "loader", case / "gnu.so"], cwd=case, timeout_error=HarnessError
    )
    bald_run = run([fixtures / "loader", case / "bald.so"], cwd=case)
    if gnu_run.returncode == 127:
        raise HarnessError("GNU DSO failed to load: " + gnu_run.stderr.decode("utf-8", "replace"))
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
        leaf = "OUTPUT_FORMAT(elf64-x86-64)\nINPUT(main.o libproviders.a)\n"
    elif shape == 2:
        leaf = "TARGET(elf64-x86-64)\nGROUP(main.o AS_NEEDED(libproviders.a))\n"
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
            'OUTPUT_FORMAT("elf64-x86-64")\n'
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
    common = [
        "-o", "program", "-e", "_start", "--build-id=none",
        "-L.", "-Lparts", "top.ld",
    ]
    if dynamic:
        interpreter = next(
            (p for p in (Path("/lib64/ld-linux-x86-64.so.2"), Path("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")) if p.exists()),
            None,
        )
        if interpreter is None:
            raise HarnessError("no x86-64 ELF interpreter found")
        common[0:0] = [
            "--dynamic-linker", str(interpreter), "-rpath", str(script_dir), "-z", "now",
        ]
    reference = run(["ld", *common], cwd=case, timeout_error=HarnessError)
    require_success(reference, "GNU input-script link")
    os.replace(case / "program", case / "gnu-program")

    env = dict(os.environ, BALD_CACHE="0")
    candidate = run([bald, "--no-fork", *common], cwd=case, env=env)
    require_success(candidate, "bald input-script link", candidate=True)
    os.replace(case / "program", case / "bald-program")

    if dynamic:
        relevant = {"libused.so", "liboptional.so"}
        gnu_needed = needed_libraries("gnu-program", case) & relevant
        bald_needed = needed_libraries("bald-program", case, candidate=True) & relevant
        if gnu_needed != expected_needed:
            raise HarnessError(
                f"GNU DT_NEEDED set {gnu_needed}, expected {expected_needed}"
            )
        if bald_needed != gnu_needed:
            raise Finding(f"DT_NEEDED mismatch: GNU {gnu_needed}, bald {bald_needed}")

    gnu_run = run([case / "gnu-program"], cwd=case, timeout_error=HarnessError)
    if gnu_run.returncode != 42:
        raise HarnessError(f"GNU input-script program returned {gnu_run.returncode}, expected 42")
    bald_run = run([case / "bald-program"], cwd=case)
    if bald_run.returncode != gnu_run.returncode:
        raise Finding(
            f"input-script execution mismatch: GNU={gnu_run.returncode}, bald={bald_run.returncode}"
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
    missing = [tool for tool in ("cc", "ar", "ld", "nm", "readelf") if not shutil.which(tool)]
    if missing:
        print("skipping semantic text fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic text fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-text-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    counts = {"version": 0, "input": 0}
    started = time.monotonic()
    cases = 0
    try:
        fixtures = build_fixtures(work)
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            kind = "version" if cases % 2 == 0 else "input"
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                if kind == "version":
                    fuzz_version(case, fixtures, bald, case_rng)
                else:
                    fuzz_linker_script(case, fixtures, bald, case_rng)
            except HarnessError as exc:
                target = failures / f"harness-{kind}-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"{kind}-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] {kind} finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1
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
