#!/usr/bin/env python3
"""Semantically fuzz symbol version definition and binding.

A versioned shared library publishes several implementations under one name
and lets the loader pick. Which one a caller gets is decided by three
independent mechanisms: the `@@` default a link records in DT_VERNEED, an
explicit `@` request in the caller's own object, and `dlvsym` at runtime.
Getting any of them wrong substitutes one working function for another —
the program runs, returns a plausible number, and nothing reports an error.

Each case builds a library whose versions form an inheritance chain, with
symbols spread across them: some defined once, some in several versions with
exactly one default, some left out of the version script entirely. Every
implementation returns a distinct value, so the model can state exactly what
each caller must observe: the executable's normal calls, an explicit
`.symver` request for an older version, `dlsym` (which follows the default)
and `dlvsym` for each version a symbol has. The library's VERDEF chain and
the executable's VERNEED are compared against the model too, since a correct
runtime answer can still come from a table that says the wrong thing.

GNU ld must reproduce the model before Bald is judged against it.

Usage: python3 scripts/fuzz-version-binding.py [seconds] [seed] [--bald PATH]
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


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=60, env=None):
    environment = dict(os.environ, BALD_CACHE="0") if candidate else None
    if env:
        environment = dict(environment or os.environ, **env)
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=environment,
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


def generate(case, rng):
    version_count = rng.randint(2, 4)
    versions = [f"VERS_{i + 1}" for i in range(version_count)]

    symbols = []
    for index in range(rng.randint(2, 5)):
        # Which versions define this symbol. The LAST one is the default
        # (`@@`), which is what an ordinary link binds; the others are
        # reachable only by an explicit request.
        defined_in = sorted(rng.sample(range(version_count), rng.randint(1, version_count)))
        # A symbol left out of the version script's global lists is hidden by
        # `local: *`, so nothing outside the library can reach it at all.
        hidden = rng.random() < 0.2
        symbols.append(
            {
                "name": f"sym_{index}",
                "versions": defined_in,
                "default": defined_in[-1],
                "hidden": hidden,
                # Distinct return value per implementation.
                "values": {v: 1000 * index + v for v in defined_in},
            }
        )

    lines = []
    for symbol in symbols:
        for v in symbol["versions"]:
            lines.append(
                f'int {symbol["name"]}_v{v}(void) {{ return {symbol["values"][v]}; }}'
            )
    for symbol in symbols:
        for v in symbol["versions"]:
            at = "@@" if v == symbol["default"] else "@"
            lines.append(
                f'__asm__(".symver {symbol["name"]}_v{v},'
                f'{symbol["name"]}{at}{versions[v]}");'
            )
    (case / "lib.c").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # The version script: each version lists the symbols whose default it
    # holds, plus every symbol it defines non-default. Inheritance chains the
    # versions in order.
    script = []
    for v, version in enumerate(versions):
        names = [s["name"] for s in symbols if v in s["versions"] and not s["hidden"]]
        # `global:` with nothing after it is a syntax error, and a version
        # whose every symbol is hidden legitimately has nothing to list.
        body = ("global: " + " ".join(f"{n};" for n in names)) if names else ""
        parent = f" {versions[v - 1]}" if v else ""
        script.append(f"{version} {{ {body} local: *; }}{parent};")
    (case / "lib.map").write_text("\n".join(script) + "\n", encoding="utf-8")

    visible = [s for s in symbols if not s["hidden"]]
    # The executable calls each visible symbol normally (binding the default)
    # and, where a symbol has an older version, requests that one explicitly.
    explicit = [
        (s, v)
        for s in visible
        for v in s["versions"]
        if v != s["default"] and rng.random() < 0.7
    ]
    main = ["#include <stdio.h>"]
    for symbol, v in explicit:
        alias = f'{symbol["name"]}_at_{v}'
        main.append(f'__asm__(".symver {alias},{symbol["name"]}@{versions[v]}");')
        main.append(f"int {alias}(void);")
    for symbol in visible:
        main.append(f'int {symbol["name"]}(void);')
    main.append("int main(void) {")
    main.append("  int bad = 0;")
    for symbol in visible:
        expected = symbol["values"][symbol["default"]]
        main.append(f'  if ({symbol["name"]}() != {expected}) bad |= 1;')
    for symbol, v in explicit:
        main.append(f'  if ({symbol["name"]}_at_{v}() != {symbol["values"][v]}) bad |= 2;')
    main.append('  if (bad) fprintf(stderr, "bad=%d\\n", bad);')
    main.append("  return bad;")
    main.append("}")
    (case / "main.c").write_text("\n".join(main) + "\n", encoding="utf-8")

    # A separate runtime probe: dlsym follows the default, dlvsym names a
    # version. Hidden symbols must be reachable by neither.
    probe = ["#define _GNU_SOURCE", "#include <dlfcn.h>", "#include <stdio.h>"]
    probe.append("int main(int argc, char **argv) {")
    probe.append("  void *h = dlopen(argv[1], RTLD_NOW);")
    probe.append('  if (!h) { fprintf(stderr, "%s\\n", dlerror()); return 3; }')
    probe.append("  int bad = 0; int (*fp)(void);")
    for symbol in symbols:
        name = symbol["name"]
        if symbol["hidden"]:
            probe.append(f'  if (dlsym(h, "{name}")) bad |= 4;')
            continue
        expected = symbol["values"][symbol["default"]]
        probe.append(f'  fp = dlsym(h, "{name}");')
        probe.append(f"  if (!fp || fp() != {expected}) bad |= 8;")
        for v in symbol["versions"]:
            probe.append(f'  fp = dlvsym(h, "{name}", "{versions[v]}");')
            probe.append(f'  if (!fp || fp() != {symbol["values"][v]}) bad |= 16;')
    probe.append('  if (bad) fprintf(stderr, "probe bad=%d\\n", bad);')
    probe.append("  return bad;")
    probe.append("}")
    (case / "probe.c").write_text("\n".join(probe) + "\n", encoding="utf-8")

    model = {
        "versions": versions,
        "symbols": symbols,
        # VERNEED must name exactly the versions the executable actually
        # binds: the defaults it called, plus every version it asked for.
        "needed_versions": sorted(
            {versions[s["default"]] for s in visible}
            | {versions[v] for _, v in explicit}
        ),
        "coverage": {
            "multi_version_symbol": any(len(s["versions"]) > 1 for s in symbols),
            "hidden_symbol": any(s["hidden"] for s in symbols),
            "explicit_request": bool(explicit),
            "deep_chain": version_count > 2,
            "single_version_symbol": any(len(s["versions"]) == 1 for s in symbols),
        },
    }
    (case / "model.json").write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    return model


def build(case, linker, name, model, *, candidate=False):
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / "ld"
    if not link.exists():
        target = Path(linker)
        link.symlink_to(target if target.is_absolute() else shutil.which(linker))
    base = ["gcc", f"-B{directory}", "-O1"]
    library = f"lib{name}.so"
    require_success(
        run(
            base
            + [
                "-fPIC",
                "-shared",
                "-o",
                library,
                "lib.c",
                "-Wl,--version-script,lib.map",
                f"-Wl,-soname,{library}",
            ],
            cwd=case,
            candidate=candidate,
        ),
        f"linking {library}",
        candidate=candidate,
    )
    require_success(
        run(
            base + ["-o", f"main.{name}", "main.c", library, "-Wl,-rpath,$ORIGIN"],
            cwd=case,
            candidate=candidate,
        ),
        f"linking main.{name}",
        candidate=candidate,
    )
    return library


def check_tables(case, name, library, model, *, candidate=False):
    """The VERDEF chain and VERNEED list must say what the model says."""
    error = Finding if candidate else HarnessError
    listing = run(["readelf", "-VW", library], cwd=case).stdout.decode("utf-8", "replace")
    defined = {
        line.split("Name: ")[1].split()[0]
        for line in listing.splitlines()
        if "Name: " in line and "Rev:" in line
    }
    # The soname appears as the base version definition; the model's versions
    # are the rest.
    expected = set(model["versions"]) | {library}
    if defined != expected:
        raise error(
            f"{name}: VERDEF is {sorted(defined)}, model says {sorted(expected)}"
        )

    listing = run(["readelf", "-VW", f"main.{name}"], cwd=case).stdout.decode(
        "utf-8", "replace"
    )
    needed = set()
    for line in listing.splitlines():
        if "Name: " in line and "Flags:" in line and "Rev:" not in line:
            name = line.split("Name: ")[1].split()[0]
            # Only this library's versions are modelled; the executable also
            # needs glibc's, which say nothing about the linker under test.
            if name.startswith("VERS_"):
                needed.add(name)
    if needed != set(model["needed_versions"]):
        raise error(
            f"{name}: VERNEED is {sorted(needed)}, model says {model['needed_versions']}"
        )


def execute(case, name, library, *, candidate=False):
    error = Finding if candidate else HarnessError
    result = run([f"./main.{name}"], cwd=case, candidate=candidate)
    if result.returncode != 0:
        raise error(
            f"main.{name} bound the wrong implementation (exit {result.returncode}): "
            + result.stderr.decode("utf-8", "replace").strip()
        )
    result = run(["./probe", f"./{library}"], cwd=case, candidate=candidate)
    if result.returncode != 0:
        raise error(
            f"runtime lookup disagreed for {name} (exit {result.returncode}): "
            + result.stderr.decode("utf-8", "replace").strip()
        )


def fuzz_case(case, bald, rng):
    model = generate(case, rng)
    require_success(
        run(["gcc", "-O1", "-o", "probe", "probe.c", "-ldl"], cwd=case), "building probe"
    )
    library = build(case, "ld", "gnu", model)
    check_tables(case, "gnu", library, model)
    execute(case, "gnu", library)
    library = build(case, str(bald), "bald", model, candidate=True)
    check_tables(case, "bald", library, model, candidate=True)
    execute(case, "bald", library, candidate=True)


def parse_args(argv):
    budget, seed, bald, positional = 60.0, 0, DEFAULT_BALD, []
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
    if not shutil.which("gcc"):
        print("skipping version-binding fuzzing: no gcc")
        return 0
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping version-binding fuzzing: x86-64 execution oracle required")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-version-binding-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    covered = {}
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_case(case, bald, random.Random(case_seed))
            except HarnessError as exc:
                target = failures / f"harness-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            model = json.loads((case / "model.json").read_text(encoding="utf-8"))
            for state, reached in model["coverage"].items():
                covered[state] = covered.get(state, 0) + int(reached)
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    states = ", ".join(f"{state} {count}" for state, count in sorted(covered.items()))
    print(f"{cases} version-binding cases — clean [{states}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
