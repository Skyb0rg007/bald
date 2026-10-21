#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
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

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD.

Usage: uv run --script scripts/fuzz-version-binding.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import sys
from pathlib import Path

from fuzz_support import (
    coverage_summary,
    make_argument_parser,
    make_runner,
    make_success_checker,
    run_covered_cases,
)
from fuzz_targets import add_target_arguments, driver, pick

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=60)
require_success = make_success_checker(Finding, HarnessError)


def generate(case, rng, target, mode):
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
        "arch": target.name,
        "mode": mode,
        "coverage": {
            f"arch_{target.name}": True,
            f"mode_{mode}": True,
            "multi_version_symbol": any(len(s["versions"]) > 1 for s in symbols),
            "hidden_symbol": any(s["hidden"] for s in symbols),
            "explicit_request": bool(explicit),
            "deep_chain": version_count > 2,
            "single_version_symbol": any(len(s["versions"]) == 1 for s in symbols),
        },
    }
    (case / "model.json").write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    return model


def build(case, target, linker, name, model, *, candidate=False):
    base = [target.cc, *driver(case, target, model["mode"], linker, name), "-O1"]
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


def observe_tables(case, target, name, library):
    """The library's VERDEF names and the executable's VERNEED names for it."""
    listing = run([target.tool("readelf"), "-VW", library], cwd=case).stdout.decode(
        "utf-8", "replace")
    defined = {
        line.split("Name: ")[1].split()[0]
        for line in listing.splitlines()
        if "Name: " in line and "Rev:" in line
    }
    listing = run([target.tool("readelf"), "-VW", f"main.{name}"], cwd=case).stdout.decode(
        "utf-8", "replace")
    needed = set()
    for line in listing.splitlines():
        if "Name: " in line and "Flags:" in line and "Rev:" not in line:
            version = line.split("Name: ")[1].split()[0]
            # Only this library's versions are modelled; the executable also
            # needs glibc's, which say nothing about the linker under test.
            if version.startswith("VERS_"):
                needed.add(version)
    # The soname is the base version definition; it differs by name only.
    return {"defined": sorted(defined - {library}), "needed": sorted(needed)}


def observe_runs(case, target, name, library):
    """Exit status and stderr of the program and of the dlvsym probe."""
    main = run([*target.run, f"./main.{name}"], cwd=case)
    probe = run([*target.run, "./probe", f"./{library}"], cwd=case)
    def text(result):
        # The two builds differ in their file names and nothing else.
        return (result.stderr.decode("utf-8", "replace").strip()
                .replace(library, "LIBRARY").replace(f"main.{name}", "MAIN"))

    return {"main": [main.returncode, text(main)], "probe": [probe.returncode, text(probe)]}


def modelled(model):
    """What a link that follows the model's (GNU ld's) rules shows."""
    return (
        {"defined": sorted(model["versions"]), "needed": sorted(model["needed_versions"])},
        {"main": [0, ""], "probe": [0, ""]},
    )


def compare(observed, expected, what, error):
    if observed != expected:
        raise error(f"{what}: {json.dumps(observed)}, expected {json.dumps(expected)}")


def fuzz_case(case, bald, rng, targets, modes):
    target, mode = pick(rng, targets, modes)
    model = generate(case, rng, target, mode)
    require_success(
        run([target.cc, "-O1", "-o", "probe", "probe.c", "-ldl"], cwd=case), "building probe"
    )
    library = build(case, target, None, "reference", model)
    reference = (observe_tables(case, target, "reference", library),
                 observe_runs(case, target, "reference", library))
    if mode == "gnu":
        # GNU ld must follow the model before Bald is judged against it.
        compare(reference, modelled(model), "GNU ld", HarnessError)
        expected = modelled(model)
    else:
        # LLD's version-script rules differ from GNU ld's (an explicit `@@`
        # definition escapes `local: *`), so in LLD mode the oracle is LLD.
        expected = reference
        model["coverage"]["lld_differs_from_model"] = reference != modelled(model)
        (case / "model.json").write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    library = build(case, target, str(bald), "bald", model, candidate=True)
    observed = (observe_tables(case, target, "bald", library),
                observe_runs(case, target, "bald", library))
    compare(observed, expected, f"Bald in {mode} mode", Finding)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    if not targets:
        print("skipping version-binding fuzzing: no gcc")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")

    status, cases, covered = run_covered_cases(
        "bald-version-binding-", budget, seed, lambda case, rng: fuzz_case(case, bald, rng, targets, modes),
        Finding, HarnessError, "model.json",
    )
    if status:
        return status
    print(f"{cases} version-binding cases — clean [{coverage_summary(covered)}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
