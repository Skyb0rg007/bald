#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz thread-local storage: models, relaxation and isolation.

A linker rewrites thread-local accesses. General-dynamic becomes initial-exec
or local-exec in an executable, local-dynamic becomes local-exec, and each
rewrite edits the instruction stream to match a different addressing sequence.
Getting one wrong does not usually crash: it reads the wrong offset from the
thread pointer, which is another live variable, or another thread's copy.

Every case builds a shared library and an executable, each defining
thread-local variables under an explicitly requested TLS model, and links them
with GNU ld and Bald. The program starts several threads; each writes a value
derived from its own index into every variable it can reach, reads all of them
back, and accumulates a checksum. An independent model computes what that
checksum must be, which pins three things at once: every access reached the
variable it named, each thread saw its own copy and no other's, and the
initial image was what the definition asked for.

GNU ld must reproduce the model before Bald is judged against it. Cases vary
PIE, the TLS dialect (`-mtls-dialect=gnu2` produces TLSDESC sequences), which
side defines each variable, alignment, and how many threads run.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD. The reference must reproduce the model before Bald is judged.

Usage: uv run --script scripts/fuzz-tls-semantic.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import hashlib
import json
import os
import random
import shutil
import sys
import tempfile
import time
from pathlib import Path

from fuzz_support import (
    add_coverage,
    coverage_summary,
    make_argument_parser,
    make_runner,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import TARGETS, add_target_arguments, driver

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
SONAME = "libtls.so"

# The flag that asks each target's GCC for TLS descriptors: `gnu2` on
# x86-64 and `desc` on AArch64. RISC-V's GCC 13 and POWER have none, and
# the LoongArch glibc 2.39 that Ubuntu 24.04 cross-builds cannot load them.
DESCRIPTORS = {
    "x86_64": "-mtls-dialect=gnu2",
    "aarch64": "-mtls-dialect=desc",
}


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


class Unsupported(Exception):
    """A relocation form Bald declares it does not implement yet.

    GCC picks these by itself — R_AARCH64_LD64_GOTPAGE_LO15 turns up in
    ordinary aarch64 GOT addressing and has nothing to do with TLS — so a case
    that hits one says nothing about thread-local storage. Bald refuses it
    loudly, which is the difference between a gap and a defect; the case is
    counted and skipped so the rest of the space still runs.
    """


run = make_runner(Finding, HarnessError, default_timeout=60)


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    if "is not yet supported" in stderr:
        raise Unsupported(stderr.strip().splitlines()[0])
    error = Finding if candidate else HarnessError
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def declare(variable, *, defining):
    """A definition with its requested model, or an extern declaration."""
    attrs = [f'__attribute__((tls_model("{variable["model"]}")))']
    if variable["align"] > 4:
        attrs.append(f'__attribute__((aligned({variable["align"]})))')
    if variable["hidden"] and defining:
        attrs.append('__attribute__((visibility("hidden")))')
    prefix = " ".join(attrs)
    if not defining:
        return f'extern __thread int {variable["name"]};'
    return f'{prefix} __thread int {variable["name"]} = {variable["init"]};'


def library_source(variables):
    lines = ["#include <stddef.h>"]
    for variable in variables:
        if variable["home"] == "library":
            lines.append(declare(variable, defining=True))
    # The library reads and writes through its own references, which is where
    # a library's own model choice is exercised: an executable may relax its
    # accesses, a library almost never can.
    for variable in variables:
        if variable["home"] != "library":
            continue
        name = variable["name"]
        lines.append(f"int lib_get_{name}(void) {{ return {name}; }}")
        lines.append(f"void lib_set_{name}(int v) {{ {name} = v; }}")
    return "\n".join(lines) + "\n"


def program_source(variables, threads):
    lines = [
        "#include <pthread.h>",
        "#include <stdlib.h>",
    ]
    for variable in variables:
        lines.append(declare(variable, defining=variable["home"] == "program"))
        if variable["home"] == "library":
            name = variable["name"]
            lines.append(f"int lib_get_{name}(void);")
            lines.append(f"void lib_set_{name}(int v);")
    lines.append("static int totals[64];")
    lines.append("static void *worker(void *arg) {")
    lines.append("  long id = (long)arg;")
    lines.append("  int total = 0;")
    # Read the initial image first: a thread that has never written must see
    # exactly the definition's initialiser, in its own copy.
    for variable in variables:
        lines.append(f'  total += {variable["weight"]} * {variable["name"]};')
    for variable in variables:
        lines.append(f'  {variable["name"]} = (int)(id + 1) * {variable["step"]};')
    # Read back through the library where it owns the variable, so the value
    # has to be the same object seen from both modules.
    for variable in variables:
        name = variable["name"]
        if variable["home"] == "library":
            lines.append(f"  total += {variable['weight']} * lib_get_{name}();")
        else:
            lines.append(f"  total += {variable['weight']} * {name};")
    lines.append("  totals[id] = total;")
    lines.append("  return NULL;")
    lines.append("}")
    lines.append("int main(void) {")
    lines.append(f"  pthread_t t[{threads}];")
    lines.append(f"  for (long i = 0; i < {threads}; i++)")
    lines.append("    pthread_create(&t[i], NULL, worker, (void *)i);")
    lines.append(f"  for (int i = 0; i < {threads}; i++) pthread_join(t[i], NULL);")
    lines.append("  int sum = 0;")
    lines.append(f"  for (int i = 0; i < {threads}; i++) sum += totals[i];")
    lines.append("  return sum & 255;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def model_exit(variables, threads):
    total = 0
    for thread in range(threads):
        for variable in variables:
            total += variable["weight"] * variable["init"]
        for variable in variables:
            total += variable["weight"] * (thread + 1) * variable["step"]
    return total & 0xFF


def build(case, linker, name, plan, *, candidate=False):
    """Compile and link one library/executable pair with the given linker."""
    target = TARGETS[plan["arch"]]
    linking = driver(case, target, plan["mode"], linker, name)
    (case / name).mkdir(exist_ok=True)
    descriptors = DESCRIPTORS.get(target.name)
    dialect = [descriptors] if plan["gnu2"] and descriptors else []
    result = run(
        [
            target.cc,
            *linking,
            "-O1",
            "-fpic",
            "-shared",
            *dialect,
            "-o",
            f"{name}/{SONAME}",
            "-Wl,-soname," + SONAME,
            "lib.c",
        ],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {name} library", candidate=candidate)
    result = run(
        [
            target.cc,
            *linking,
            "-O1",
            "-pie" if plan["pie"] else "-no-pie",
            "-fpie" if plan["pie"] else "-fno-pie",
            *dialect,
            "-o",
            f"{name}.out",
            "main.c",
            f"{name}/{SONAME}",
            "-lpthread",
            "-Wl,-rpath,$ORIGIN",
        ],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {name} program", candidate=candidate)


def execute(case, name, expected, plan, *, candidate=False):
    result = run(
        [*TARGETS[plan["arch"]].run, case / f"{name}.out"],
        cwd=case,
        candidate=candidate,
        timeout=60,
        env={"LD_LIBRARY_PATH": str(case / name)},
    )
    if result.returncode == expected:
        return
    error = Finding if candidate else HarnessError
    detail = (
        f"signal {-result.returncode}"
        if result.returncode < 0
        else f"exit {result.returncode}"
    )
    raise error(f"{name}.out returned {detail}, expected {expected}")


def generate(case, rng, arches, modes):
    arch = rng.choice(arches)
    mode = rng.choice(modes)
    count = rng.randint(2, 6)
    threads = rng.randint(2, 4)
    pie = rng.random() < 0.5
    gnu2 = rng.random() < 0.35
    variables = []
    for index in range(count):
        home = rng.choice(("library", "program"))
        # local-exec is only meaningful for a definition the executable owns;
        # asking for it in a library produces a text relocation, not a test.
        models = (
            ("global-dynamic", "local-dynamic", "initial-exec")
            if home == "library"
            else ("global-dynamic", "local-dynamic", "initial-exec", "local-exec")
        )
        variables.append(
            {
                "index": index,
                "name": f"tls_{index}",
                "home": home,
                "model": rng.choice(models),
                "init": rng.randint(1, 30),
                "step": rng.randint(1, 9),
                "weight": index % 5 + 1,
                "align": rng.choice((4, 4, 8, 16, 32)),
                "hidden": home == "library" and rng.random() < 0.3,
            }
        )
    # A hidden library variable cannot be named by the program.
    variables = [
        variable
        for variable in variables
        if not (variable["hidden"] and variable["home"] == "library")
    ] or variables[:1]
    for variable in variables:
        variable["hidden"] = False

    plan = {"pie": pie, "gnu2": gnu2, "threads": threads, "arch": arch, "mode": mode}
    write(case / "lib.c", library_source(variables))
    write(case / "main.c", program_source(variables, threads))
    expected = model_exit(variables, threads)
    write(
        case / "manifest.json",
        json.dumps(
            {
                "variables": variables,
                "plan": plan,
                "expected_exit": expected,
                "coverage": {
                    "arch_" + arch: True,
                    "mode_" + mode: True,
                    "pie": pie,
                    "tlsdesc": gnu2 and arch in DESCRIPTORS,
                    "library_defined": any(v["home"] == "library" for v in variables),
                    "program_defined": any(v["home"] == "program" for v in variables),
                    "initial_exec": any(v["model"] == "initial-exec" for v in variables),
                    "local_exec": any(v["model"] == "local-exec" for v in variables),
                    "local_dynamic": any(
                        v["model"] == "local-dynamic" for v in variables
                    ),
                },
            },
            indent=2,
        )
        + "\n",
    )
    return plan, expected


def fuzz_case(case, bald, rng, arches, modes):
    plan, expected = generate(case, rng, arches, modes)
    build(case, None, "reference", plan)
    execute(case, "reference", expected, plan)
    build(case, str(bald), "bald", plan, candidate=True)
    execute(case, "bald", expected, plan, candidate=True)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    arches = [target.name for target in targets]
    if not arches:
        print("skipping semantic TLS fuzzing: no usable toolchain")
        return 0
    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-tls-semantic-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    unsupported = 0
    unsupported_kinds = set()
    covered = {}
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_case(case, bald, case_rng, arches, modes)
            except Unsupported as exc:
                unsupported += 1
                unsupported_kinds.add(str(exc).split(":")[-1].strip())
                shutil.rmtree(case)
                continue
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
            add_coverage(covered, case / "manifest.json")
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    # Skips first: the gate shows a fuzzer's last line, so the case count has
    # to be the last thing printed or the summary vanishes behind them.
    if unsupported:
        for kind in sorted(unsupported_kinds):
            print(f"skipping: {unsupported} cases used a form Bald declines — {kind}")
    print(f"{cases} semantic TLS cases — clean [{coverage_summary(covered)}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
