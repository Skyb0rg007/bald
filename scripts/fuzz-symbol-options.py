#!/usr/bin/env python3
"""Differentially fuzz interacting ELF symbol-resolution options.

The byte fuzzers exercise the readers and relocation machinery.  This harness
instead generates valid links and compares GNU ld with bald while composing
--defsym aliases, --wrap, forced archive extraction, --whole-archive,
--gc-sections, and --exclude-libs.

Usage: python3 scripts/fuzz-symbol-options.py [seconds] [random-seed] [--bald PATH]
"""

import hashlib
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


def run(cmd, *, cwd, candidate=False, timeout=10):
    try:
        result = subprocess.run(
            [str(x) for x in cmd],
            cwd=cwd,
            env=dict(os.environ, BALD_CACHE="0") if candidate else None,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        error = Finding if candidate else HarnessError
        raise error(f"hang: {' '.join(str(x) for x in cmd)}") from exc
    return result


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, text):
    Path(path).write_text(text, encoding="utf-8")


def assemble(directory, stem, source):
    write(directory / f"{stem}.s", source)
    result = run(["cc", "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=directory)
    require_success(result, f"assembling {stem}")


def archive(directory, name, members):
    result = run(["ar", "rcs", name, *members], cwd=directory)
    require_success(result, f"building {name}")


def function(name, value, section=None):
    section = section or f".text.{name}"
    return f""".section {section},"ax",@progbits
.globl {name}
.type {name}, @function
{name}:
  mov ${value}, %eax
  ret
.size {name}, .-{name}
"""


def build_fixtures(work):
    fixtures = work / "fixtures"
    fixtures.mkdir()

    assemble(
        fixtures,
        "alias-main",
        """.text
.globl _start
.type _start, @function
_start:
  call chain_0
  mov %eax, %edi
  mov $60, %eax
  syscall
.size _start, .-_start
""",
    )
    assemble(fixtures, "alias-real", function("real_target", 31))
    assemble(
        fixtures,
        "absolute-main",
        """.text
.globl _start
.type _start, @function
_start:
  mov $value_0, %edi
  mov $60, %eax
  syscall
.size _start, .-_start
""",
    )

    assemble(
        fixtures,
        "wrap-main",
        """.text
.globl _start
.type _start, @function
_start:
  call alpha
  mov %eax, %ebx
  call beta
  add %ebx, %eax
  mov %eax, %edi
  mov $60, %eax
  syscall
.size _start, .-_start
""",
    )
    wrap_members = []
    for name, real_value, bonus in (("alpha", 11, 40), ("beta", 23, 80)):
        real = f"wrap-real-{name}"
        assemble(fixtures, real, function(name, real_value))
        wrapper = f"wrap-wrapper-{name}"
        assemble(
            fixtures,
            wrapper,
            f""".section .text.__wrap_{name},"ax",@progbits
.globl __wrap_{name}
.type __wrap_{name}, @function
__wrap_{name}:
  call __real_{name}
  add ${bonus}, %eax
  ret
.size __wrap_{name}, .-__wrap_{name}
""",
        )
        wrap_members.extend((f"{real}.o", f"{wrapper}.o"))
    archive(fixtures, "libwrap.a", wrap_members)

    assemble(
        fixtures,
        "forced-main",
        """.text
.globl _start
.type _start, @function
_start:
  mov $7, %edi
  mov $60, %eax
  syscall
.size _start, .-_start
""",
    )
    forced_members = []
    for index in range(5):
        stem = f"forced-{index}"
        assemble(fixtures, stem, function(f"forced_{index}", 50 + index))
        forced_members.append(f"{stem}.o")
        wrap_stem = f"forced-wrap-{index}"
        assemble(
            fixtures,
            wrap_stem,
            function(f"__wrap_forced_{index}", 100 + index),
        )
        forced_members.append(f"{wrap_stem}.o")
    archive(fixtures, "libforced.a", forced_members)

    assemble(
        fixtures,
        "export-api",
        """.section .text.api,"ax",@progbits
.globl api
.type api, @function
api:
  call helper_a
  mov %eax, %ebx
  call helper_b
  add %ebx, %eax
  ret
.size api, .-api
""",
    )
    for suffix, value in (("a", 19), ("b", 23)):
        assemble(fixtures, f"helper-{suffix}", function(f"helper_{suffix}", value))
        assemble(fixtures, f"extra-{suffix}", function(f"extra_{suffix}", 70 + value))
        archive(
            fixtures,
            f"libh{suffix}.a",
            [f"helper-{suffix}.o", f"extra-{suffix}.o"],
        )
    write(
        fixtures / "loader.c",
        """#include <dlfcn.h>
#include <stdint.h>
int main(int argc, char **argv) {
  void *h = argc == 2 ? dlopen(argv[1], RTLD_NOW | RTLD_LOCAL) : 0;
  if (!h) return 127;
  int (*api)(void) = (int (*)(void))(uintptr_t)dlsym(h, "api");
  return api ? api() : 126;
}
""",
    )
    result = run(["cc", "-O2", "-o", "loader", "loader.c", "-ldl"], cwd=fixtures)
    require_success(result, "building shared-library loader")
    return fixtures


def link_pair(case, fixtures, bald, args, *, shared=False):
    output = "case.so" if shared else "program"
    common = ["--build-id=none", "-o", output, *args]
    write(case / "args.txt", " ".join(common) + "\n")
    reference = run(["ld", *common], cwd=fixtures)
    require_success(reference, "GNU ld link")
    shutil.copy2(fixtures / output, case / f"gnu-{output}")
    candidate = run([bald, "--no-fork", *common], cwd=fixtures, candidate=True)
    require_success(candidate, "bald link", candidate=True)
    shutil.copy2(fixtures / output, case / f"bald-{output}")
    return case / f"gnu-{output}", case / f"bald-{output}"


def execute(path, cwd, *, candidate=False):
    result = run([path], cwd=cwd, candidate=candidate)
    if result.returncode < 0:
        error = Finding if candidate else HarnessError
        raise error(f"{path.name} died from signal {-result.returncode}")
    return result.returncode


def symbols(path, cwd, prefix, *, dynamic=False, candidate=False):
    cmd = ["nm"]
    if dynamic:
        cmd.append("-D")
    cmd.extend(["--defined-only", "--format=posix", path])
    result = run(cmd, cwd=cwd, candidate=candidate)
    require_success(result, f"reading symbols from {path.name}", candidate=candidate)
    found = set()
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if fields and fields[0].startswith(prefix):
            found.add(fields[0].split("@", 1)[0])
    return found


def compare_execution(case, gnu, candidate, expected=None):
    gnu_code = execute(gnu, case)
    if expected is not None and gnu_code != expected:
        raise HarnessError(f"GNU program returned {gnu_code}, expected {expected}")
    bald_code = execute(candidate, case, candidate=True)
    if bald_code != gnu_code:
        raise Finding(f"execution mismatch: GNU={gnu_code}, bald={bald_code}")


def fuzz_defsym_alias(case, fixtures, bald, rng):
    depth = rng.randint(1, 6)
    assignments = [(f"chain_{i}", f"chain_{i + 1}") for i in range(depth)]
    assignments.append((f"chain_{depth}", "real_target"))
    # A --defsym expression does not itself pull its RHS from an archive in
    # GNU ld, so keep the terminal definition in an ordinary object here.  The
    # forced-archive family covers extraction independently.
    args = ["-e", "_start", "alias-main.o", "alias-real.o"]
    # GNU resolves --defsym aliases to absolute values before section GC, so
    # an alias is not an edge retaining its section-valued RHS.  Keep this
    # family executable; defsym-absolute and forced-archive cover GC interplay.
    # Section-valued GNU --defsym expressions are order-sensitive. List the
    # terminal target first so the generated program is executable; randomized
    # forward references are covered by the absolute-valued family below.
    args.extend(
        f"--defsym={left}={right}" for left, right in reversed(assignments)
    )
    gnu, candidate = link_pair(case, fixtures, bald, args)
    compare_execution(case, gnu, candidate, 31)


def fuzz_defsym_absolute(case, fixtures, bald, rng):
    # GNU ld's expression pass converges forward absolute chains through four
    # aliases; longer chains are rejected by its bounded iteration.
    depth = rng.randint(0, 4)
    value = rng.randint(1, 125)
    assignments = [(f"value_{i}", f"value_{i + 1}") for i in range(depth)]
    assignments.append((f"value_{depth}", hex(value) if rng.random() < 0.5 else str(value)))
    args = ["-e", "_start", "absolute-main.o"]
    # GNU's linker-script expression evaluator can reject or freeze forward
    # alias references when --gc-sections is active. Exercise GC for the
    # direct absolute form and keep generated chains valid and executable.
    if depth == 0 and rng.random() < 0.5:
        args.append("--gc-sections")
    # GNU revisits this forward chain when its final assignment becomes
    # absolute. Other arbitrary permutations can intentionally capture an
    # earlier zero/current-location value, so they are not equivalent cases.
    args.extend(f"--defsym={left}={right}" for left, right in assignments)
    gnu, candidate = link_pair(case, fixtures, bald, args)
    compare_execution(case, gnu, candidate, value)


def fuzz_wrap(case, fixtures, bald, rng):
    wrapped = [name for name in ("alpha", "beta") if rng.random() < 0.5]
    args = ["-e", "_start", "wrap-main.o", "libwrap.a"]
    if rng.random() < 0.5:
        args.append("--gc-sections")
    wrap_args = [rng.choice(((f"--wrap={name}",), ("--wrap", name))) for name in wrapped]
    flat = []
    for item in wrap_args:
        flat.extend(item)
    args.extend(flat)
    expected = 34 + (40 if "alpha" in wrapped else 0) + (80 if "beta" in wrapped else 0)
    gnu, candidate = link_pair(case, fixtures, bald, args)
    compare_execution(case, gnu, candidate, expected)


def fuzz_forced_archive(case, fixtures, bald, rng):
    forced = {index for index in range(5) if rng.random() < 0.4}
    wrapped = {index for index in range(5) if rng.random() < 0.3}
    whole = rng.random() < 0.3
    gc = rng.random() < 0.5
    args = ["-e", "_start", "forced-main.o"]
    if gc:
        args.append("--gc-sections")
    spellings = ("-u", "--undefined", "--require-defined")
    for index in sorted(forced):
        spelling = rng.choice(spellings)
        if rng.random() < 0.5 and spelling != "-u":
            args.append(f"{spelling}=forced_{index}")
        else:
            args.extend((spelling, f"forced_{index}"))
    for index in sorted(wrapped):
        if rng.random() < 0.5:
            args.append(f"--wrap=forced_{index}")
        else:
            args.extend(("--wrap", f"forced_{index}"))
    if whole:
        args.extend(("--whole-archive", "libforced.a", "--no-whole-archive"))
    else:
        args.append("libforced.a")
    gnu, candidate = link_pair(case, fixtures, bald, args)
    compare_execution(case, gnu, candidate, 7)
    gnu_symbols = symbols(gnu, case, "forced_")
    gnu_symbols |= symbols(gnu, case, "__wrap_forced_")
    bald_symbols = symbols(candidate, case, "forced_", candidate=True)
    bald_symbols |= symbols(candidate, case, "__wrap_forced_", candidate=True)
    if bald_symbols != gnu_symbols:
        raise Finding(f"forced-symbol mismatch: GNU {gnu_symbols}, bald {bald_symbols}")


def fuzz_exclude_libs(case, fixtures, bald, rng):
    whole = rng.random() < 0.4
    gc = rng.random() < 0.5
    excluded = rng.choice(((), ("ALL",), ("libha.a",), ("libhb.a",), ("libha.a", "libhb.a")))
    args = ["-shared", "-soname", "case.so", "export-api.o"]
    if gc:
        args.append("--gc-sections")
    if whole:
        args.extend(("--whole-archive", "libha.a", "libhb.a", "--no-whole-archive"))
    else:
        args.extend(("libha.a", "libhb.a"))
    if excluded:
        separator = rng.choice((",", ":"))
        args.append("--exclude-libs=" + separator.join(excluded))
    gnu, candidate = link_pair(case, fixtures, bald, args, shared=True)
    gnu_symbols = symbols(gnu, case, "helper_", dynamic=True)
    gnu_symbols |= symbols(gnu, case, "extra_", dynamic=True)
    bald_symbols = symbols(candidate, case, "helper_", dynamic=True, candidate=True)
    bald_symbols |= symbols(candidate, case, "extra_", dynamic=True, candidate=True)
    if bald_symbols != gnu_symbols:
        raise Finding(f"dynamic-symbol mismatch: GNU {gnu_symbols}, bald {bald_symbols}")
    gnu_run = run([fixtures / "loader", gnu], cwd=case)
    if gnu_run.returncode != 42:
        raise HarnessError(f"GNU DSO loader returned {gnu_run.returncode}, expected 42")
    bald_run = run([fixtures / "loader", candidate], cwd=case, candidate=True)
    if bald_run.returncode != gnu_run.returncode:
        raise Finding(
            f"DSO execution mismatch: GNU={gnu_run.returncode}, bald={bald_run.returncode}"
        )


FUZZERS = (
    ("defsym-alias", fuzz_defsym_alias),
    ("defsym-absolute", fuzz_defsym_absolute),
    ("wrap", fuzz_wrap),
    ("forced-archive", fuzz_forced_archive),
    ("exclude-libs", fuzz_exclude_libs),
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
    missing = [tool for tool in ("cc", "ar", "ld", "nm") if not shutil.which(tool)]
    if missing:
        print("skipping semantic symbol-option fuzzing: missing " + ", ".join(missing))
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping semantic symbol-option fuzzing: x86-64 execution oracle required")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-symbol-options-"))
    failures = work / "failures"
    failures.mkdir()
    counts = {name: 0 for name, _ in FUZZERS}
    started = time.monotonic()
    cases = 0
    try:
        fixtures = build_fixtures(work)
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            kind, fuzz = FUZZERS[cases % len(FUZZERS)]
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz(case, fixtures, bald, case_rng)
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
    summary = ", ".join(f"{counts[name]} {name}" for name, _ in FUZZERS)
    print(f"{cases} semantic symbol-option cases ({summary}) — clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
