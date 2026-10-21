#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz interacting ELF symbol-resolution options.

The byte fuzzers exercise the readers and relocation machinery.  This harness
instead generates valid links and compares GNU ld with bald while composing
--defsym aliases, --wrap, forced archive extraction, --whole-archive,
--gc-sections, and --exclude-libs.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD. The expected values encode GNU ld's evaluation; in LLD mode the
oracle is what LLD's program computes, and a case LLD refuses is skipped.

Usage: uv run --script scripts/fuzz-symbol-options.py [seconds] [random-seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""


import random
import shutil
import sys
import tempfile
import time
from pathlib import Path

from fuzz_support import (
    make_argument_parser,
    make_case_runner,
    make_runner,
    make_success_checker,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import (
    FREESTANDING,
    RUNTIME_C,
    add_target_arguments,
    asm_return,
    direct,
    reference_linker,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=10)
require_success = make_success_checker(Finding, HarnessError)


class Skip(Exception):
    """LLD refused a link GNU ld's rules allow: nothing to compare."""


def assemble(directory, target, stem, source):
    write(directory / f"{stem}.s", source + '.section .note.GNU-stack,"",@progbits\n')
    result = run([target.cc, "-c", "-o", f"{stem}.o", f"{stem}.s"], cwd=directory)
    require_success(result, f"assembling {stem}")


def compile_c(directory, target, stem, source, *, pic=False):
    """An entry point or wrapper in C, on the freestanding runtime."""
    write(directory / f"{stem}.c", source)
    result = run([target.cc, "-O1", *FREESTANDING, *target.cflags, "-ffunction-sections",
                  "-fPIC" if pic else "-fno-pic", "-c", "-o", f"{stem}.o", f"{stem}.c"],
                 cwd=directory)
    require_success(result, f"compiling {stem}")


def entry(body):
    """A program whose `compute()` returns ``body``."""
    return RUNTIME_C + body + "\n"


def archive(directory, target, name, members):
    result = run([target.ar, "rcs", name, *members], cwd=directory)
    require_success(result, f"building {name}")


def function(target, name, value, section=None):
    section = section or f".text.{name}"
    return f""".section {section},"ax",@progbits
.p2align 2
.globl {name}
.type {name}, @function
{name}:
{asm_return(target, value)}.size {name}, .-{name}
"""


def build_fixtures(work, target):
    fixtures = work / f"fixtures-{target.name}"
    fixtures.mkdir()

    compile_c(fixtures, target, "alias-main",
              entry("unsigned chain_0(void);\nu64 compute(void) { return chain_0(); }"))
    assemble(fixtures, target, "alias-real", function(target, "real_target", 31))
    assemble(fixtures, target, "alias-shadow", function(target, "chain_1", 11))
    # The symbol's value is the result: an absolute address, read as one.
    # LoongArch code sits above 4 GB, beyond PC-relative reach of a small
    # absolute value, so it spells the absolute load out.
    if target.name == "loongarch64":
        reader = ('__asm__(".pushsection .text\\n.globl compute\\n.type compute,@function\\n'
                  'compute:\\n  la.abs $a0, value_0\\n  jr $ra\\n.popsection\\n");')
    else:
        reader = "extern char value_0[];\nu64 compute(void) { return (u64)value_0; }"
    compile_c(fixtures, target, "absolute-main", entry(reader))

    compile_c(fixtures, target, "wrap-main",
              entry("unsigned alpha(void), beta(void);\n"
                    "u64 compute(void) { return alpha() + beta(); }"))
    wrap_members = []
    for name, real_value, bonus in (("alpha", 11, 40), ("beta", 23, 80)):
        real = f"wrap-real-{name}"
        assemble(fixtures, target, real, function(target, name, real_value))
        wrapper = f"wrap-wrapper-{name}"
        compile_c(fixtures, target, wrapper,
                  f"unsigned __real_{name}(void);\n"
                  f"unsigned __wrap_{name}(void) {{ return __real_{name}() + {bonus}; }}\n")
        wrap_members.extend((f"{real}.o", f"{wrapper}.o"))
    archive(fixtures, target, "libwrap.a", wrap_members)

    compile_c(fixtures, target, "forced-main", entry("u64 compute(void) { return 7; }"))
    forced_members = []
    for index in range(5):
        stem = f"forced-{index}"
        assemble(fixtures, target, stem, function(target, f"forced_{index}", 50 + index))
        forced_members.append(f"{stem}.o")
        wrap_stem = f"forced-wrap-{index}"
        assemble(
            fixtures,
            target,
            wrap_stem,
            function(target, f"__wrap_forced_{index}", 100 + index),
        )
        forced_members.append(f"{wrap_stem}.o")
    archive(fixtures, target, "libforced.a", forced_members)

    compile_c(fixtures, target, "export-api",
              "unsigned helper_a(void), helper_b(void);\n"
              "unsigned api(void) { return helper_a() + helper_b(); }\n", pic=True)
    for suffix, value in (("a", 19), ("b", 23)):
        assemble(fixtures, target, f"helper-{suffix}",
                 function(target, f"helper_{suffix}", value))
        assemble(fixtures, target, f"extra-{suffix}",
                 function(target, f"extra_{suffix}", 70 + value))
        archive(
            fixtures,
            target,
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
    result = run([target.cc, "-O2", "-o", "loader", "loader.c", "-ldl"], cwd=fixtures)
    require_success(result, "building shared-library loader")
    return fixtures


def link_pair(case, fixtures, bald, args, *, shared=False):
    target, mode = case.target, case.mode
    output = "case.so" if shared else "program"
    # Assembly fixtures need no executable stack. Current glibc refuses to
    # dlopen legacy objects that leave their stack requirement unspecified.
    common = ["--build-id=none", "-z", "noexecstack", "-o", output, *args]
    write(case / "args.txt", f"{target.name} {mode}: " + " ".join(common) + "\n")
    reference = run([direct(case, mode, reference_linker(target, mode), "reference"), *common],
                    cwd=fixtures)
    if mode == "lld" and reference.returncode:
        raise Skip(reference.stderr.decode("utf-8", "replace")[-300:])
    require_success(reference, f"{mode} link")
    shutil.copy2(fixtures / output, case / f"ref-{output}")
    candidate = run([direct(case, mode, str(bald), "bald"), "--no-fork", *common], cwd=fixtures,
                    candidate=True)
    require_success(candidate, "bald link", candidate=True)
    shutil.copy2(fixtures / output, case / f"bald-{output}")
    return case / f"ref-{output}", case / f"bald-{output}"


def execute(path, cwd, target, *, candidate=False):
    """The value the program reports."""
    result = run([*target.run, path], cwd=cwd, candidate=candidate)
    if result.returncode != 42 or len(result.stdout) != 8:
        error = Finding if candidate else HarnessError
        raise error(f"{path.name} failed: exit {result.returncode}")
    return int.from_bytes(result.stdout, "little")


def symbols(path, cwd, prefix, *, dynamic=False, candidate=False):
    cmd = [cwd.target.tool("nm")]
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
    gnu_code = execute(gnu, case, case.target)
    # The expected values are GNU ld's evaluation; LLD's is its own.
    if expected is not None and case.mode == "gnu" and gnu_code != expected:
        raise HarnessError(f"GNU program returned {gnu_code}, expected {expected}")
    bald_code = execute(candidate, case, case.target, candidate=True)
    if bald_code != gnu_code:
        raise Finding(f"execution mismatch: {case.mode}={gnu_code}, bald={bald_code}")


def fuzz_defsym_alias(case, fixtures, bald, rng):
    shadow = rng.random() < 0.5
    depth = 1 if shadow else rng.randint(1, 6)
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
    if shadow:
        # An input definition must not let an early alias capture a target
        # which a later assignment replaces. Keep just one intermediate:
        # GNU's section-valued forward evaluation does not converge longer
        # chains reliably even when their input symbols already exist.
        args.append("alias-shadow.o")
        ordered = assignments
    else:
        ordered = reversed(assignments)
    args.extend(f"--defsym={left}={right}" for left, right in ordered)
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
    gnu_run = run([*case.target.run, fixtures / "loader", gnu], cwd=case)
    if gnu_run.returncode != 42:
        raise HarnessError(f"{case.mode} DSO loader returned {gnu_run.returncode}, expected 42")
    bald_run = run([*case.target.run, fixtures / "loader", candidate], cwd=case, candidate=True)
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


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


run_case = make_case_runner(Finding, HarnessError)

class CaseDirectory(type(Path())):
    """A case directory that also carries the case's target and mode."""

    target = None
    mode = None


def main():
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    targets = [t for t in targets if shutil.which(t.tool("nm"))]
    if not targets:
        print("skipping semantic symbol-option fuzzing: no toolchain")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-symbol-options-"))
    failures = work / "failures"
    failures.mkdir()
    counts = {name: 0 for name, _ in FUZZERS}
    skipped = 0
    started = time.monotonic()
    cases = 0
    fixtures = {}
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case_rng = random.Random(case_seed)
            kind, fuzz = FUZZERS[cases % len(FUZZERS)]
            target, mode = case_rng.choice(targets), case_rng.choice(modes)
            if target.name not in fixtures:
                fixtures[target.name] = build_fixtures(work, target)
            case = CaseDirectory(work / f"case-{cases:06d}")
            case.target, case.mode = target, mode
            case.mkdir()

            def attempt(case=case, fuzz=fuzz, target=target, rng=case_rng):
                nonlocal skipped
                try:
                    fuzz(case, fixtures[target.name], bald, rng)
                except Skip:
                    skipped += 1

            status = run_case(case, failures, case_seed, cases, attempt,
                              kind=f"{kind}-{target.name}-{mode}")
            if status:
                return status
            counts[kind] += 1
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    summary = ", ".join(f"{counts[name]} {name}" for name, _ in FUZZERS)
    print(f"{cases} semantic symbol-option cases ({summary}; {skipped} refused by LLD) "
          "— clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
