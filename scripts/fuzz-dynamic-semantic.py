#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantically fuzz ELF dynamic-symbol export and interposition.

Every case builds one shared library and one executable from generated x86-64
assembly, then runs the program under the real dynamic loader.  The library
defines each symbol and also *reads* it through its own PLT/GOT reference, so
the value a probe returns reveals which definition that reference bound to.
The executable independently defines, references, or ignores the same symbols.

An independent model predicts, per symbol, whether the library exports it
(default and protected are exported, hidden is not), whether the library's own
reference is interposable (`-Bsymbolic`, `-Bsymbolic-functions` and protected
visibility each bind it locally), whether the executable's competing definition
is dynamic (an executable definition that shadows a symbol the library exports
becomes dynamic on its own; `--export-dynamic` only adds the ones whose library
twin is hidden), whether a non-PIE data reference becomes a copy relocation —
which moves the definition into the executable and makes the library see the
executable's storage — and whether an address-taken function needs a canonical
PLT, an undefined entry whose non-zero value is the symbol's process-wide
address.  The model therefore knows the exact runtime value behind every
reference, whether the two sides agree on every function's address, and the
exact program exit status.

GNU ld must reproduce the model before its result is accepted as a reference.
Bald must then match it as the library producer, as the executable producer,
and as both.  `readelf` must expose exactly the modeled dynamic-symbol exports,
`R_X86_64_COPY` set and canonical-PLT set.

Roughly a third of cases are LTO links: the sources are C compiled to slim IR
and the link runs through the compiler driver, because the GCC plugin needs
the lto-wrapper argv only a driver supplies.  Those cases reach a decision no
assembled case can — whether the linker claims a definition as a root, and so
whether the plugin keeps it at all — and a compiler addresses extern data
directly under `-fpie`, so they also produce copy relocations in PIE links.

Both dynamic-list families take part: `--dynamic-list`, `--dynamic-list-data`
and the two C++ variants, which also bind a library's unlisted exports
directly, and `--export-dynamic-symbol[-list]`, which names the same kind of
exception without that binding.  Export comparisons are restricted to
generated names (`sym_*`, `probe_*`), so linker-provided symbols such as
`__bss_start`/`_edata`/`_end` are out of scope here.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD.

Usage: uv run --script scripts/fuzz-dynamic-semantic.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import os
import re
import shutil
import sys
from pathlib import Path

from fuzz_support import (
    add_coverage,
    available_arches,
    coverage_summary,
    make_argument_parser,
    make_assembler,
    make_runner,
    make_success_checker,
    run_cases,
    semantic_tools_available,
)
from fuzz_support import (
    write_text as write,
)
from fuzz_targets import TARGETS, add_target_arguments, direct, reference_linker

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
LOADERS = (
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-x86-64.so.2",
)
SONAME = "libprovider.so"

# Cross targets reuse the C generators — the assembly ones are x86-64 — and
# run under qemu. Their data references differ: GCC addresses extern data
# directly under -fpie on x86-64, so a PIE there still takes a copy
# relocation, while aarch64 and RISC-V go through the GOT and take none.
ARCHES = {
    "x86_64": {
        "cc": "gcc",
        "ld": "ld",
        "run": [],
        "pie_copies": True,
        "loader": "/lib64/ld-linux-x86-64.so.2",
    },
    "aarch64": {
        "cc": "aarch64-linux-gnu-gcc",
        "ld": "aarch64-linux-gnu-ld",
        "run": ["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
        "pie_copies": False,
        "loader": "/lib/ld-linux-aarch64.so.1",
    },
    "riscv64": {
        "cc": "riscv64-linux-gnu-gcc",
        "ld": "riscv64-linux-gnu-ld",
        "run": ["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
        "pie_copies": False,
        "loader": "/lib/ld-linux-riscv64-lp64d.so.1",
    },
    "loongarch64": {
        "cc": TARGETS["loongarch64"].cc,
        "ld": TARGETS["loongarch64"].gnu_ld,
        "run": TARGETS["loongarch64"].run,
        "pie_copies": False,
        "loader": "/lib64/ld-linux-loongarch-lp64d.so.1",
    },
    "ppc64le": {
        "cc": TARGETS["ppc64le"].cc,
        "ld": TARGETS["ppc64le"].gnu_ld,
        "run": TARGETS["ppc64le"].run,
        "pie_copies": False,
        "loader": "/lib64/ld64.so.2",
    },
}

# The (architecture, mode) pairs the model was measured against. Elsewhere
# the copy-relocation and canonical-PLT rules are the reference linker's
# business, so its observed result is the oracle.
CALIBRATED = {("x86_64", "gnu"), ("aarch64", "gnu"), ("riscv64", "gnu")}


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


run = make_runner(Finding, HarnessError, default_timeout=10)
require_success = make_success_checker(Finding, HarnessError)


def weight(index):
    return index % 7 + 1


def probe_name(symbol):
    return f"probe_{symbol['index']}"


def address_probe_name(symbol):
    return f"probe_addr_{symbol['index']}"


def define_source(name, kind, value, visibility):
    if kind == "func":
        lines = [
            ".text",
            ".p2align 4",
            f".globl {name}",
            f".type {name}, @function",
            f"{name}:",
            f"  mov ${value}, %eax",
            "  ret",
            f".size {name}, .-{name}",
        ]
    else:
        lines = [
            ".data",
            ".p2align 2",
            f".globl {name}",
            f".type {name}, @object",
            f"{name}:",
            f"  .long {value}",
            f".size {name}, .-{name}",
        ]
    if visibility != "default":
        lines.append(f".{visibility} {name}")
    return "\n".join(lines) + "\n"


def library_source(symbols):
    chunks = []
    for symbol in symbols:
        chunks.append(
            define_source(
                symbol["name"],
                symbol["kind"],
                symbol["dso_value"],
                symbol["visibility"],
            )
        )
    # Every probe is an ordinary exported function whose body reads the symbol
    # the way library code normally does: a PLT call for functions, a GOT load
    # for data. Those are exactly the references -Bsymbolic and protected
    # visibility are supposed to bind locally.
    for symbol in symbols:
        probe = probe_name(symbol)
        body = (
            [
                "  sub $8, %rsp",
                f"  call {symbol['name']}@PLT",
                "  add $8, %rsp",
            ]
            if symbol["kind"] == "func"
            else [
                f"  mov {symbol['name']}@GOTPCREL(%rip), %rax",
                "  mov (%rax), %eax",
            ]
        )
        chunks.append(
            "\n".join(
                [
                    ".text",
                    ".p2align 4",
                    f".globl {probe}",
                    f".type {probe}, @function",
                    f"{probe}:",
                    *body,
                    "  ret",
                    f".size {probe}, .-{probe}",
                ]
            )
            + "\n"
        )
    # A second probe reports the address the library's own reference resolves
    # to. Comparing it with the executable's view is the pointer-equality
    # contract: a canonical PLT in the executable has to become the one true
    # address of that function for the library too.
    for symbol in symbols:
        if not symbol["address_taken"]:
            continue
        probe = address_probe_name(symbol)
        chunks.append(
            "\n".join(
                [
                    ".text",
                    ".p2align 4",
                    f".globl {probe}",
                    f".type {probe}, @function",
                    f"{probe}:",
                    f"  mov {symbol['name']}@GOTPCREL(%rip), %rax",
                    "  ret",
                    f".size {probe}, .-{probe}",
                ]
            )
            + "\n"
        )
    return "\n".join(chunks)


def program_source(symbols, pie):
    chunks = []
    for symbol in symbols:
        if symbol["role"] == "define":
            chunks.append(
                define_source(
                    symbol["name"],
                    symbol["kind"],
                    symbol["exe_value"],
                    "default",
                )
            )

    referenced = [symbol for symbol in symbols if symbol["role"] == "reference"]
    lines = [
        ".text",
        ".p2align 4",
        ".globl _start",
        ".type _start, @function",
        "_start:",
        "  xor %ebx, %ebx",
    ]

    def accumulate(index):
        return [f"  imul ${weight(index)}, %eax", "  add %eax, %ebx"]

    # Read every referenced data object before writing it. Under a copy
    # relocation that read observes the loader's initialization of the
    # executable's own copy, which is the only evidence that the copy was
    # created and initialized rather than silently aliased.
    for symbol in referenced:
        if symbol["kind"] != "data":
            continue
        if pie:
            lines.extend(
                (
                    f"  mov {symbol['name']}@GOTPCREL(%rip), %rax",
                    "  mov (%rax), %eax",
                )
            )
        else:
            lines.append(f"  mov {symbol['name']}(%rip), %eax")
        lines.extend(accumulate(symbol["index"]))

    for symbol in referenced:
        if symbol["kind"] != "data":
            continue
        if pie:
            lines.extend(
                (
                    f"  mov {symbol['name']}@GOTPCREL(%rip), %rax",
                    f"  movl ${symbol['exe_written']}, (%rax)",
                )
            )
        else:
            lines.append(f"  movl ${symbol['exe_written']}, {symbol['name']}(%rip)")

    for symbol in referenced:
        if symbol["kind"] != "func":
            continue
        lines.append(f"  call {symbol['name']}@PLT")
        lines.extend(accumulate(symbol["index"]))

    for symbol in symbols:
        lines.append(f"  call {probe_name(symbol)}@PLT")
        lines.extend(accumulate(symbol["index"]))

    for symbol in symbols:
        if not symbol["address_taken"]:
            continue
        if pie:
            lines.append(f"  mov {symbol['name']}@GOTPCREL(%rip), %r12")
        else:
            # An absolute reference to an undefined function is what forces a
            # canonical PLT. A PC-relative `lea` would quietly settle for this
            # object's own stub instead, which is a different (and much
            # weaker) question than the one this probe asks.
            lines.append(f"  mov ${symbol['name']}, %r12d")
        lines.append(f"  call {address_probe_name(symbol)}@PLT")
        lines.extend(
            (
                "  cmp %r12, %rax",
                "  jne 1f",
                f"  add ${weight(symbol['index']) * 7}, %ebx",
                "1:",
            )
        )

    lines.extend(
        (
            "  mov %ebx, %edi",
            "  and $255, %edi",
            "  mov $60, %eax",
            "  syscall",
            ".size _start, .-_start",
        )
    )
    chunks.append("\n".join(lines) + "\n")
    return "\n".join(chunks)


def list_is_symbolic(spec):
    """Does this option also bind a library's unlisted exports directly?

    Only the --dynamic-list family does. --export-dynamic-symbol names the
    same kind of exception without switching that binding on, which is the
    one difference between the two families.
    """
    return spec["mode"].startswith("dynamic-list")


def list_is_explicit(spec):
    """Does this option name symbols explicitly?

    Its presence alone — even matching nothing — replaces the implicit "data
    is listed" rule that -Bsymbolic-functions otherwise carries.
    """
    return spec["mode"] not in ("none", "dynamic-list-data")


def list_matches(spec, symbol, *, names_only=False):
    if spec["mode"] == "dynamic-list-data":
        # Under LTO the type rule reaches nothing: the plugin reports no ELF
        # type, so neither linker can claim data as a root at that point, and
        # an unreferenced definition is gone before the export set is built.
        return symbol["kind"] == "data" and not names_only
    # The C++ families name mangled operator-new and typeinfo symbols, which
    # no generated name can be: they contribute symbolic binding and no
    # exceptions at all.
    if spec["mode"] == "dynamic-list-cpp":
        return False
    return symbol["name"] in spec["names"]


def list_flags(spec, case, stem):
    if spec["mode"] == "none":
        return []
    if spec["mode"] == "dynamic-list-data":
        return ["--dynamic-list-data"]
    if spec["mode"] == "dynamic-list-cpp":
        return [spec["cpp_flag"]]
    if spec["mode"] == "export-dynamic-symbol":
        return [f"--export-dynamic-symbol={name}" for name in spec["names"]]
    path = f"{stem}.list"
    write(case / path, "{\n" + "".join(f"  {n};\n" for n in spec["names"]) + "};\n")
    option = (
        "--dynamic-list"
        if spec["mode"] == "dynamic-list"
        else "--export-dynamic-symbol-list"
    )
    return [f"{option}={path}"]


def generate_list(rng, symbols, *, for_library, linker_mode="gnu"):
    modes = (
        "none",
        "dynamic-list",
        "dynamic-list-data",
        "dynamic-list-cpp",
        "export-dynamic-symbol",
        "export-dynamic-symbol-list",
    )
    weights = (8, 4, 2, 2, 3, 3) if for_library else (12, 3, 1, 1, 3, 2)
    if linker_mode == "lld":
        # LLD has no --dynamic-list-data or --dynamic-list-cpp-*.
        weights = tuple(0 if name.startswith("dynamic-list-") else weight
                        for name, weight in zip(modes, weights, strict=True))
    mode = rng.choices(modes, weights=weights)[0]
    spec = {"mode": mode, "names": []}
    if mode == "dynamic-list-cpp":
        spec["cpp_flag"] = rng.choice(
            ("--dynamic-list-cpp-new", "--dynamic-list-cpp-typeinfo")
        )
    elif mode not in ("none", "dynamic-list-data"):
        pool = [symbol["name"] for symbol in symbols]
        spec["names"] = sorted(rng.sample(pool, rng.randint(1, len(pool))))
    return spec


def binds_locally(symbol, bsymbolic, library_list):
    """Every symbolic-binding form is one rule with a different exception set."""
    if symbol["visibility"] in ("protected", "hidden"):
        return True
    # A listed symbol is the exception, whichever option named it — including
    # one that does not itself request symbolic binding, where being listed is
    # what exempts it from -Bsymbolic.
    if list_matches(library_list, symbol):
        return False
    # -Bsymbolic-functions is symbolic binding whose exception is data. An
    # explicit list replaces that rule rather than adding to it, so data loses
    # the exemption as soon as one appears — even one that matches nothing.
    if (
        bsymbolic == "functions"
        and not list_is_explicit(library_list)
        and symbol["kind"] == "data"
    ):
        return False
    return bsymbolic != "none" or list_is_symbolic(library_list)


def model_case(
    symbols, bsymbolic, pie, export_dynamic, library_list, program_list, lto, arch
):
    """Predict every observable: exports, copy relocations and exit status."""
    total = 0
    for symbol in symbols:
        index = symbol["index"]
        local = binds_locally(symbol, bsymbolic, library_list)
        # A copy relocation appears wherever the executable's reference is
        # direct rather than GOT-mediated. The assembly generator makes that
        # choice itself, and only outside PIE; a compiler under -fpie still
        # addresses extern data directly, because the definition may turn out
        # to be the executable's own, so a C case gets one either way.
        copy_reloc = (
            symbol["role"] == "reference"
            and symbol["kind"] == "data"
            and (not pie or ((lto or arch != "x86_64") and ARCHES[arch]["pie_copies"]))
        )
        symbol["copy_reloc"] = copy_reloc
        symbol["local_binding"] = local
        # An executable definition that shadows a symbol the library exports
        # becomes dynamic on its own: the link would otherwise silently break
        # the interposition the library's reference is entitled to expect.
        # --export-dynamic only adds the definitions with no exported
        # counterpart — here, those whose library twin is hidden.
        # A dynamic list on the executable adds exports; it never removes the
        # shadowing rule's, which stand on their own.
        exe_exports = symbol["role"] == "define" and (
            export_dynamic
            or symbol["visibility"] != "hidden"
            or list_matches(program_list, symbol, names_only=lto)
        )
        symbol["exe_exported"] = exe_exports

        if symbol["role"] == "reference":
            # The executable defines nothing here, so its own reference always
            # reaches the library's definition — through a copy under a copy
            # relocation, through the library's storage otherwise.
            total += weight(index) * symbol["dso_value"]

        if symbol["kind"] == "func":
            probe = symbol["exe_value"] if (not local and exe_exports) else symbol["dso_value"]
        elif not local and copy_reloc:
            # The copy in the executable *is* the definition now, so the
            # library's own GOT reference must observe the executable's write.
            probe = symbol["exe_written"]
        elif not local and exe_exports:
            probe = symbol["exe_value"]
        elif symbol["role"] == "reference" and not copy_reloc:
            # No copy: the executable wrote the library's own storage.
            probe = symbol["exe_written"]
        else:
            probe = symbol["dso_value"]
        symbol["probe_value"] = probe
        total += weight(index) * probe

        if symbol["address_taken"]:
            # A PIE takes the address through the GOT and simply gets the
            # library's own function. A non-PIE gets a canonical PLT in the
            # executable, and the library must be routed to that same address
            # unless its reference was bound locally — which is exactly the
            # documented cost of -Bsymbolic and protected visibility.
            equal = pie or not local
            symbol["addresses_equal"] = equal
            if equal:
                total += weight(index) * 7

    library_exports = (
        {symbol["name"] for symbol in symbols if symbol["visibility"] != "hidden"}
        | {probe_name(symbol) for symbol in symbols}
        | {
            address_probe_name(symbol)
            for symbol in symbols
            if symbol["address_taken"]
        }
    )
    copies = {symbol["name"] for symbol in symbols if symbol["copy_reloc"]}
    program_exports = set(copies) | {
        symbol["name"] for symbol in symbols if symbol["exe_exported"]
    }
    # A canonical PLT is not an ordinary export: the entry stays undefined and
    # carries the stub address in st_value, which is what tells the loader to
    # resolve every other object's reference to the executable's stub.
    #
    # Which imports get one is the architecture's business. x86-64 and aarch64
    # publish for an address-taken function only; RISC-V publishes the stub for
    # any non-weak reference, so every imported function it calls carries one.
    # Both rules were measured against the reference linker in round 321.
    if arch == "riscv64":
        canonical = {probe_name(symbol) for symbol in symbols} | {
            symbol["name"]
            for symbol in symbols
            if symbol["role"] == "reference" and symbol["kind"] == "func"
        } | {
            address_probe_name(symbol)
            for symbol in symbols
            if symbol["address_taken"]
        }
    else:
        canonical = {
            symbol["name"]
            for symbol in symbols
            if symbol["address_taken"] and not pie
        }
    return total & 0xFF, library_exports, program_exports, copies, canonical


def dynamic_symbols(path, case, arch, *, candidate=False):
    """Return (defined exports, canonical-PLT names) for generated symbols."""
    result = run(
        [TARGETS[arch].tool("readelf"), "--dyn-syms", "--wide", path],
        cwd=case,
        candidate=candidate,
    )
    require_success(
        result,
        f"reading dynamic symbols from {Path(path).name}",
        candidate=candidate,
    )
    exports = set()
    canonical = set()
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        # POWER prints a function's local entry offset as an extra column.
        line = re.sub(r"\[<localentry>: \d+\]\s*", "", line)
        match = re.match(
            r"\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s*$",
            line,
        )
        if not match:
            continue
        value, section, name = match.groups()
        name = name.split("@")[0]
        if not name.startswith(("sym_", "probe_")):
            continue
        if section != "UND":
            exports.add(name)
        elif int(value, 16) != 0:
            canonical.add(name)
    return exports, canonical


def copy_relocations(path, case, arch, *, candidate=False):
    result = run([TARGETS[arch].tool("readelf"), "-rW", path], cwd=case, candidate=candidate)
    require_success(
        result,
        f"reading relocations from {Path(path).name}",
        candidate=candidate,
    )
    names = set()
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        # Each architecture spells it differently — R_X86_64_COPY,
        # R_AARCH64_COPY, R_RISCV_COPY — and matching only the first quietly
        # reported "no copy relocations" for every cross case.
        if "_COPY" not in line:
            continue
        match = re.search(r"\b(sym_\d+)\b", line)
        if match:
            names.add(match.group(1))
    return names


def c_visibility(symbol):
    if symbol["visibility"] == "default":
        return ""
    return f'__attribute__((visibility("{symbol["visibility"]}"))) '


def library_source_c(symbols):
    """The library, as C compiled to LTO IR rather than assembled.

    Same shape as the assembly generator: every symbol is defined, and every
    probe reads it back through the library's own reference. GCC defaults to
    -fsemantic-interposition, so an interposable symbol keeps its PLT/GOT
    reference here exactly as the hand-written version does.
    """
    lines = []
    for symbol in symbols:
        vis = c_visibility(symbol)
        if symbol["kind"] == "func":
            lines.append(f'{vis}int {symbol["name"]}(void) {{ return {symbol["dso_value"]}; }}')
        else:
            lines.append(f'{vis}int {symbol["name"]} = {symbol["dso_value"]};')
    for symbol in symbols:
        name, probe = symbol["name"], probe_name(symbol)
        body = f"{name}()" if symbol["kind"] == "func" else name
        lines.append(f"int {probe}(void) {{ return {body}; }}")
    for symbol in symbols:
        if symbol["address_taken"]:
            lines.append(
                f'void *{address_probe_name(symbol)}(void)'
                f' {{ return (void *)&{symbol["name"]}; }}'
            )
    return "\n".join(lines) + "\n"


EXIT_HELPERS = {
    "x86_64": """
static __inline__ void exit_now(int code) {
  __asm__ __volatile__("syscall" :: "a"(60), "D"(code) : "memory");
  __builtin_unreachable();
}
""",
    "aarch64": """
static __inline__ void exit_now(int code) {
  register long x8 __asm__("x8") = 93;
  register long x0 __asm__("x0") = code;
  __asm__ __volatile__("svc #0" :: "r"(x8), "r"(x0) : "memory");
  __builtin_unreachable();
}
""",
    "riscv64": """
static __inline__ void exit_now(int code) {
  register long a7 __asm__("a7") = 93;
  register long a0 __asm__("a0") = code;
  __asm__ __volatile__("ecall" :: "r"(a7), "r"(a0) : "memory");
  __builtin_unreachable();
}
""",
    "loongarch64": """
static __inline__ void exit_now(int code) {
  register long a7 __asm__("$a7") = 93;
  register long a0 __asm__("$a0") = code;
  __asm__ __volatile__("syscall 0" :: "r"(a7), "r"(a0) : "memory");
  __builtin_unreachable();
}
""",
    "ppc64le": """
static __inline__ void exit_now(int code) {
  register long r0 __asm__("r0") = 1;
  register long r3 __asm__("r3") = code;
  __asm__ __volatile__("sc" :: "r"(r0), "r"(r3) : "memory");
  __builtin_unreachable();
}
""",
}


def program_source_c(symbols, pie, arch="x86_64"):
    lines = []
    for symbol in symbols:
        if symbol["role"] == "define":
            if symbol["kind"] == "func":
                lines.append(
                    f'int {symbol["name"]}(void) {{ return {symbol["exe_value"]}; }}'
                )
            else:
                lines.append(f'int {symbol["name"]} = {symbol["exe_value"]};')
        elif symbol["role"] == "reference":
            if symbol["kind"] == "func":
                lines.append(f'extern int {symbol["name"]}(void);')
            else:
                lines.append(f'extern int {symbol["name"]};')
    for symbol in symbols:
        lines.append(f"extern int {probe_name(symbol)}(void);")
        if symbol["address_taken"]:
            lines.append(f"extern void *{address_probe_name(symbol)}(void);")
    lines.append(EXIT_HELPERS[arch])
    lines.append("void _start(void) {")
    lines.append("  int total = 0;")
    referenced = [symbol for symbol in symbols if symbol["role"] == "reference"]
    for symbol in referenced:
        if symbol["kind"] == "data":
            lines.append(f'  total += {weight(symbol["index"])} * {symbol["name"]};')
    for symbol in referenced:
        if symbol["kind"] == "data":
            lines.append(f'  {symbol["name"]} = {symbol["exe_written"]};')
    for symbol in referenced:
        if symbol["kind"] == "func":
            lines.append(
                f'  total += {weight(symbol["index"])} * {symbol["name"]}();'
            )
    for symbol in symbols:
        lines.append(
            f'  total += {weight(symbol["index"])} * {probe_name(symbol)}();'
        )
    for symbol in symbols:
        if symbol["address_taken"]:
            lines.append(
                f'  if ((void *)&{symbol["name"]} == {address_probe_name(symbol)}())'
                f' total += {weight(symbol["index"]) * 7};'
            )
    lines.append("  exit_now(total & 255);")
    lines.append("}")
    return "\n".join(lines) + "\n"


def compile_c(case, stem, source, *, pic, pie, arch="x86_64", lto=True):
    """Compile one C source, as slim LTO IR when the case asks for it."""
    write(case / f"{stem}.c", source)
    flags = ["-O2", "-ffreestanding"]
    if lto:
        flags.extend(("-flto", "-fno-fat-lto-objects"))
    flags.append("-fpic" if pic else ("-fpie" if pie else "-fno-pie"))
    result = run(
        [ARCHES[arch]["cc"], *flags, "-c", "-o", f"{stem}.o", f"{stem}.c"], cwd=case
    )
    require_success(result, f"compiling {stem}")


def linker_dir(case, linker, name):
    """A -B directory whose `ld` is the linker under test.

    An LTO link has to run through the compiler driver: the GCC plugin needs
    the lto-wrapper argv the driver supplies, and asserts without it.
    """
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / "ld"
    if not link.exists():
        link.symlink_to(Path(linker).resolve() if Path(linker).is_absolute() else shutil.which(linker))
    return directory


def link_lto(
    linker, name, output, case, inputs, args, shared, pie, *,
    candidate=False, arch="x86_64", lto=True,
):
    """Drive an LTO link through gcc, with `ld` resolved to the linker tested."""
    directory = linker_dir(case, linker, name)
    flags = [f"-B{directory}", "-O2", "-nostdlib", "-ffreestanding"]
    if lto:
        flags.append("-flto")
    if shared:
        flags.extend(("-shared", "-fpic"))
    else:
        flags.append("-pie" if pie else "-no-pie")
    # -shared/-pie belong to the driver; everything else is a linker option
    # and reaches ld in order, multi-token options included.
    flags.extend(
        f"-Wl,{argument}"
        for argument in args
        if argument not in ("-shared", "-pie")
    )
    result = run(
        [ARCHES[arch]["cc"], *flags, "-o", output, *inputs],
        cwd=case,
        candidate=candidate,
        timeout=90,
    )
    require_success(result, f"building {output}", candidate=candidate)


assemble = make_assembler(run, require_success)


def link_library(
    linker,
    output,
    case,
    bsymbolic,
    library_list,
    lto,
    name,
    *,
    candidate=False,
    bald_linker=False,
):
    args = ["-shared", "-soname", SONAME, "--build-id=none"]
    if bsymbolic == "all":
        args.append("-Bsymbolic")
    elif bsymbolic == "functions":
        args.append("-Bsymbolic-functions")
    args.extend(list_flags(library_list, case, "library"))
    if bald_linker:
        args.append("--no-fork")
    if lto:
        link_lto(
            linker,
            name,
            output,
            case,
            ["provider.o"],
            args,
            True,
            False,
            candidate=candidate,
        )
        return
    result = run(
        [linker, *args, "-o", output, "provider.o"],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {output}", candidate=candidate)


def link_program(
    linker,
    output,
    library,
    case,
    loader,
    pie,
    export_dynamic,
    program_list,
    lto,
    name,
    arch,
    *,
    candidate=False,
    bald_linker=False,
):
    # The loader is the target's, not the host's: a freestanding link gets no
    # interpreter from the driver, and ld's built-in default (/lib/ld.so.1)
    # exists in no sysroot here.
    args = [
        "--build-id=none",
        "-e",
        "_start",
        "--dynamic-linker",
        ARCHES[arch]["loader"] if arch != "x86_64" else loader,
    ]
    if pie:
        args.append("-pie")
    if export_dynamic:
        args.append("--export-dynamic")
    args.extend(list_flags(program_list, case, "program"))
    if bald_linker:
        args.append("--no-fork")
    if lto:
        link_lto(
            linker,
            name,
            output,
            case,
            ["main.o", library],
            args,
            False,
            pie,
            candidate=candidate,
        )
        return
    result = run(
        [linker, *args, "-o", output, "main.o", library],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"building {output}", candidate=candidate)


def execute(program, library_dir, case, expected, arch, *, candidate=False):
    """Run ``program``; with ``expected`` None, return its exit status."""
    result = run(
        [*ARCHES[arch]["run"], case / program],
        cwd=case,
        candidate=candidate,
        env={"LD_LIBRARY_PATH": str(case / library_dir)},
    )
    if expected is None and result.returncode >= 0:
        return result.returncode
    if result.returncode == expected:
        return expected
    error = Finding if candidate else HarnessError
    if result.returncode < 0:
        detail = f"signal {-result.returncode}"
    else:
        detail = f"exit {result.returncode}"
    raise error(f"{program} returned {detail}, expected {expected}")


def generate(case, rng, arches, modes):
    arch = rng.choice(arches)
    mode = rng.choice(modes)
    native = arch == "x86_64"
    count = rng.randint(4, 9)
    symbols = []
    for index in range(count):
        kind = rng.choice(("func", "data"))
        visibility = rng.choices(
            ("default", "protected", "hidden"),
            weights=(5, 3, 2),
        )[0]
        if visibility == "default":
            role = rng.choices(
                ("define", "reference", "ignore"),
                weights=(4, 3, 3),
            )[0]
        else:
            # A hidden symbol is unreachable from the executable, and a copy
            # relocation against a protected symbol is rejected outright, so
            # non-default visibility is exercised from the library side only.
            role = rng.choice(("define", "ignore"))
        dso_value, exe_value, exe_written = rng.sample(range(1, 62), 3)
        symbols.append(
            {
                "index": index,
                "name": f"sym_{index}",
                "kind": kind,
                "visibility": visibility,
                "role": role,
                # Address-taking is modelled from the assembly generator's
                # exact instruction forms, so it stays on the native target;
                # elsewhere the compiler picks the form and the canonical-PLT
                # rule differs per architecture besides.
                "address_taken": (
                    native
                    and kind == "func"
                    and role == "reference"
                    and rng.random() < 0.5
                ),
                "dso_value": dso_value,
                "exe_value": exe_value,
                "exe_written": exe_written,
            }
        )

    bsymbolic = rng.choices(("none", "all", "functions"), weights=(4, 3, 3))[0]
    pie = rng.random() < 0.5 if native else False
    export_dynamic = rng.random() < 0.6
    library_list = generate_list(rng, symbols, for_library=True, linker_mode=mode)
    program_list = generate_list(rng, symbols, for_library=False, linker_mode=mode)
    # The plugin is the host compiler's, so IR cases stay native.
    # LLD has no GCC plugin, so IR cases are GNU mode's.
    lto = native and mode == "gnu" and rng.random() < 0.35
    expected, library_exports, program_exports, copies, canonical = model_case(
        symbols, bsymbolic, pie, export_dynamic, library_list, program_list, lto, arch
    )

    # An LTO case feeds the linkers IR instead of machine code, which is the
    # only way to reach the plugin's resolution path: whether the linker
    # claims a definition as a root decides whether it survives at all, and
    # nothing built from assembly can exercise that.
    if lto or not native:
        # C sources cover both: an IR case on the native target, and every
        # cross case, whose assembly the x86-64 generators cannot write.
        compile_c(
            case, "provider", library_source_c(symbols), pic=True, pie=False,
            arch=arch, lto=lto,
        )
        compile_c(
            case, "main", program_source_c(symbols, pie, arch), pic=False, pie=pie,
            arch=arch, lto=lto,
        )
    else:
        assemble(case, "provider", library_source(symbols))
        assemble(case, "main", program_source(symbols, pie))
    # A clean run only means something if the interesting states occurred, so
    # each case records which ones it reached and the summary aggregates them.
    coverage = {
        "copy_reloc": any(symbol["copy_reloc"] for symbol in symbols),
        "interposed": any(
            symbol["probe_value"] == symbol["exe_value"]
            and symbol["exe_exported"]
            and not symbol["local_binding"]
            for symbol in symbols
        ),
        "interposition_blocked": any(
            symbol["local_binding"]
            and symbol["exe_exported"]
            and symbol["visibility"] != "hidden"
            for symbol in symbols
        ),
        "copy_seen_by_library": any(
            symbol["copy_reloc"] and not symbol["local_binding"] for symbol in symbols
        ),
        "canonical_plt": any(
            symbol["address_taken"] and not pie for symbol in symbols
        ),
        "lto": lto,
        "arch_" + arch: True,
        "mode_" + mode: True,
        # The state both LTO defects hid in: a definition the executable
        # exports while nothing in the link references it. The plugin deletes
        # exactly these unless the linker claims them as roots, and no
        # assembled case can reach the decision at all.
        "lto_unreferenced_export": lto
        and any(
            symbol["role"] == "define" and symbol["exe_exported"]
            for symbol in symbols
        ),
        "library_list": library_list["mode"] != "none",
        "program_list": program_list["mode"] != "none",
        # The state the whole option exists for: symbolic binding is on, and a
        # symbol stays interposable only because the list names it.
        "list_exception": any(
            list_matches(library_list, symbol)
            and symbol["visibility"] == "default"
            and (bsymbolic != "none" or list_is_symbolic(library_list))
            for symbol in symbols
        ),
        "pointer_split": any(
            symbol["address_taken"] and not symbol.get("addresses_equal", True)
            for symbol in symbols
        ),
    }
    manifest = {
        "symbols": symbols,
        "bsymbolic": bsymbolic,
        "arch": arch,
        "mode": mode,
        "lto": lto,
        "library_list": library_list,
        "program_list": program_list,
        "pie": pie,
        "export_dynamic": export_dynamic,
        "expected_exit": expected,
        "coverage": coverage,
        "library_exports": sorted(library_exports),
        "program_exports": sorted(program_exports),
        "copy_relocations": sorted(copies),
        "canonical_plts": sorted(canonical),
    }
    write(case / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return {
        "bsymbolic": bsymbolic,
        "arch": arch,
        "mode": mode,
        "lto": lto,
        "library_list": library_list,
        "program_list": program_list,
        "pie": pie,
        "export_dynamic": export_dynamic,
        "expected": expected,
        "library_exports": library_exports,
        "program_exports": program_exports,
        "copies": copies,
        "canonical": canonical,
    }


def fuzz_case(case, bald, loader, rng, arches, modes):
    plan = generate(case, rng, arches, modes)
    arch, mode = plan["arch"], plan["mode"]
    calibrated = (arch, mode) in CALIBRATED
    for producer in ("ref", "bald"):
        (case / producer).mkdir()
    if mode == "gnu":
        reference = ARCHES[arch]["ld"]
    else:
        reference = direct(case, mode, reference_linker(TARGETS[arch], mode), "reference")
    candidate_linker = direct(case, mode, str(bald), "bald")

    link_library(
        reference,
        f"ref/{SONAME}",
        case,
        plan["bsymbolic"],
        plan["library_list"],
        plan["lto"],
        "ref",
    )
    ref_exports, _ = dynamic_symbols(case / "ref" / SONAME, case, arch)
    if calibrated and ref_exports != plan["library_exports"]:
        raise HarnessError(
            f"GNU library exports {sorted(ref_exports)}, "
            f"model {sorted(plan['library_exports'])}"
        )
    expected_library = plan["library_exports"] if calibrated else ref_exports

    link_library(
        candidate_linker,
        f"bald/{SONAME}",
        case,
        plan["bsymbolic"],
        plan["library_list"],
        plan["lto"],
        "bald",
        candidate=True,
        bald_linker=True,
    )
    bald_exports, _ = dynamic_symbols(case / "bald" / SONAME, case, arch, candidate=True)
    if bald_exports != expected_library:
        raise Finding(
            f"library exports {sorted(bald_exports)}, "
            f"{'model' if calibrated else mode} {sorted(expected_library)}"
        )

    expected = None
    if calibrated:
        expected = {"exports": plan["program_exports"], "copies": plan["copies"],
                    "canonical": plan["canonical"], "exit": plan["expected"]}
    combinations = (
        ("ref-ref", "ref", reference, False, False),
        ("ref-bald", "ref", candidate_linker, True, True),
        ("bald-ref", "bald", reference, True, False),
        ("bald-bald", "bald", candidate_linker, True, True),
    )
    for output, library_dir, linker, candidate, bald_linker in combinations:
        link_program(
            linker,
            output,
            f"{library_dir}/{SONAME}",
            case,
            loader,
            plan["pie"],
            plan["export_dynamic"],
            plan["program_list"],
            plan["lto"],
            "bald" if bald_linker else "ref",
            arch,
            candidate=candidate,
            bald_linker=bald_linker,
        )
        exports, canonical = dynamic_symbols(case / output, case, arch, candidate=candidate)
        copies = copy_relocations(case / output, case, arch, candidate=candidate)
        if expected is None:
            # The reference's own program is the oracle for the other three.
            expected = {"exports": exports, "copies": copies, "canonical": canonical,
                        "exit": execute(output, library_dir, case, None, arch)}
            continue
        error = Finding if candidate else HarnessError
        what = "model" if calibrated else mode
        if exports != expected["exports"]:
            raise error(
                f"{output} exports {sorted(exports)}, {what} {sorted(expected['exports'])}")
        if copies != expected["copies"]:
            raise error(
                f"{output} copy relocations {sorted(copies)}, "
                f"{what} {sorted(expected['copies'])}")
        if canonical != expected["canonical"]:
            raise error(
                f"{output} canonical PLTs {sorted(canonical)}, "
                f"{what} {sorted(expected['canonical'])}")
        execute(output, library_dir, case, expected["exit"], arch, candidate=candidate)


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    budget, seed, bald = parse_args([sys.argv[0], *argv])
    if not semantic_tools_available("semantic dynamic", bald, ("cc", "ld", "readelf")):
        return 0
    loader = next((path for path in LOADERS if os.path.exists(path)), None)
    if loader is None:
        print("skipping semantic dynamic fuzzing: no x86-64 dynamic loader")
        return 0

    arches = [name for name in available_arches(ARCHES)
              if name in {target.name for target in targets}]
    pie_cases = 0
    covered = {}

    def fuzz_one(case, case_rng):
        nonlocal pie_cases
        fuzz_case(case, bald, loader, case_rng, arches, modes)
        pie_cases += int(add_coverage(covered, case / "manifest.json")["pie"])

    status, cases = run_cases(
        "bald-dynamic-semantic-", budget, seed, fuzz_one, Finding, HarnessError
    )
    if status:
        return status
    print(
        f"{cases} semantic dynamic cases "
        f"({pie_cases} PIE, {cases - pie_cases} non-PIE) — clean [{coverage_summary(covered)}]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
