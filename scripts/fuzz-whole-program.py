#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz whole programs: many features, many link shapes.

The other semantic fuzzers each isolate one feature and model it exactly.
This one models nothing. It generates a random C++ program of several
translation units that uses, all at once, what a linker has to get right
between objects:

  - globals across units: initialised, zero, read-only, weak definitions
    with strong ones elsewhere, and tentative (COMMON) definitions;
  - a call graph through direct calls and function-pointer tables;
  - thread-local variables;
  - inline functions and templates shared by every unit (COMDAT groups);
  - virtual calls and RTTI across units, and exceptions thrown in one unit
    and caught in another;
  - constructors that run before main, and mergeable string literals;
  - IFUNC symbols, whose resolver picks one of two implementations;
  - code padding sized to cross branch ranges: over 32 MB on POWER, so calls
    need long-branch stubs, and around 1 MB on RISC-V, the edge of `jal`
    relaxation.

Each unit goes, at random, into the executable's objects, a static archive
or a shared library, with dependencies pointing executable -> archive ->
library only, so every partition is a valid program. The build flags are
random too: optimisation, PIC/PIE/static/static-PIE, section splitting with
--gc-sections, -fno-plt, code models, -z now, --as-needed, identical-code
folding and LTO (GNU mode, where GNU ld's plugin is the reference's).

The oracle is the reference linker's program from the same build: Bald must
link what the reference links, and the program must print the same thing
and exit the same way. A build the reference refuses is skipped.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode: Bald as `ld` against GNU ld, or as `ld.lld`
against LLD.

Usage: uv run --script scripts/fuzz-whole-program.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

import json
import sys
from pathlib import Path

from fuzz_support import make_argument_parser, make_runner
from fuzz_support import write_text as write
from fuzz_targets import driver, run_target_cases, split_arguments

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"
MASK = (1 << 32) - 1


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


class Skip(Exception):
    """The reference refused the build: the case says nothing about Bald."""


run = make_runner(Finding, HarnessError, default_timeout=60)

# Padding, in bytes, that moves code across a branch range: POWER's `bl`
# reaches 32 MB, RISC-V's `jal` (what relaxation turns a call into) 1 MB.
PADDING = {
    "ppc64le": (0x2100000, 0x40000),
    "riscv64": (0xFF000, 0x101000, 0x180000),
    "x86_64": (0x10000,),
    "aarch64": (0x10000, 0x100000),
    "loongarch64": (0x10000, 0x100000),
}

# Code models worth mixing in per target, with the PIC they allow.
CODE_MODELS = {
    "x86_64": (("-mcmodel=small", True), ("-mcmodel=medium", True), ("-mcmodel=large", False)),
    "aarch64": (("-mcmodel=small", True), ("-mcmodel=tiny", True), ("-mcmodel=large", False)),
    "riscv64": (("-mcmodel=medlow", True), ("-mcmodel=medany", True)),
    "loongarch64": (("-mcmodel=normal", True), ("-mcmodel=medium", True)),
    "ppc64le": (("-mcmodel=medium", True), ("-mcmodel=large", True)),
}

HEADER = """\
#pragma once
#include <cstdint>
typedef std::uint32_t u32;
static inline u32 mix(u32 h, u32 v) { return (h ^ v) * 16777619u + (v >> 3); }
// Shared by every unit: COMDAT groups, one copy survives.
inline u32 shared_counter = 0;
__attribute__((noinline)) inline u32 shared_inline(u32 x) { return mix(x, 0x9e3779b9u); }
template <int N> __attribute__((noinline)) u32 shared_template(u32 x) { return x * N + N; }
struct Base {
  virtual ~Base() {}
  virtual u32 value(u32 x) const = 0;
};
struct Thrown { u32 code; };
"""


def generate(case, rng, target, mode):
    """Write the units and main; return the build plan."""
    count = rng.randint(3, 8)
    # Units in dependency order: a unit calls only units after it, so the
    # graph is acyclic and a unit's place (exe < archive < library) can only
    # grow along an edge.
    places = sorted(rng.choice(("exe", "exe", "archive", "library")) for _ in range(count))
    order = {"exe": 0, "archive": 1, "library": 2}
    units = []
    for index in range(count):
        callees = [other for other in range(index + 1, count)
                   if order[places[other]] >= order[places[index]] and rng.random() < 0.4]
        units.append({
            "index": index,
            "place": places[index],
            "callees": callees,
            "functions": rng.randint(1, 4),
            "init": rng.randint(1, 1 << 20),
            "zero_size": rng.choice((1, 4, 64, 4096)),
            "rodata": [rng.randint(0, MASK) for _ in range(rng.randint(1, 6))],
            "weak_default": rng.random() < 0.4,
            "tls": rng.random() < 0.6,
            "virtual": rng.random() < 0.5,
            "throws": rng.random() < 0.3,
            "ctor": rng.random() < 0.4,
            "common": rng.random() < 0.3,
            "string": rng.choice(("alpha", "beta", "gamma", "shared-literal")),
            "align": rng.choice((4, 8, 16, 64, 256)),
            "ifunc": rng.random() < 0.3,
            "pad": rng.choice(PADDING[target.name]) if rng.random() < 0.2 else 0,
        })
    # A weak definition another unit overrides with a strong one, in the
    # same or a later place (an executable definition overriding a library
    # one is interposition, which both linkers must get right too).
    for unit in units:
        if unit["weak_default"]:
            later = [u for u in units if u["index"] > unit["index"] and not u["weak_default"]]
            unit["overridden_by"] = rng.choice(later)["index"] if later and rng.random() < 0.6 else None
            if unit["overridden_by"] is not None and places[unit["overridden_by"]] == "library" \
                    and unit["place"] != "library":
                # A library cannot override what the executable defines.
                unit["overridden_by"] = None

    write(case / "common.hpp", HEADER)
    for unit in units:
        write(case / f"u{unit['index']}.cpp", unit_source(unit, units))
    write(case / "main.cpp", main_source(units))

    pic_needed = any(unit["place"] == "library" for unit in units)
    link = rng.choice(("pie", "no-pie", "static", "static-pie")) if not pic_needed \
        else rng.choice(("pie", "no-pie"))
    if mode == "lld" and link == "static-pie" and target.name in ("loongarch64",):
        link = "static"
    model, model_pic = rng.choice(CODE_MODELS[target.name])
    if not model_pic and (link in ("pie", "static-pie") or pic_needed):
        model = None
    plan = {
        "arch": target.name,
        "mode": mode,
        "units": units,
        "optimisation": rng.choice(("-O0", "-O1", "-O2", "-O3", "-Os")),
        "link": link,
        "sections": rng.random() < 0.5,
        "gc": rng.random() < 0.5,
        "no_plt": target.name in ("x86_64", "aarch64") and rng.random() < 0.3,
        "model": model,
        "now": rng.random() < 0.5,
        "as_needed": rng.random() < 0.3,
        "icf": mode == "lld" and rng.random() < 0.3,
        # The GNU plugin is the host compiler's; LLD has none for GCC IR.
        "lto": mode == "gnu" and target.name == "x86_64" and rng.random() < 0.25,
        "debug": rng.random() < 0.3,
    }
    plan["coverage"] = {
        f"arch_{target.name}": True,
        f"mode_{mode}": True,
        f"link_{link}": True,
        "archive": "archive" in places,
        "library": "library" in places,
        "gc": plan["gc"] and plan["sections"],
        "lto": plan["lto"],
        "icf": plan["icf"],
        "code_model": model is not None,
        "ifunc": any(unit["ifunc"] for unit in units),
        "padding": any(unit["pad"] for unit in units),
    }
    write(case / "manifest.json", json.dumps(plan, indent=2) + "\n")
    return plan


def unit_source(unit, units):
    i = unit["index"]
    lines = ['#include "common.hpp"', "#include <cstring>"]
    for callee in unit["callees"]:
        lines.append(f'extern "C" u32 u{callee}_f0(u32);')
    for other in units:
        if other.get("overridden_by") == i:
            # The strong definition that beats another unit's weak one.
            lines.append(f'extern "C" u32 u{other["index"]}_weak(u32 x) '
                         f'{{ return x * 7u + {i}u; }}')
    lines.append(f'extern "C" u32 u{i}_data = {unit["init"]}u;')
    # Braced: `extern "C" T x;` alone only declares.
    lines.append(f'extern "C" {{ u32 u{i}_zero[{unit["zero_size"]}] '
                 f'__attribute__((aligned({unit["align"]}))); }}')
    lines.append(f'extern "C" const u32 u{i}_rodata[] = '
                 f'{{{", ".join(f"{v}u" for v in unit["rodata"])}}};')
    if unit["common"]:
        # A tentative definition in C++ needs the attribute spelled out.
        lines.append(f'extern "C" {{ __attribute__((common)) u32 u{i}_common; }}')
    if unit["tls"]:
        lines.append(f'extern "C" thread_local u32 u{i}_tls = {unit["init"] % 997}u;')
    if unit["weak_default"]:
        lines.append(f'extern "C" __attribute__((weak)) u32 u{i}_weak(u32 x) {{ return x + {i}u; }}')
    if unit["virtual"]:
        lines.append(f"struct Impl{i} final : Base {{")
        lines.append(f"  u32 value(u32 x) const override {{ return shared_template<{i + 2}>(x); }}")
        lines.append("};")
        lines.append(f'extern "C" Base *u{i}_make() {{ static Impl{i} impl; return &impl; }}')
    if unit["ifunc"]:
        lines.append(f'extern "C" u32 u{i}_impl_a(u32 x) {{ return x ^ {i + 101}u; }}')
        lines.append(f'extern "C" u32 u{i}_impl_b(u32 x) {{ return x + {i + 202}u; }}')
        # The resolver runs before relocation is complete: it may only
        # return addresses, and picks the same one every time.
        lines.append(f'extern "C" void *u{i}_resolve() {{ return (void *)'
                     f'({unit["init"] & 1} ? u{i}_impl_a : u{i}_impl_b); }}')
        lines.append(f'extern "C" u32 u{i}_ifunc(u32) __attribute__((ifunc("u{i}_resolve")));')
    if unit["pad"]:
        # Retained, so --gc-sections cannot take the distance away.
        lines.append(f'__asm__(".pushsection .text.u{i}_pad,\\"axR\\",@progbits\\n'
                     f'.p2align 4\\n.skip {unit["pad"]}\\n.popsection\\n");')
    if unit["ctor"]:
        lines.append(f"__attribute__((constructor)) static void u{i}_ctor() "
                     f"{{ u{i}_data = mix(u{i}_data, {i + 11}u); }}")
    for k in range(unit["functions"]):
        body = [f"  u32 h = mix(x, {i * 31 + k}u);",
                f"  h = mix(h, u{i}_data + u{i}_rodata[h % {len(unit['rodata'])}]);",
                f"  h = mix(h, u{i}_zero[h % {unit['zero_size']}]);",
                f'  h = mix(h, (u32)std::strlen("{unit["string"]}"));',
                "  h = mix(h, shared_inline(h));"]
        if unit["tls"]:
            body.append(f"  u{i}_tls += 1; h = mix(h, u{i}_tls);")
        if unit["common"]:
            body.append(f"  u{i}_common += h & 3; h = mix(h, u{i}_common);")
        if k == 0:
            for callee in unit["callees"]:
                body.append(f"  h = mix(h, u{callee}_f0(h));")
            if unit["weak_default"]:
                body.append(f"  h = mix(h, u{i}_weak(h));")
            if unit["ifunc"]:
                body.append(f"  h = mix(h, u{i}_ifunc(h));")
            if unit["throws"]:
                body.append("  if ((h & 7) == 3) throw Thrown{h};")
        if k + 1 < unit["functions"]:
            body.append(f"  h = mix(h, u{i}_f{k + 1}(h));")
        lines.append(f'extern "C" u32 u{i}_f{k + 1}(u32);' if k + 1 < unit["functions"] else "")
        lines.append(f'extern "C" __attribute__((noinline)) u32 u{i}_f{k}(u32 x) {{')
        lines.extend(body)
        lines.append("  return h;")
        lines.append("}")
    lines.append(f'extern "C" u32 (*const u{i}_table[])(u32) = '
                 f'{{{", ".join(f"u{i}_f{k}" for k in range(unit["functions"]))}}};')
    return "\n".join(line for line in lines if line) + "\n"


def main_source(units):
    lines = ['#include "common.hpp"', "#include <cstdio>", "#include <cstring>",
             "#include <typeinfo>"]
    for unit in units:
        i = unit["index"]
        lines.append(f'extern "C" u32 u{i}_f0(u32);')
        lines.append(f'extern "C" u32 (*const u{i}_table[])(u32);')
        lines.append(f'extern "C" u32 u{i}_data;')
        if unit["virtual"]:
            lines.append(f'extern "C" Base *u{i}_make();')
    lines.append("int main() {")
    lines.append("  u32 h = 2166136261u;")
    for unit in units:
        i = unit["index"]
        lines.append("  try {")
        lines.append(f"    h = mix(h, u{i}_f0(h));")
        lines.append(f"    h = mix(h, u{i}_table[h % {unit['functions']}](h));")
        lines.append("  } catch (const Thrown &t) {")
        lines.append(f"    h = mix(h, t.code + {i}u);")
        lines.append("  }")
        lines.append(f"  h = mix(h, u{i}_data);")
        if unit["virtual"]:
            lines.append(f"  {{ Base *b = u{i}_make(); h = mix(h, b->value(h));")
            lines.append("    h = mix(h, (u32)std::strlen(typeid(*b).name())); }")
    lines.append("  h = mix(h, shared_template<5>(h));")
    lines.append('  std::printf("%08x\\n", h);')
    lines.append("  return (int)(h & 63);")
    lines.append("}")
    return "\n".join(lines) + "\n"


def build(case, target, plan, linker, name, *, candidate):
    """Compile once per case (shared by both linkers), then link with ``linker``."""
    flags = [plan["optimisation"], "-std=c++17", *target.cflags]
    if plan["sections"]:
        flags += ["-ffunction-sections", "-fdata-sections"]
    if plan["no_plt"]:
        flags.append("-fno-plt")
    if plan["model"]:
        flags.append(plan["model"])
    if plan["lto"]:
        flags.append("-flto")
    if plan["debug"]:
        flags.append("-g")
    exe_pic = {"pie": "-fPIE", "static-pie": "-fPIE", "no-pie": "-fno-pie",
               "static": "-fno-pie"}[plan["link"]]
    objects = case / "objects"
    if not objects.exists():
        objects.mkdir()
        for unit in plan["units"]:
            pic = "-fPIC" if unit["place"] == "library" else exe_pic
            result = run([target.cxx, *flags, pic, "-c", "-o", objects / f"u{unit['index']}.o",
                          f"u{unit['index']}.cpp"], cwd=case)
            if result.returncode:
                raise HarnessError("compiling: " + result.stderr.decode("utf-8", "replace")[-800:])
        result = run([target.cxx, *flags, exe_pic, "-c", "-o", objects / "main.o", "main.cpp"],
                     cwd=case)
        if result.returncode:
            raise HarnessError("compiling main: " + result.stderr.decode("utf-8", "replace")[-800:])

    out = case / name
    out.mkdir()
    linking = driver(case, target, plan["mode"], linker, name)
    link_flags = [plan["optimisation"]] + (["-flto"] if plan["lto"] else [])
    wl = []
    if plan["gc"] and plan["sections"]:
        wl.append("--gc-sections")
    if plan["now"]:
        wl += ["-z", "now"]
    if plan["icf"]:
        wl.append("--icf=all")
    if candidate:
        wl.append("--no-fork")
    library = [u for u in plan["units"] if u["place"] == "library"]
    archive = [u for u in plan["units"] if u["place"] == "archive"]
    inputs = ["objects/main.o"] + [f"objects/u{u['index']}.o" for u in plan["units"]
                                   if u["place"] == "exe"]
    if archive:
        members = [f"objects/u{u['index']}.o" for u in archive]
        result = run([target.ar, "rcs", f"{name}/libarchive.a", *members], cwd=case)
        if result.returncode:
            raise HarnessError("ar failed")
        inputs.append(f"{name}/libarchive.a")
    if library:
        result = run([target.cxx, *linking, *link_flags, "-shared", "-o", f"{name}/libunits.so",
                      *[f"objects/u{u['index']}.o" for u in library],
                      *[f"-Wl,{w}" for w in wl if w != "--icf=all"]],
                     cwd=case, candidate=candidate)
        check_link(result, f"{name} library", candidate)
        inputs += ([("-Wl,--as-needed")] if plan["as_needed"] else []) + \
            [f"{name}/libunits.so", "-Wl,-rpath,$ORIGIN"]
    mode_flag = {"pie": ["-pie"], "no-pie": ["-no-pie"], "static": ["-static"],
                 "static-pie": ["-static-pie"]}[plan["link"]]
    result = run([target.cxx, *linking, *link_flags, *mode_flag, "-o", f"{name}/program",
                  *inputs, *[f"-Wl,{w}" for w in wl]], cwd=case, candidate=candidate)
    check_link(result, f"{name} program", candidate)


def check_link(result, what, candidate):
    if result.returncode == 0:
        return
    stderr = result.stderr.decode("utf-8", "replace")[-1500:]
    if not candidate:
        raise Skip(f"{what}: {stderr.strip().splitlines()[-1] if stderr.strip() else ''}")
    raise Finding(f"{what} failed where the reference linked it:\n{stderr}")


def execute(case, target, name, *, candidate):
    result = run([*target.run, case / name / "program"], cwd=case / name, candidate=candidate)
    return result.returncode, result.stdout.decode("utf-8", "replace")


def fuzz_case(case, bald, rng, target, mode):
    plan = generate(case, rng, target, mode)
    try:
        build(case, target, plan, None, "reference", candidate=False)
    except Skip as skip:
        # Counted, so the summary shows how much the reference turns away.
        plan["coverage"] = {"skipped": True, f"arch_{target.name}": True}
        plan["skip_reason"] = str(skip)
        write(case / "manifest.json", json.dumps(plan, indent=2) + "\n")
        return
    expected = execute(case, target, "reference", candidate=False)
    if expected[0] < 0:
        raise HarnessError(f"the reference's program died of signal {-expected[0]}")
    build(case, target, plan, str(bald), "bald", candidate=True)
    observed = execute(case, target, "bald", candidate=True)
    if observed != expected:
        raise Finding(f"program output {observed!r}, reference {expected!r}")


parse_args = make_argument_parser(DEFAULT_BALD, __doc__)


def main():
    own, targets = split_arguments(sys.argv)
    budget, seed, bald = parse_args(own)
    return run_target_cases(
        "whole-program", "bald-whole-program-", budget, seed, bald, targets,
        fuzz_case, Finding, HarnessError, tools=("g++", "ar"),
    )


if __name__ == "__main__":
    sys.exit(main())
