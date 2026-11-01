#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantic fuzzer for multi-stage ELF relocatable links.

Every generated case is valid source, not damaged bytes.  Bald and GNU ld
each combine the same objects into a ``-r`` partial object; both partials are
then final-linked by both linkers.  All four executables must satisfy an
independently calculated runtime oracle.  Crossing the producer and consumer
prevents matching bugs in one linker from making its own output look healthy.

The corpus varies compiler, optimization, PIC and debug policy while keeping
COMDAT functions/data, C++ exceptions and unwind tables, COMMON, TLS,
weak/strong resolution, merge strings, function/data sections, and transitive
archive extraction live in every case. Strong and weak undefined declarations
also carry hidden/protected/internal visibility across the partial link, so the
final consumer can enforce local-zero binding and propagated export metadata.

Each case picks an architecture (x86-64, or AArch64, RISC-V, LoongArch and
POWER under QEMU) and a mode. The reference is GNU ld when Bald runs as
`ld`, and LLD when it runs as `ld.lld`; either way the reference's own
partial sets the structural bar Bald's must meet.

Usage: uv run --script scripts/fuzz-relocatable.py [seconds] [seed] [--bald PATH]
           [--arch x86_64,aarch64,...] [--mode gnu,lld]
"""

from __future__ import annotations

import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from fuzz_support import write_text as write
from fuzz_targets import TARGETS, Target, add_target_arguments, driver

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


# The case's target: every tool and run below is this one's.
TARGET: Target = TARGETS["x86_64"]


class FuzzFailure(RuntimeError):
    pass


class HarnessFailure(RuntimeError):
    pass


def run_checked(
    command: list[str],
    cwd: Path,
    what: str,
    *,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    # The corpus never reuses an output, so a full-link cache can only add
    # asynchronous state and obscure which generated case caused a failure.
    environment["BALD_CACHE"] = "0"
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise FuzzFailure(f"{what} hung: {' '.join(command)}") from error
    if result.returncode != 0:
        raise FuzzFailure(
            f"{what} failed ({result.returncode}): {' '.join(command)}\n"
            f"{result.stderr[-2000:]}"
        )
    return result


def compile_source(
    directory: Path,
    compiler: str,
    name: str,
    body: str,
    flags: list[str],
) -> Path:
    source = directory / name
    obj = directory / f"{name}.o"
    write(source, body)
    try:
        run_checked(
            [compiler, "-c", *flags, str(source), "-o", str(obj)],
            directory,
            f"compile {name}",
        )
    except FuzzFailure as error:
        raise HarnessFailure(str(error)) from error
    return obj


def make_archive(directory: Path, members: list[Path]) -> Path:
    archive = directory / "libpartial.a"
    try:
        run_checked(
            [TARGET.ar, "rcs", str(archive), *(str(member) for member in members)],
            directory,
            "build archive",
        )
    except FuzzFailure as error:
        raise HarnessFailure(str(error)) from error
    return archive


def make_partial(
    directory: Path,
    name: str,
    inputs: list[Path],
    picker: list[str],
) -> Path:
    partial = directory / f"partial.{name}.o"
    run_checked(
        [TARGET.cxx, "-r", "-o", str(partial), *(str(path) for path in inputs), *picker],
        directory,
        f"{name} relocatable link",
    )
    header = run_checked(
        [TARGET.tool("readelf"), "-hW", str(partial)], directory, f"inspect {name} ELF header"
    ).stdout
    if "REL (Relocatable file)" not in header:
        raise FuzzFailure(f"{name} -r output is not ET_REL")
    run_checked(
        [TARGET.tool("readelf"), "-SWrgs", str(partial)],
        directory,
        f"inspect {name} relocatable metadata",
    )
    return partial


def final_link(
    directory: Path,
    partial_name: str,
    partial: Path,
    final_name: str,
    picker: list[str],
    main_obj: Path,
    expected_stdout: str,
) -> None:
    executable = directory / f"final.{partial_name}.{final_name}"
    run_checked(
        [
            TARGET.cxx,
            "-no-pie",
            "-o",
            str(executable),
            str(main_obj),
            str(partial),
            *picker,
        ],
        directory,
        f"{partial_name} partial -> {final_name} final link",
    )
    result = run_checked(
        [*TARGET.run, str(executable)],
        directory,
        f"run {partial_name} partial -> {final_name} final",
    )
    if result.stdout != expected_stdout:
        raise FuzzFailure(
            f"{partial_name} partial -> {final_name} final produced "
            f"{result.stdout!r}, expected {expected_stdout!r}"
        )


def partial_symbols(directory: Path, name: str, partial: Path) -> dict[str, tuple[str, ...]]:
    """Named symbols of a partial object, as name -> (type, bind, visibility).

    Section symbols are excluded: they are an implementation detail of how a
    linker addresses its own output, and the two linkers legitimately emit
    different sets. Everything else a partial carries is information the final
    link cannot reconstruct, so the two producers must agree.
    """
    listing = run_checked(
        [TARGET.tool("readelf"), "-sW", str(partial)], directory, f"symbols of {name} partial"
    ).stdout
    symbols: dict[str, tuple[str, ...]] = {}
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(":"):
            continue
        # Anchor from the right. A binding readelf cannot name prints as
        # "<OS specific>: 10" and occupies three columns, which silently
        # shifted a left-anchored parse onto the wrong fields and reported a
        # perfectly present symbol as missing.
        kind, symbol = fields[3], fields[-1]
        visibility, bind = fields[-3], " ".join(fields[4:-3])
        # readelf names binding 10 UNIQUE only when EI_OSABI says GNU; LLD's
        # -r output keeps SYSV there, Bald's says GNU. It is the same binding.
        bind = "UNIQUE" if bind == "<OS specific>: 10" else bind
        if kind == "SECTION" or not symbol:
            continue
        symbols[symbol] = (kind, bind, visibility)
    return symbols


SECTION_LINE = re.compile(
    r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+"
    r"([0-9a-f]+)\s+(\S*)\s+\d+\s+\d+\s+(\d+)"
)


def partial_sections(directory: Path, name: str, partial: Path) -> dict[str, tuple[str, ...]]:
    """Section shape of a partial: name -> (type, entsize, flags, alignment).

    Sizes are deliberately not compared. Two linkers may pad or order content
    differently and still preserve everything the next link needs; what must
    match is how each section is DESCRIBED, because that is what the next link
    reads.
    """
    listing = run_checked(
        [TARGET.tool("readelf"), "-SW", str(partial)], directory,
        f"sections of {name} partial"
    ).stdout
    shape: dict[str, tuple[str, ...]] = {}
    for line in listing.splitlines():
        matched = SECTION_LINE.match(line)
        if matched and matched.group(1).startswith("."):
            section, kind, entsize, flags, align = matched.groups()
            shape[section] = (kind, entsize, flags, align)
    return shape


def partial_relocations(directory: Path, name: str, partial: Path) -> dict[str, dict[str, int]]:
    """Per-section relocation type histograms."""
    listing = run_checked(
        [TARGET.tool("readelf"), "-rW", str(partial)], directory,
        f"relocations of {name} partial"
    ).stdout
    histogram: dict[str, dict[str, int]] = {}
    section = None
    for line in listing.splitlines():
        header = re.match(r"Relocation section '(\S+)'", line)
        if header:
            section = header.group(1)
            histogram.setdefault(section, {})
            continue
        fields = line.split()
        # GNU preserves inert padding records that other partial writers omit.
        if section and len(fields) > 2 and fields[2].startswith("R_") and not fields[2].endswith("_NONE"):
            histogram[section][fields[2]] = histogram[section].get(fields[2], 0) + 1
    return histogram


def surviving_dead(
    directory: Path,
    partial_name: str,
    partial: Path,
    picker: list[str],
    main_obj: Path,
    dead_names: list[str],
) -> set[str]:
    """Which never-referenced functions survive --gc-sections in a final link.

    The consumer is the same linker for every producer, so a difference in
    this set is a difference in what the PARTIAL preserved — the collectable
    unit is the input section, and a partial that merged them away leaves the
    final link nothing to collect.
    """
    executable = directory / f"gc.{partial_name}"
    run_checked(
        [
            TARGET.cxx,
            "-no-pie",
            "-Wl,--gc-sections",
            "-o",
            str(executable),
            str(main_obj),
            str(partial),
            *picker,
        ],
        directory,
        f"{partial_name} partial -> gc final link",
    )
    result = run_checked([*TARGET.run, str(executable)], directory,
                         f"run {partial_name} gc final")
    if result.returncode != 0:
        raise FuzzFailure(f"{partial_name} partial -> gc final exited {result.returncode}")
    symbols = run_checked(
        [TARGET.tool("nm"), str(executable)], directory, f"symbols of {partial_name} gc final"
    ).stdout
    present = {line.split()[-1] for line in symbols.splitlines() if line.split()}
    return {name for name in dead_names if name in present}


VISIBILITY_X86_64 = """\
.text
.globl visibility_probe
.type visibility_probe,@function
visibility_probe:
  mov visibility_hidden(%rip),%eax
  add visibility_protected(%rip),%eax
  add visibility_internal(%rip),%eax
  add visibility_weak_decl_defined(%rip),%eax
  mov visibility_weak_hidden@GOTPCREL(%rip),%rdx
  test %rdx,%rdx
  setne %dl
  movzbl %dl,%edx
  add %edx,%eax
  mov visibility_weak_protected@GOTPCREL(%rip),%rdx
  test %rdx,%rdx
  setne %dl
  movzbl %dl,%edx
  add %edx,%eax
  ret
.size visibility_probe,.-visibility_probe
.globl visibility_hidden
.hidden visibility_hidden
.type visibility_hidden,@object
.globl visibility_protected
.protected visibility_protected
.type visibility_protected,@object
.globl visibility_internal
.internal visibility_internal
.type visibility_internal,@object
.weak visibility_weak_hidden
.hidden visibility_weak_hidden
.type visibility_weak_hidden,@object
.weak visibility_weak_protected
.protected visibility_weak_protected
.type visibility_weak_protected,@object
.weak visibility_weak_decl_defined
.hidden visibility_weak_decl_defined
.type visibility_weak_decl_defined,@object
.section .note.GNU-stack,"",@progbits
"""

# The same probe in C for the other targets: GCC writes the visibility of an
# undefined declaration it references, just as the assembly spells it out.
VISIBILITY_C = """\
extern int visibility_hidden __attribute__((visibility("hidden")));
extern int visibility_protected __attribute__((visibility("protected")));
extern int visibility_internal __attribute__((visibility("internal")));
extern int visibility_weak_decl_defined __attribute__((weak, visibility("hidden")));
extern int visibility_weak_hidden __attribute__((weak, visibility("hidden")));
extern int visibility_weak_protected __attribute__((weak, visibility("protected")));
int visibility_probe(void) {
  return visibility_hidden + visibility_protected + visibility_internal
       + visibility_weak_decl_defined + (&visibility_weak_hidden != 0)
       + (&visibility_weak_protected != 0);
}
"""


def generate_case(
    directory: Path,
    case_seed: int,
    bald: Path,
    have_clang: bool,
    targets: list[Target],
    modes: list[str],
) -> int:
    global TARGET  # one case at a time, all on one target
    rng = random.Random(case_seed)
    TARGET, mode = rng.choice(targets), rng.choice(modes)
    # The cross toolchains are GCC's; clang cases stay native.
    use_clang = have_clang and TARGET.name == "x86_64" and rng.random() < 0.5
    cc, cxx = ("clang", "clang++") if use_clang else (TARGET.cc, TARGET.cxx)
    optimization = rng.choice(("-O0", "-O1", "-O2"))
    pic = rng.choice(("-fPIC", "-fno-pic"))
    debug = rng.random() < 0.75
    common_flags = [optimization, pic, "-ffunction-sections", "-fdata-sections",
                    *([] if use_clang else TARGET.cflags)]
    if debug:
        common_flags.append("-g")
    cxx_flags = ["-std=c++17", *common_flags]

    unit_count = rng.randint(2, 7)
    inline_mul = rng.randint(2, 13)
    inline_add = rng.randint(1, 31)
    inline_data = rng.randint(3, 29)
    template_add = rng.randint(1, 23)
    common_value = rng.randint(2, 31)
    tls_value = rng.randint(2, 31)
    weak_value = rng.randint(7, 47)
    have_strong = rng.random() < 0.65
    selected_value = rng.randint(53, 97) if have_strong else weak_value
    throw_trigger = rng.randint(3, 17)
    throw_bonus = rng.randint(19, 71)
    archive_mul = rng.randint(2, 11)
    archive_add = rng.randint(3, 37)

    write(
        directory / "partial.hpp",
        "#pragma once\n"
        f"inline int shared_data = {inline_data};\n"
        "__attribute__((noinline)) inline int shared_inline(int x) noexcept {\n"
        f"  return x * {inline_mul} + {inline_add} + shared_data;\n"
        "}\n"
        "template<int N> __attribute__((noinline)) int shared_template(int x) {\n"
        f"  return x * N + {template_add};\n"
        "}\n",
    )

    objects: list[Path] = []
    dead_names: list[str] = []
    expected = common_value + tls_value
    unit_declarations: list[str] = []
    for index in range(unit_count):
        argument = index + 2
        specialization = rng.randint(2, 9)
        literal = "".join(rng.choice("abcdefghijklmnpqrstuvwxyz") for _ in range(8))
        expected += (
            argument * inline_mul
            + inline_add
            + inline_data
            + argument * specialization
            + template_add
            + common_value
            + tls_value
            + selected_value
            + ord(literal[0])
        )
        unit_declarations.append(f'extern "C" int partial_unit_{index}(int);')
        dead_names.extend(f"dead_{index}_{k}" for k in range(2))
        objects.append(
            compile_source(
                directory,
                cxx,
                f"unit-{index}.cpp",
                '#include "partial.hpp"\n'
                'extern "C" int common_value;\n'
                'extern "C" __thread int tls_value;\n'
                'extern "C" int selected_value(void);\n'
                f'extern "C" __attribute__((noinline)) const char *unit_message_{index}(void) {{\n'
                f'  return "{literal}";\n'
                "}\n"
                f'extern "C" int partial_unit_{index}(int x) {{\n'
                f"  return shared_inline(x) + shared_template<{specialization}>(x)\n"
                "       + common_value + tls_value + selected_value()\n"
                f"       + (unsigned char)unit_message_{index}()[0];\n"
                "}\n"
                # Nothing references these. With -ffunction-sections each one
                # is its own section, so --gc-sections in the FINAL link must
                # collect it — unless the partial link fused the sections and
                # spent the granularity, which is invisible in any output the
                # program produces.
                f'extern "C" __attribute__((noinline)) int dead_{index}_0(int x) {{\n'
                f"  return x * {specialization} + 11;\n"
                "}\n"
                f'extern "C" __attribute__((noinline)) int dead_{index}_1(int x) {{\n'
                f"  return x + {specialization} * 13;\n"
                "}\n",
                cxx_flags,
            )
        )

    objects.append(
        compile_source(
            directory,
            cc,
            "common-one.c",
            "int common_value;\n"
            f"__thread int tls_value = {tls_value};\n"
            "void set_common_value(int x) { common_value = x; }\n",
            [*common_flags, "-fcommon"],
        )
    )
    objects.append(
        compile_source(
            directory,
            cc,
            "common-two.c",
            "int common_value;\n"
            "int read_common_value(void) { return common_value; }\n"
            "extern __thread int tls_value;\n"
            "int read_tls_value(void) { return tls_value; }\n",
            [*common_flags, "-fcommon"],
        )
    )
    objects.append(
        compile_source(
            directory,
            cc,
            "weak.c",
            "__attribute__((weak)) int selected_value(void) "
            f"{{ return {weak_value}; }}\n",
            common_flags,
        )
    )
    if have_strong:
        objects.append(
            compile_source(
                directory,
                cc,
                "strong.c",
                f"int selected_value(void) {{ return {selected_value}; }}\n",
                common_flags,
            )
        )

    # Visibility is declaration metadata, not merely a property of the
    # winning definition. Strong non-default declarations propagate to the
    # later definitions; weak non-default undefined references stay local and
    # resolve to zero. Both facts must survive either producer's -r output.
    visibility_source = VISIBILITY_C
    visibility_name = "visibility-declarations.c"
    if TARGET.name == "x86_64":
        visibility_name = "visibility-declarations.s"
        visibility_source = VISIBILITY_X86_64
    objects.append(
        compile_source(
            directory,
            cc,
            visibility_name,
            visibility_source,
            
            common_flags,
        )
    )
    objects.append(
        compile_source(
            directory,
            cc,
            "visibility-definitions.s",
            """\
.data
.globl visibility_hidden
.type visibility_hidden,@object
.size visibility_hidden,4
visibility_hidden:
  .long 1
.globl visibility_protected
.type visibility_protected,@object
.size visibility_protected,4
visibility_protected:
  .long 2
.globl visibility_internal
.type visibility_internal,@object
.size visibility_internal,4
visibility_internal:
  .long 3
.globl visibility_weak_decl_defined
.type visibility_weak_decl_defined,@object
.size visibility_weak_decl_defined,4
visibility_weak_decl_defined:
  .long 4
.section .note.GNU-stack,"",@progbits
""",
            common_flags,
        )
    )
    expected += 10

    objects.append(
        compile_source(
            directory,
            cxx,
            "thrower.cpp",
            f'extern "C" int maybe_throw(int x) {{\n'
            f"  if (x == {throw_trigger}) throw x + {throw_bonus};\n"
            "  return x - 1;\n"
            "}\n",
            cxx_flags,
        )
    )

    archive_user = compile_source(
        directory,
        cc,
        "archive-user.c",
        "int archive_entry(int);\n"
        "int archived_value(int x) { return archive_entry(x); }\n",
        common_flags,
    )
    objects.append(archive_user)
    archive_helper = compile_source(
        directory,
        cc,
        "archive-helper.c",
        f"int archive_helper(int x) {{ return x * {archive_mul} + {archive_add}; }}\n",
        common_flags,
    )
    archive_entry = compile_source(
        directory,
        cc,
        "archive-entry.c",
        "int archive_helper(int);\n"
        "int archive_entry(int x) { return archive_helper(x) + 5; }\n",
        common_flags,
    )
    archive_unused = compile_source(
        directory,
        cc,
        "archive-unused.c",
        "int archive_unused(void) { return 12345; }\n",
        common_flags,
    )
    archive_members = [archive_helper, archive_entry, archive_unused]
    rng.shuffle(archive_members)
    archive = make_archive(directory, archive_members)
    archive_argument = rng.randint(2, 13)
    expected += archive_argument * archive_mul + archive_add + 5
    expected += throw_trigger + throw_bonus

    unit_calls = "\n".join(
        f"  value += partial_unit_{index}({index + 2});"
        for index in range(unit_count)
    )
    expected_stdout = f"reloc-seed={case_seed:016x} value={expected}\n"
    main_obj = compile_source(
        directory,
        cxx,
        "main.cpp",
        "#include <cstdio>\n"
        + "\n".join(unit_declarations)
        + "\n"
        'extern "C" void set_common_value(int);\n'
        'extern "C" int read_common_value(void);\n'
        'extern "C" int read_tls_value(void);\n'
        'extern "C" int archived_value(int);\n'
        'extern "C" int maybe_throw(int);\n'
        'extern "C" int visibility_probe(void);\n'
        "int main() {\n"
        f"  set_common_value({common_value});\n"
        "  int value = read_common_value() + read_tls_value();\n"
        "  value += visibility_probe();\n"
        + unit_calls
        + "\n"
        f"  value += archived_value({archive_argument});\n"
        f"  try {{ value += maybe_throw({throw_trigger}); }}\n"
        "  catch (int caught) { value += caught; }\n"
        f'  std::printf("reloc-seed={case_seed:016x} value=%d\\n", value);\n'
        f"  return value == {expected} ? 0 : 1;\n"
        "}\n",
        ["-std=c++17", optimization, "-g" if debug else "-g0", *TARGET.cflags],
    )

    rng.shuffle(objects)
    partial_inputs = [*objects, archive]
    # Establish the generated case's validity with the all-reference path
    # first. A failure there is a harness/compiler problem, not a Bald find.
    picker_by_name = {
        # "gnu" is the reference: GNU ld, or LLD in LLD mode.
        "gnu": driver(directory, TARGET, mode, None, "reference"),
        # Keeping Bald in the foreground stops its detached cache writer
        # racing cleanup or failure preservation.
        "bald": [*driver(directory, TARGET, mode, str(bald), "bald"), "-Wl,--no-fork"],
    }
    try:
        partials = {
            "gnu": make_partial(directory, "gnu", partial_inputs, picker_by_name["gnu"]),
        }
        final_link(
            directory,
            "gnu",
            partials["gnu"],
            "gnu",
            picker_by_name["gnu"],
            main_obj,
            expected_stdout,
        )
    except FuzzFailure as error:
        raise HarnessFailure(str(error)) from error

    partials["bald"] = make_partial(
        directory, "bald", partial_inputs, picker_by_name["bald"]
    )
    for partial_name, final_name in (
        ("bald", "gnu"),
        ("gnu", "bald"),
        ("bald", "bald"),
    ):
        final_link(
            directory,
            partial_name,
            partials[partial_name],
            final_name,
            picker_by_name[final_name],
            main_obj,
            expected_stdout,
        )

    # Structural fidelity: how the partial DESCRIBES itself is what the next
    # link reads. Section flags said whether strings may be merged and whether
    # a section belongs to a COMDAT group; relocation histograms say the
    # partial neither invented nor relaxed away a relocation the final link
    # still needs.
    gnu_shape = partial_sections(directory, "gnu", partials["gnu"])
    bald_shape = partial_sections(directory, "bald", partials["bald"])
    # .llvm_addrsig is exempt: GNU ld copies the (empty) address-significance
    # table forward, Bald consumes it, and an empty table carries nothing the
    # next link can act on either way.
    # LLD's -r on POWER leaves its (empty) synthetic .branch_lt behind, which
    # carries nothing for the next link either.
    for shape in (gnu_shape, bald_shape):
        shape.pop(".llvm_addrsig", None)
        shape.pop(".branch_lt", None)
    section_issues = [
        f"{section}: gnu={gnu_shape.get(section)} bald={bald_shape.get(section)}"
        for section in sorted(set(gnu_shape) | set(bald_shape))
        if gnu_shape.get(section) != bald_shape.get(section)
    ]
    if section_issues:
        raise FuzzFailure(
            f"the two partials describe {len(section_issues)} section(s) "
            f"differently: {section_issues[:6]}"
        )

    gnu_relocs = partial_relocations(directory, "gnu", partials["gnu"])
    bald_relocs = partial_relocations(directory, "bald", partials["bald"])
    reloc_issues = [
        f"{section}: gnu={gnu_relocs.get(section)} bald={bald_relocs.get(section)}"
        for section in sorted(set(gnu_relocs) | set(bald_relocs))
        if gnu_relocs.get(section) != bald_relocs.get(section)
    ]
    if reloc_issues:
        raise FuzzFailure(
            f"the two partials disagree on {len(reloc_issues)} relocation "
            f"table(s): {reloc_issues[:4]}"
        )

    # Symbol fidelity: whatever GNU ld's partial carries, Bald's must too.
    # STT_FILE was the one that went missing — it names the source each
    # following local came from, and no later link can put it back.
    gnu_symbols = partial_symbols(directory, "gnu", partials["gnu"])
    bald_symbols = partial_symbols(directory, "bald", partials["bald"])
    dropped = sorted(set(gnu_symbols) - set(bald_symbols))
    if dropped:
        raise FuzzFailure(
            f"Bald's partial dropped {len(dropped)} symbol(s) GNU ld's kept: "
            f"{[(name, gnu_symbols[name]) for name in dropped[:6]]}"
        )
    disagreed = sorted(
        name
        for name in set(gnu_symbols) & set(bald_symbols)
        if gnu_symbols[name] != bald_symbols[name]
    )
    if disagreed:
        raise FuzzFailure(
            "the two partials disagree on symbol attributes: "
            + str(
                [
                    (name, gnu_symbols[name], bald_symbols[name])
                    for name in disagreed[:6]
                ]
            )
        )

    # Granularity: one consumer, two producers. GNU ld's own partial sets the
    # bar for how much of the dead code the final link can still collect, and
    # Bald's must let it collect exactly the same set.
    try:
        gnu_survivors = surviving_dead(
            directory, "gnu", partials["gnu"], picker_by_name["gnu"], main_obj, dead_names
        )
    except FuzzFailure as error:
        raise HarnessFailure(str(error)) from error
    bald_survivors = surviving_dead(
        directory, "bald", partials["bald"], picker_by_name["gnu"], main_obj, dead_names
    )
    if bald_survivors != gnu_survivors:
        extra = sorted(bald_survivors - gnu_survivors)
        missing = sorted(gnu_survivors - bald_survivors)
        raise FuzzFailure(
            "--gc-sections collected a different set through the two partials: "
            f"{len(extra)} uncollectable via Bald's ({extra[:6]}), "
            f"{len(missing)} collected only via Bald's ({missing[:6]})"
        )
    return 6


def host_supported(bald: Path, targets: list[Target]) -> list[Target]:
    """The targets this host can build and run cases for."""
    if not os.access(bald, os.X_OK):
        raise SystemExit(f"build the release binary first ({bald} missing)")
    usable = [target for target in targets
              if all(shutil.which(tool) for tool in
                     (target.cxx, target.tool("readelf"), target.tool("nm")))]
    if not usable:
        print("skipping: relocatable fuzzer needs g++, ar, readelf and nm for a target")
        print("skipping: this is a loud skip, not a pass: no -r cases were fuzzed")
    return usable


def main() -> int:
    targets, modes, argv = add_target_arguments(sys.argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seconds", nargs="?", type=float, default=60.0)
    parser.add_argument("seed", nargs="?", type=int, default=0)
    parser.add_argument("--bald", type=Path, default=DEFAULT_BALD)
    args = parser.parse_args(argv)
    if args.seconds < 0:
        parser.error("seconds must be non-negative")
    targets = host_supported(args.bald, targets)
    if not targets:
        return 0

    root = Path(tempfile.mkdtemp(prefix="bald-relfuzz-"))
    have_clang = shutil.which("clang") is not None and shutil.which("clang++") is not None
    started = time.monotonic()
    cases = 0
    finals = 0
    try:
        while cases == 0 or time.monotonic() - started < args.seconds:
            case_seed = args.seed + cases
            directory = root / f"case-{case_seed}"
            directory.mkdir()
            try:
                finals += generate_case(directory, case_seed, args.bald.resolve(),
                                        have_clang, targets, modes)
            except HarnessFailure as error:
                print(f"[{cases + 1}] HARNESS ERROR seed={case_seed}: {error}")
                print(
                    f"reproduce: {Path(__file__).resolve()} 0 {case_seed} "
                    f"--bald {args.bald.resolve()}"
                )
                print(f"inputs preserved in {directory}")
                return 2
            except FuzzFailure as error:
                print(f"[{cases + 1}] FINDING seed={case_seed}: {error}")
                print(
                    f"reproduce: {Path(__file__).resolve()} 0 {case_seed} "
                    f"--bald {args.bald.resolve()}"
                )
                print(f"inputs preserved in {directory}")
                return 1
            shutil.rmtree(directory)
            cases += 1
    finally:
        if not any(root.glob("case-*")):
            shutil.rmtree(root, ignore_errors=True)

    print(f"{cases} cases, {finals} cross-linked executables, 0 findings — clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
