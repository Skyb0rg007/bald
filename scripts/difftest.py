#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential ELF correctness testing against GNU ld.

Seven deterministic cases first cover symbol/archive resolution, dynamic
imports, versioning, interposition/RELRO, RELR, relocatable round trips, and
C++ exceptions. Each output must satisfy an independent runtime oracle;
dynamic cases also inspect normalized ELF metadata. A randomized multi-TU
sweep follows for breadth.

Each iteration generates a random program shaped to stress linker paths:
COMDAT groups (C++ inline/template functions duplicated across TUs), weak vs
strong definitions, common symbols, archives with partially-referenced
members, function/data sections, gc-sections, and debug info. The program
computes a checksum over every reachable definition and exits with it, so a
misresolved symbol, wrong COMDAT winner, bad archive extraction, or corrupt
copy shows up as an exit-code mismatch (or a crash).

Usage: difftest.py [iterations] [--seed N] [--bald PATH]
"""
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

# bald run as `ld` follows LLD unless asked (`ld.lld` follows it regardless);
# these links are compared with GNU ld, so they ask for its behaviour.
os.environ["BALD_PERSONALITY"] = "gnu"
# Nor do they leave slack for relinks.
os.environ["BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL"] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
REF = "ld"  # GNU ld from binutils
# How the reference side is selected; main() replaces this with a -B staging
# dir when --ref PATH names a specific linker binary (e.g. mold).
REF_PICKER = ["-fuse-ld=bfd"]


def gen_program(rng, d):
    ntu = rng.randint(2, 8)
    nshared = rng.randint(1, 6)  # inline (COMDAT) functions visible everywhere
    nweak = rng.randint(0, 4)
    ncommon = rng.randint(0, 4)

    # Shared header: inline functions become identical COMDAT groups in every
    # TU that uses them; templates add mangled-name stress.
    hdr = ["#pragma once"]
    for i in range(nshared):
        hdr.append(
            f"inline int shared_fn_{i}(int x) {{ return x * {rng.randint(2, 9)} + {rng.randint(0, 99)}; }}"
        )
    hdr.append("template <int N> int tmpl_fn(int x) { return x + N; }")
    with open(f"{d}/common.h", "w") as f:
        f.write("\n".join(hdr) + "\n")

    # Per-TU strong functions, weak definitions (some TUs override), commons.
    tu_files = []
    exprs = []  # expressions main sums up
    for t in range(ntu):
        src = ['#include "common.h"']
        src.append(f'extern "C" int tu{t}_fn(int x) {{ return x + {rng.randint(1, 50)}; }}')
        exprs.append(f"tu{t}_fn({t})")
        if rng.random() < 0.5 and t < nshared:
            exprs.append(f"shared_fn_{t}({t})")
        if rng.random() < 0.4:
            src.append(f"int tv_{t} = tmpl_fn<{t}>({t});")
            src.append(f'extern "C" int get_tv_{t}() {{ return tv_{t}; }}')
            exprs.append(f"get_tv_{t}()")
        if rng.random() < 0.3:
            # TLS: initialized __thread data — GD/LD model in a shared
            # library, IE/LE in the executable; the accessor mutates so a
            # broken TP offset shows in the checksum, not just a crash.
            src.append(f"__thread int tls_{t} = {rng.randint(1, 60)};")
            src.append(f'extern "C" int get_tls_{t}(int a) {{ tls_{t} += a; return tls_{t}; }}')
            exprs.append(f"get_tls_{t}({t})")
        fn = f"{d}/tu{t}.cpp"
        with open(fn, "w") as f:
            f.write("\n".join(src) + "\n")
        tu_files.append(fn)

    # Weak/strong pairs in a separate TU pair: the strong one must win.
    wsrc = ['#include "common.h"']
    ssrc = ['#include "common.h"']
    for w in range(nweak):
        wsrc.append(f'extern "C" __attribute__((weak)) int wk_{w}() {{ return {rng.randint(100, 199)}; }}')
        if rng.random() < 0.5:
            ssrc.append(f'extern "C" int wk_{w}() {{ return {rng.randint(200, 299)}; }}')
        exprs.append(f"wk_{w}()")
    with open(f"{d}/weak.cpp", "w") as f:
        f.write("\n".join(wsrc) + "\n")
    with open(f"{d}/strong.cpp", "w") as f:
        f.write("\n".join(ssrc) + "\n")
    tu_files += [f"{d}/weak.cpp", f"{d}/strong.cpp"]

    # Commons (C tentative definitions) merged across two TUs.
    c1, c2 = ["int dummy_c1;"], ["int dummy_c2;"]
    for c in range(ncommon):
        c1.append(f"int com_{c};")
        c2.append(f"int com_{c};")
    c2.append("void initc(void) { " + " ".join(f"com_{c} = {c + 3};" for c in range(ncommon)) + " }")
    with open(f"{d}/c1.c", "w") as f:
        f.write("\n".join(c1) + "\n")
    with open(f"{d}/c2.c", "w") as f:
        f.write("\n".join(c2) + "\n")
    for c in range(ncommon):
        exprs.append(f"com_{c}")

    # Archive members: half referenced (must be extracted), half not.
    nar = rng.randint(0, 4)
    ar_files = []
    for a in range(nar):
        with open(f"{d}/ar{a}.c", "w") as f:
            f.write(f"int ar_fn_{a}(void) {{ return {rng.randint(1, 40)}; }}\n")
        ar_files.append(f"{d}/ar{a}.c")
        if a % 2 == 0:
            exprs.append(f"ar_fn_{a}()")

    main = ['#include "common.h"']
    main.append('extern "C" void initc(void); extern "C" void _exit(int);')
    for t in range(ntu):
        main.append(f'extern "C" int tu{t}_fn(int);')
        main.append(f'extern "C" int get_tv_{t}();')
        main.append(f'extern "C" int get_tls_{t}(int);')
    for w in range(nweak):
        main.append(f'extern "C" int wk_{w}();')
    for c in range(ncommon):
        main.append(f'extern "C" int com_{c};')
    for a in range(0, nar, 2):
        main.append(f'extern "C" int ar_fn_{a}(void);')
    main.append("int main() { initc(); long s = 0;")
    for e in exprs:
        main.append(f"  s += {e};")
    main.append("  return (int)(s & 0x7f); }")
    with open(f"{d}/main.cpp", "w") as f:
        f.write("\n".join(main) + "\n")

    return tu_files, ar_files


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


class SemanticFailure(RuntimeError):
    pass


def checked(cmd, cwd, what, env=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise SemanticFailure(
            f"{what} failed ({r.returncode}): {' '.join(map(str, cmd))}\n"
            f"{r.stderr[-1200:]}"
        )
    return r


def write_source(d, name, body):
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write(body)
    return path


def compile_source(d, name, body, compiler="gcc", flags=()):
    src = write_source(d, name, body)
    obj = src + ".o"
    checked([compiler, "-c", *flags, "-o", obj, src], d, f"compile {name}")
    return obj


def link_output(d, driver, out, inputs, picker, flags=()):
    checked(
        [driver, *flags, "-o", out, *inputs, *picker],
        d,
        f"link {os.path.basename(out)}",
    )


def expect_run(path, stdout, env=None):
    renv = dict(os.environ)
    if env:
        renv.update(env)
    r = subprocess.run([path], capture_output=True, text=True, env=renv)
    if r.returncode != 0 or r.stdout != stdout:
        raise SemanticFailure(
            f"{os.path.basename(path)} runtime mismatch: rc={r.returncode}, "
            f"stdout={r.stdout!r}, expected={stdout!r}, stderr={r.stderr[-600:]!r}"
        )


def readelf(path, *args):
    tool = shutil.which("readelf") or shutil.which("llvm-readelf")
    if not tool:
        raise SemanticFailure("readelf/llvm-readelf is required for semantic ELF checks")
    return checked([tool, *args, path], os.path.dirname(path), "readelf").stdout


def needed_libraries(path):
    return set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", readelf(path, "-dW")))


def dynamic_symbol_rows(path):
    rows = []
    for line in readelf(path, "--dyn-syms", "-W").splitlines():
        # ppc64 readelf shows a function's local entry after its visibility.
        cols = re.sub(r"\[<localentry>: \d+\]", "", line).split()
        if len(cols) >= 8 and cols[0].rstrip(":").isdigit():
            rows.append((cols[3], cols[4], cols[6], cols[7]))
    return rows


def semantic_linkers(bald):
    return (("bald", [f"-B{os.path.dirname(bald)}"]), ("ref", REF_PICKER))


def semantic_resolution(d, bald):
    main = compile_source(
        d,
        "choice-main.c",
        "#include <stdio.h>\nextern int choice(void);\n"
        "int main(void){ printf(\"choice=%d\\n\", choice()); return 0; }\n",
    )
    weak = compile_source(
        d, "weak.c", "__attribute__((weak)) int choice(void){ return 17; }\n"
    )
    strong = compile_source(d, "strong.c", "int choice(void){ return 42; }\n")

    common_main = compile_source(
        d,
        "common-main.c",
        "#include <stdio.h>\nextern int common_value;\n"
        "int main(void){ common_value=29; printf(\"common=%d\\n\", common_value); return 0; }\n",
    )
    common_a = compile_source(d, "common-a.c", "int common_value;\n", flags=("-fcommon",))
    common_b = compile_source(d, "common-b.c", "int common_value;\n", flags=("-fcommon",))

    archive_main = compile_source(
        d,
        "archive-main.c",
        "#include <stdio.h>\nextern int archive_head(void);\n"
        "int main(void){ printf(\"archive=%d\\n\", archive_head()); return 0; }\n",
    )
    eager = compile_source(d, "eager.c", "int archive_guard=5;\n")
    head = compile_source(
        d,
        "head.c",
        "extern int archive_tail(void); extern int archive_guard;\n"
        "int archive_head(void){ return archive_tail()+archive_guard; }\n",
    )
    tail = compile_source(d, "tail.c", "int archive_tail(void){ return 37; }\n")
    unused = compile_source(
        d,
        "unused.c",
        "int archive_guard=99; int unused_member(void){ return 1; }\n",
    )
    archive = os.path.join(d, "libchain.a")
    # Put the poisonous unused member first and the root last: extraction must
    # be lazy and must iterate from head to tail independent of member order.
    checked(["ar", "rcs", archive, unused, tail, head], d, "create archive")

    upgrade_main = compile_source(
        d,
        "upgrade-main.c",
        "#include <stdio.h>\nextern int upgrade_value, upgrade_head(void);\n"
        "int main(void){ printf(\"upgrade=%d\\n\", "
        "upgrade_value+upgrade_head()); return 0; }\n",
    )
    upgrade_common = compile_source(
        d,
        "upgrade-common.c",
        "int upgrade_value;\n",
        flags=("-fcommon",),
    )
    upgrade_head = compile_source(
        d,
        "upgrade-head.c",
        "__attribute__((weak)) int upgrade_value=17;\n"
        "int upgrade_head(void){ return upgrade_value; }\n",
    )
    upgrade_strong = compile_source(
        d, "upgrade-strong.c", "int upgrade_value=42;\n"
    )
    upgrade_archive = os.path.join(d, "libupgrade.a")
    # The main's strong undefined extracts upgrade_head before the common's
    # queued archive upgrade is considered.  The weak definition in that live
    # member still loses to the common and must not suppress extraction of the
    # later strong definition.
    checked(
        ["ar", "rcs", upgrade_archive, upgrade_head, upgrade_strong],
        d,
        "create common-upgrade archive",
    )

    variants = (
        ("weak-only", [main, weak], "choice=17\n"),
        ("weak-strong", [main, weak, strong], "choice=42\n"),
        ("strong-weak", [main, strong, weak], "choice=42\n"),
        ("common", [common_main, common_a, common_b], "common=29\n"),
        ("archive", [archive_main, eager, archive], "archive=42\n"),
        (
            "archive-common-upgrade",
            [upgrade_main, upgrade_common, upgrade_archive],
            "upgrade=84\n",
        ),
    )
    for linker, picker in semantic_linkers(bald):
        for name, inputs, expected in variants:
            out = os.path.join(d, f"{name}.{linker}")
            link_output(d, "gcc", out, inputs, picker)
            expect_run(out, expected)


def semantic_dynamic_imports(d, bald):
    used = compile_source(
        d,
        "used.c",
        "int used_data=31; __thread int used_tls=9;\n"
        "int used_fn(int x){ return x+7; }\n",
        flags=("-fPIC",),
    )
    unused = compile_source(d, "unused-dso.c", "int never_used(void){ return 99; }\n", flags=("-fPIC",))
    main = compile_source(
        d,
        "imports-main.c",
        "#include <stdio.h>\nextern int used_data, used_fn(int); extern __thread int used_tls;\n"
        "int main(void){ used_tls+=3; int v=used_fn(5)+used_data+used_tls; "
        "printf(\"dynamic=%d\\n\",v); return v==55?0:1; }\n",
        flags=("-fPIE",),
    )
    expected_imports = {"used_fn", "used_data", "used_tls"}
    for linker, picker in semantic_linkers(bald):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        used_so = os.path.join(outdir, "libused.so")
        unused_so = os.path.join(outdir, "libunused.so")
        link_output(d, "gcc", used_so, [used], picker, ("-shared", "-Wl,-soname,libused.so"))
        link_output(d, "gcc", unused_so, [unused], picker, ("-shared", "-Wl,-soname,libunused.so"))
        exe = os.path.join(outdir, "imports")
        link_output(
            d,
            "gcc",
            exe,
            [main, used_so, unused_so],
            picker,
            ("-pie", "-Wl,--as-needed", "-Wl,-rpath,$ORIGIN"),
        )
        expect_run(exe, "dynamic=55\n")
        custom_needed = {n for n in needed_libraries(exe) if n.startswith("libused") or n.startswith("libunused")}
        if custom_needed != {"libused.so"}:
            raise SemanticFailure(f"{linker}: wrong --as-needed result: {sorted(custom_needed)}")
        dynamic_rows = dynamic_symbol_rows(exe)
        dyn_names = {name.split("@", 1)[0] for _typ, _bind, _ndx, name in dynamic_rows}
        if not expected_imports <= dyn_names:
            raise SemanticFailure(f"{linker}: missing dynamic symbols: {sorted(expected_imports - dyn_names)}")
        und = {
            name.split("@", 1)[0]
            for _typ, _bind, ndx, name in dynamic_rows
            if ndx == "UND"
        }
        # A data import may legally be defined in the executable by a COPY
        # relocation; function and TLS imports must remain loader-bound UND.
        required_und = {"used_fn", "used_tls"}
        if not required_und <= und:
            raise SemanticFailure(f"{linker}: missing undefined imports: {sorted(required_und - und)}")
        relocs = readelf(exe, "-rW")
        missing = {name for name in expected_imports if name not in relocs}
        if missing:
            raise SemanticFailure(f"{linker}: imports have no dynamic relocation: {sorted(missing)}")


def semantic_versioned_exports(d, bald):
    obj = compile_source(
        d,
        "versioned.c",
        "int public_api(void){ return 23; } int hidden_api(void){ return 99; }\n",
        flags=("-fPIC",),
    )
    version_map = write_source(
        d, "exports.map", "LIB_API_1 { global: public_api; local: *; };\n"
    )
    main = compile_source(
        d,
        "version-main.c",
        "#include <stdio.h>\nextern int public_api(void);\n"
        "int main(void){ int v=public_api(); printf(\"version=%d\\n\",v); return v==23?0:1; }\n",
    )
    for linker, picker in semantic_linkers(bald):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libvers.so")
        link_output(
            d,
            "gcc",
            so,
            [obj],
            picker,
            ("-shared", "-Wl,-soname,libvers.so", f"-Wl,--version-script={version_map}"),
        )
        names = {row[3] for row in dynamic_symbol_rows(so)}
        if "public_api@@LIB_API_1" not in names or any(n.startswith("hidden_api") for n in names):
            raise SemanticFailure(f"{linker}: wrong versioned exports: {sorted(names)}")
        if "LIB_API_1" not in readelf(so, "-VW"):
            raise SemanticFailure(f"{linker}: missing LIB_API_1 version definition")
        exe = os.path.join(outdir, "version-client")
        link_output(d, "gcc", exe, [main, so], picker, ("-Wl,-rpath,$ORIGIN",))
        expect_run(exe, "version=23\n")


def semantic_interposition_relro(d, bald):
    lib = compile_source(
        d,
        "interpose-lib.c",
        "__attribute__((noinline)) int helper(int x){ return x+1; }\n"
        "int compute(int x){ return helper(x)*10; }\n",
        flags=("-O2", "-fPIC"),
    )
    preload = compile_source(
        d,
        "preload.c",
        "int helper(int x){ return x+1000; }\n",
        flags=("-O2", "-fPIC"),
    )
    main = compile_source(
        d,
        "interpose-main.c",
        "#include <stdio.h>\nextern int compute(int);\n"
        "int main(void){ printf(\"interpose=%d\\n\",compute(5)); return 0; }\n",
    )
    pre_so = os.path.join(d, "libpreload.so")
    link_output(d, "gcc", pre_so, [preload], REF_PICKER, ("-shared",))
    for linker, picker in semantic_linkers(bald):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libinterpose.so")
        link_output(
            d,
            "gcc",
            so,
            [lib],
            picker,
            ("-shared", "-Wl,-soname,libinterpose.so", "-Wl,-z,relro,-z,now"),
        )
        exe = os.path.join(outdir, "interpose")
        link_output(
            d,
            "gcc",
            exe,
            [main, so],
            picker,
            ("-Wl,-rpath,$ORIGIN", "-Wl,-z,relro,-z,now"),
        )
        expect_run(exe, "interpose=60\n")
        expect_run(exe, "interpose=10050\n", {"LD_PRELOAD": pre_so})
        dynamic = readelf(so, "-dW")
        if "BIND_NOW" not in dynamic or "GNU_RELRO" not in readelf(so, "-lW"):
            raise SemanticFailure(f"{linker}: -z now/relro metadata missing")


def semantic_relr(d, bald):
    ptrs = ",".join(f"&values[{i}]" for i in range(64))
    obj = compile_source(
        d,
        "relr.c",
        "#include <stdio.h>\nstatic long values[64];\n"
        f"static long *ptrs[64]={{{ptrs}}};\n"
        "int main(void){ long s=0; for(int i=0;i<64;i++){*ptrs[i]=i;s+=*ptrs[i];} "
        "printf(\"relr=%ld\\n\",s); return s==2016?0:1; }\n",
        flags=("-fPIE",),
    )
    for linker, picker in semantic_linkers(bald):
        exe = os.path.join(d, f"relr.{linker}")
        link_output(
            d,
            "gcc",
            exe,
            [obj],
            picker,
            ("-pie", "-Wl,-z,pack-relative-relocs"),
        )
        expect_run(exe, "relr=2016\n")
        dynamic = readelf(exe, "-dW")
        if not all(f"({tag})" in dynamic for tag in ("RELR", "RELRSZ", "RELRENT")):
            raise SemanticFailure(f"{linker}: incomplete DT_RELR metadata")
        if "GLIBC_ABI_DT_RELR" not in readelf(exe, "-VW"):
            raise SemanticFailure(f"{linker}: missing GLIBC_ABI_DT_RELR marker")


def semantic_cxx_exceptions(d, bald):
    thrower = compile_source(
        d,
        "thrower.cpp",
        "#include <stdexcept>\nextern \"C\" void throw_value(void){ "
        "throw std::runtime_error(\"matrix\"); }\n",
        compiler="g++",
        flags=("-O2", "-fPIC"),
    )
    main = compile_source(
        d,
        "catcher.cpp",
        "#include <cstdio>\n#include <stdexcept>\n#include <string>\n"
        "extern \"C\" void throw_value(void);\n"
        "int main(){ try{throw_value();} catch(const std::runtime_error&e){ "
        "if(std::string(e.what())==\"matrix\"){puts(\"caught\");return 0;}} return 1;}\n",
        compiler="g++",
        flags=("-O2",),
    )
    for linker, picker in semantic_linkers(bald):
        outdir = os.path.join(d, linker)
        os.makedirs(outdir)
        so = os.path.join(outdir, "libthrow.so")
        link_output(d, "g++", so, [thrower], picker, ("-shared", "-Wl,-soname,libthrow.so"))
        exe = os.path.join(outdir, "catcher")
        link_output(d, "g++", exe, [main, so], picker, ("-Wl,-rpath,$ORIGIN",))
        expect_run(exe, "caught\n")


def semantic_relocatable_roundtrip(d, bald):
    write_source(
        d,
        "partial.h",
        "__attribute__((noinline)) inline int partial_inline(int x){ return x*3+1; }\n",
    )
    one = compile_source(
        d,
        "partial-one.cpp",
        '#include "partial.h"\nextern "C" int common_value;\n'
        'extern "C" int partial_one(int x){ return partial_inline(x)+common_value; }\n',
        compiler="g++",
        flags=("-O0", "-g", "-ffunction-sections", "-fdata-sections"),
    )
    two = compile_source(
        d,
        "partial-two.cpp",
        '#include "partial.h"\nextern "C" int common_value;\n'
        'extern "C" int partial_two(int x){ return partial_inline(x)+2*common_value; }\n',
        compiler="g++",
        flags=("-O0", "-g", "-ffunction-sections", "-fdata-sections"),
    )
    common_one = compile_source(
        d,
        "partial-common-one.c",
        "int common_value; void set_common(int x){ common_value=x; }\n",
        flags=("-fcommon", "-ffunction-sections", "-fdata-sections"),
    )
    common_two = compile_source(
        d,
        "partial-common-two.c",
        "int common_value; int read_common(void){ return common_value; }\n",
        flags=("-fcommon", "-ffunction-sections", "-fdata-sections"),
    )
    main = compile_source(
        d,
        "partial-main.cpp",
        "#include <cstdio>\n"
        'extern "C" void set_common(int); extern "C" int read_common(void);\n'
        'extern "C" int partial_one(int); extern "C" int partial_two(int);\n'
        "int main(){ set_common(5); int value=partial_one(2)+partial_two(3)+read_common(); "
        'std::printf("partial=%d\\n",value); return value==37?0:1; }\n',
        compiler="g++",
        flags=("-O1",),
    )
    linkers = tuple(semantic_linkers(bald))
    partials = {}
    for name, picker in linkers:
        partial = os.path.join(d, f"partial.{name}.o")
        link_output(
            d,
            "g++",
            partial,
            [one, two, common_one, common_two],
            picker,
            ("-r",),
        )
        partials[name] = partial

    # Cross the first and final linkers. This prevents a matching pair of
    # bugs in one linker from making its own partial output appear healthy.
    for partial_name, partial in partials.items():
        for final_name, picker in linkers:
            exe = os.path.join(d, f"roundtrip.{partial_name}.{final_name}")
            link_output(d, "g++", exe, [main, partial], picker)
            expect_run(exe, "partial=37\n")


def run_semantic_matrix(bald):
    cases = (
        ("symbol-and-archive-resolution", semantic_resolution),
        ("function-data-tls-imports", semantic_dynamic_imports),
        ("versioned-exports", semantic_versioned_exports),
        ("interposition-relro-now", semantic_interposition_relro),
        ("packed-relr", semantic_relr),
        ("relocatable-cross-roundtrip", semantic_relocatable_roundtrip),
        ("cross-dso-cxx-exceptions", semantic_cxx_exceptions),
    )
    failures = 0
    with tempfile.TemporaryDirectory(prefix="difftest-semantic-") as root:
        for i, (name, case) in enumerate(cases, 1):
            d = os.path.join(root, name)
            os.makedirs(d)
            try:
                case(d, bald)
                print(f"[semantic {i}/{len(cases)}] {name}: ok")
            except (OSError, SemanticFailure) as e:
                failures += 1
                print(f"[semantic {i}/{len(cases)}] {name}: FAIL\n  {e}")
    return failures, len(cases)


def one_iteration(seed, bald):
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory(prefix="difftest") as d:
        tus, ars = gen_program(rng, d)
        fs = rng.random() < 0.5
        dbg = rng.random() < 0.4
        gc = fs and rng.random() < 0.6
        # Shared mode: a random subset of TUs becomes a .so (linked by each
        # linker under test), the executable links against it — weak/strong
        # interposition, TLS models, and PLT/GOT binding all cross the
        # boundary differentially.
        shared = rng.random() < 0.4
        # dlopen mode: the exe loads the .so at runtime (RTLD_NOW|RTLD_GLOBAL)
        # and calls an entry through dlsym — exercising .gnu.hash lookups,
        # lazy binding, and the runtime scope with both halves under test.
        dlo = shared and rng.random() < 0.35
        # Version script on the .so: exports pinned under a version node,
        # everything else local — differential over export filtering AND
        # versioned binding.
        vscript = shared and not dlo and rng.random() < 0.35
        # LD_PRELOAD interposition: a preload library (built ONCE with the
        # system linker, constant across both sides) redefines extern-C
        # functions; the runtime must interpose exactly the references each
        # linker made preemptible — exe-internal calls bind direct, the
        # .so's cross-boundary calls interpose. Both outputs run under the
        # same preload and must agree.
        preload = shared and not dlo and rng.random() < 0.3
        # Eager binding: -z now on the executable link flushes out
        # PLT/GOT-shape bugs lazy resolution would paper over.
        znow = shared and rng.random() < 0.3
        cflags = ["-O1", "-fno-stack-protector"]
        if shared:
            cflags += ["-fPIC"]
        if fs:
            cflags += ["-ffunction-sections", "-fdata-sections"]
        if dbg:
            cflags += ["-g"]
        objs = []
        for f in tus + [f"{d}/main.cpp"]:
            o = f + ".o"
            r = run(["g++", "-c", f, "-o", o] + cflags, d)
            if r.returncode:
                return ("compile-fail", r.stderr[:200])
            objs.append(o)
        for f in [f"{d}/c1.c", f"{d}/c2.c"]:
            o = f + ".o"
            # -fcommon so tentative definitions really are commons.
            r = run(["gcc", "-c", f, "-o", o, "-fcommon"] + cflags, d)
            if r.returncode:
                return ("compile-fail", r.stderr[:200])
            objs.append(o)
        link_extra = []
        if ars:
            aobjs = []
            for f in ars:
                o = f + ".o"
                run(["gcc", "-c", f, "-o", o] + cflags, d)
                aobjs.append(o)
            run(["ar", "rcs", f"{d}/libt.a"] + aobjs, d)
            link_extra = [f"{d}/libt.a"]
        ldflags = ["--gc-sections"] if gc else []

        # Shared mode: pick the .so's TUs (never main/commons/archives).
        so_objs, exe_objs = [], list(objs)
        if shared:
            tu_objs = [o for o in objs if "/main.cpp" not in o]
            k = rng.randint(1, max(1, len(tu_objs) - 1))
            so_objs = rng.sample(tu_objs, k)
            exe_objs = [o for o in objs if o not in so_objs]
        if dlo:
            # The .so must be self-contained enough to load: keep weak/strong
            # and commons on the exe side (their cross-boundary references
            # would need RTLD_GLOBAL exe exports, which plain mode covers),
            # and give the .so a single C entry summing its own TUs' fns.
            pruned = [o for o in so_objs if "/weak.cpp" not in o and "/strong.cpp" not in o and "/c2.c" not in o]
            if not pruned:
                dlo = False  # keep the un-pruned selection; plain shared mode
            else:
                so_objs = pruned
                so_tus = sorted(int(o.split("/tu")[1].split(".")[0]) for o in so_objs if "/tu" in o)
                ent = [f'extern "C" int tu{t}_fn(int);' for t in so_tus]
                ent.append('extern "C" int dlentry(int x) { long s = x;')
                for t in so_tus:
                    ent.append(f"  s += tu{t}_fn({t});")
                ent.append("  return (int)(s & 0x3f); }")
                with open(f"{d}/dlentry.cpp", "w") as f:
                    f.write("\n".join(ent) + "\n")
                r = run(["g++", "-c", f"{d}/dlentry.cpp", "-o", f"{d}/dlentry.cpp.o"] + cflags, d)
                if r.returncode:
                    return ("compile-fail-dlentry", r.stderr[:200])
                so_objs.append(f"{d}/dlentry.cpp.o")
                exe_objs = [o for o in objs if o not in so_objs]
                # main gains a dlopen driver; regenerate it.
                dmain = ["#include <dlfcn.h>", "#include <stdio.h>",
                         "int main() {",
                         f'  void *h = dlopen("{d}/libd.PICK.so", RTLD_NOW | RTLD_GLOBAL);',
                         '  if (!h) { fprintf(stderr, "%s\\n", dlerror()); return 120; }',
                         '  int (*f)(int) = (int (*)(int))dlsym(h, "dlentry");',
                         "  if (!f) return 121;",
                         "  return f(9) & 0x7f; }"]
                with open(f"{d}/dmain.c", "w") as f:
                    f.write("\n".join(dmain) + "\n")

        preload_env = None
        if preload:
            n_interpose = 2 if rng.random() < 0.5 else 1
            pre = []
            for t in range(n_interpose):
                pre.append(f'extern "C" int tu{t}_fn(int x) {{ return x * 3 + {500 + t}; }}')
            with open(f"{d}/pre.cpp", "w") as f:
                f.write("\n".join(pre) + "\n")
            r = run(["g++", "-shared", "-fPIC", "-o", f"{d}/libpre.so", f"{d}/pre.cpp"], d)
            if r.returncode:
                return ("compile-fail-preload", r.stderr[:200])
            preload_env = f"{d}/libpre.so"

        if vscript:
            # Export the C symbols the exe needs under a version node; the
            # C++/template instantiations stay matched by a glob so COMDAT
            # deduplication across the boundary keeps working.
            with open(f"{d}/vers.map", "w") as f:
                f.write('V1 { global: tu*; get_*; wk_*; initc; com_*; _Z*; local: *; };\n')

        # Full C++ link line via the driver, swapping only the linker.
        outs = {}
        for name, ld in (("bald", bald), ("ref", None)):
            out = f"{d}/out.{name}"
            picker = (
                [f"-B{os.path.dirname(ld)}"] if ld else REF_PICKER
            )
            if shared:
                so = f"{d}/libd.{name}.so"
                socmd = ["g++", "-shared", "-o", so] + so_objs + picker
                if vscript:
                    socmd += [f"-Wl,--version-script={d}/vers.map"]
                r = run(socmd, d)
                if r.returncode:
                    return (f"solink-fail-{name}", r.stderr[:300])
                if dlo:
                    # Standalone driver: compile per linker (the dlopen path
                    # is baked into the source), link exe WITHOUT the .so.
                    src = open(f"{d}/dmain.c").read().replace("libd.PICK.so", f"libd.{name}.so")
                    with open(f"{d}/dmain.{name}.c", "w") as f:
                        f.write(src)
                    r = run(["gcc", "-c", f"{d}/dmain.{name}.c", "-o", f"{d}/dmain.{name}.o"] + cflags, d)
                    if r.returncode:
                        return (f"compile-fail-dmain-{name}", r.stderr[:200])
                    cmd = ["g++", "-o", out, f"{d}/dmain.{name}.o", "-ldl"] + picker
                else:
                    cmd = ["g++", "-o", out] + exe_objs + link_extra
                    cmd += [so, f"-Wl,-rpath,{d}"] + picker
                if znow:
                    cmd += ["-Wl,-z,now"]
            else:
                cmd = ["g++", "-o", out, "-static"] + objs + link_extra + picker
            cmd += [f"-Wl,{f}" for f in ldflags]
            r = run(cmd, d)
            if r.returncode:
                return (f"link-fail-{name}", r.stderr[:300])
            renv = dict(os.environ)
            if preload_env:
                renv["LD_PRELOAD"] = preload_env
            rr = subprocess.run([out], capture_output=True, env=renv)
            outs[name] = rr.returncode
        if outs["bald"] != outs["ref"]:
            return ("MISMATCH", f"bald={outs['bald']} ref={outs['ref']} seed={seed} fs={fs} dbg={dbg} gc={gc} shared={shared} dlo={dlo} vs={vscript} pre={preload} znow={znow}")
        return ("ok", outs["bald"])


def elf_host():
    """Can this host actually run the comparison? Both sides must exist.

    Without this the script ran anywhere and reported 0/50 MATCHED on macOS,
    which reads as "bald disagrees with the reference on every program" when
    the truth is "there is no ELF and no GNU ld here": `g++` is a clang shim
    emitting Mach-O, and bald was being driven as the system linker with
    Apple driver arguments (-lcrt0.o) it never claims to handle. A hard 0/50
    also aborted test-all.sh --full before the PE and Mach-O differentials,
    so the platform whose backends WERE testable went untested.

    Probed, not inferred from sys.platform: a Linux container without
    binutils is equally unable, and should say so rather than fail.
    """
    d = tempfile.mkdtemp(prefix="difftest-probe")
    src = f"{d}/p.cpp"
    open(src, "w").write("int main(void){ return 0; }\n")
    r = subprocess.run(["g++", "-c", src, "-o", f"{d}/p.o"], capture_output=True)
    if r.returncode != 0:
        print("skipping: no working g++")
        print("skipping: this is a loud skip, not a pass: no links were compared")
        return False
    if open(f"{d}/p.o", "rb").read(4) != b"\x7fELF":
        print(f"skipping: g++ does not emit ELF on this host ({sys.platform})")
        print("skipping: this is a loud skip, not a pass: no links were compared")
        return False
    r = subprocess.run(["g++", "-o", f"{d}/p", f"{d}/p.o"] + REF_PICKER,
                       capture_output=True)
    if r.returncode != 0:
        print(f"skipping: the reference linker ({' '.join(REF_PICKER)}) cannot link here")
        print("skipping: this is a loud skip, not a pass: no links were compared")
        return False
    if not (shutil.which("readelf") or shutil.which("llvm-readelf")):
        print("skipping: no readelf/llvm-readelf for semantic metadata checks")
        print("skipping: this is a loud skip, not a pass: no links were compared")
        return False
    return True


def main():
    args = sys.argv[1:]
    n = int(args[0]) if args and args[0].isdigit() else 50
    seed0 = 0
    bald = BALD
    if "--seed" in args:
        seed0 = int(args[args.index("--seed") + 1])
    if "--bald" in args:
        bald = args[args.index("--bald") + 1]
    if "--ref" in args:
        global REF_PICKER
        rstage = tempfile.mkdtemp(prefix="difftest-ref")
        os.symlink(args[args.index("--ref") + 1], f"{rstage}/ld")
        REF_PICKER = [f"-B{rstage}"]
    if not elf_host():
        return 0
    # g++ -fuse-ld needs an `ld` named binary; stage one next to a symlink.
    stage = tempfile.mkdtemp(prefix="difftest-ld")
    os.symlink(bald, f"{stage}/ld")
    bald_ld = f"{stage}/ld"
    semantic_fails, semantic_total = run_semantic_matrix(bald_ld)
    fails = semantic_fails
    for i in range(n):
        status, detail = one_iteration(seed0 + i, bald_ld)
        if status not in ("ok",):
            fails += 1
            print(f"[{i}] {status}: {detail}")
        elif (i + 1) % 10 == 0:
            print(f"[{i + 1}/{n}] ok (last exit {detail})")
    random_fails = fails - semantic_fails
    print(
        f"done: {semantic_total - semantic_fails}/{semantic_total} semantic, "
        f"{n - random_fails}/{n} randomized matched"
    )
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
