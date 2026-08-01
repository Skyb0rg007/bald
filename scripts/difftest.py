#!/usr/bin/env python3
"""Differential linker fuzzing: random multi-TU programs linked by bald and
GNU ld must produce binaries with identical behavior (exit codes).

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
import subprocess
import sys
import tempfile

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
    fails = 0
    for i in range(n):
        status, detail = one_iteration(seed0 + i, bald_ld)
        if status not in ("ok",):
            fails += 1
            print(f"[{i}] {status}: {detail}")
        elif (i + 1) % 10 == 0:
            print(f"[{i + 1}/{n}] ok (last exit {detail})")
    print(f"done: {n - fails}/{n} matched")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
