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

BALD = "/home/user/bald/target/release/bald"
REF = "ld"  # GNU ld from binutils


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

        # Full C++ link line via the driver, swapping only the linker.
        outs = {}
        for name, ld in (("bald", bald), ("ref", None)):
            out = f"{d}/out.{name}"
            picker = (
                [f"-B{os.path.dirname(ld)}"] if ld else ["-fuse-ld=bfd"]
            )
            if shared:
                so = f"{d}/libd.{name}.so"
                r = run(["g++", "-shared", "-o", so] + so_objs + picker, d)
                if r.returncode:
                    return (f"solink-fail-{name}", r.stderr[:300])
                cmd = ["g++", "-o", out] + exe_objs + link_extra
                cmd += [so, f"-Wl,-rpath,{d}"] + picker
            else:
                cmd = ["g++", "-o", out, "-static"] + objs + link_extra + picker
            cmd += [f"-Wl,{f}" for f in ldflags]
            r = run(cmd, d)
            if r.returncode:
                return (f"link-fail-{name}", r.stderr[:300])
            rr = subprocess.run([out], capture_output=True)
            outs[name] = rr.returncode
        if outs["bald"] != outs["ref"]:
            return ("MISMATCH", f"bald={outs['bald']} ref={outs['ref']} seed={seed} fs={fs} dbg={dbg} gc={gc} shared={shared}")
        return ("ok", outs["bald"])


def main():
    args = sys.argv[1:]
    n = int(args[0]) if args and args[0].isdigit() else 50
    seed0 = 0
    bald = BALD
    if "--seed" in args:
        seed0 = int(args[args.index("--seed") + 1])
    if "--bald" in args:
        bald = args[args.index("--bald") + 1]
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
