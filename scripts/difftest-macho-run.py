#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Runtime differential for Mach-O: random programs linked by bald and by Apple
ld must BEHAVE the same when run.

difftest-macho.py compares what __text refers to. It cannot see data fixups,
weak binding, TLS templates, constructor order or lazy archive extraction,
which only show up when dyld loads the image. This links each program both
ways, runs both, and compares stdout and exit status.

Each program is an executable plus a library group that is linked one of three
ways: as an archive (members are pulled lazily; unreferenced members must not
run their constructors), as plain objects, or as a dylib. In dylib mode the
matrix also mixes linkers (bald dylib under an ld executable and the reverse),
so each linker's dylib is checked against the other's consumer.

What the generated code exercises:
  - strong, weak and common (-fcommon) data, including a weak library
    definition that the executable overrides with a strong or another weak one
    (dyld weak binding / coalescing)
  - thread-locals with initial data and zero-fill, read from a second thread
  - constructors, whose order across objects and images is observable
  - data pointing at data, at functions in another image, and at an interior
    address (rebases, binds and addends)

Usage: difftest-macho-run.py [iterations] [--seed N] [--bald PATH] [--keep]
       [--arch arm64|x86_64]
"""
import os, random, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")


def tool(*args):
    r = subprocess.run(["xcrun", *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


SDK = tool("--show-sdk-path")
SDK_VERSION = tool("--show-sdk-version") or "15.0"
APPLE_LD = tool("--find", "ld")
LIBS = ["-lSystem", "-L", f"{SDK}/usr/lib"]


def gen_program(rng, d, nexe, nlib, norphan):
    """Write the sources; return (exe_srcs, lib_srcs, orphan_srcs)."""
    def w(name, text):
        open(os.path.join(d, name), "w").write(text)

    # weak-name override plan, one entry per library index
    plan = [rng.choice(["none", "none", "exe_weak", "exe_strong"]) for _ in range(nlib)]
    hdr = ["void log_push(int);", "int log_n(void);", "int log_get(int);", "extern int ecs;"]
    for j in range(nlib):
        hdr += [f"extern int lg{j}, lc{j}, ww{j}; extern __thread int ltl{j}, ltz{j};",
                f"extern int *lptr{j}[4]; int lf{j}(int); int wf{j}(int);"]
    for i in range(nexe):
        hdr.append(f"int ef{i}(int); extern int eg{i}; extern __thread int etl{i};")
    w("h.h", "\n".join(hdr) + "\n")

    w("log.c", '#include "h.h"\nstatic int L[64]; static int n;\n'
      "void log_push(int v){ if (n < 64) L[n++] = v; }\n"
      "int log_n(void){ return n; } int log_get(int i){ return L[i]; }\n")
    lib = ["log.c"]
    for j in range(nlib):
        v = [rng.randrange(1, 900) for _ in range(6)]
        nxt = f"+ lf{j+1}(x & 7)" if j + 1 < nlib else ""
        w(f"l{j}.c", f'''#include "h.h"
int lg{j} = {v[0]};
__attribute__((weak)) int ww{j} = {v[1]};
int lc{j};
__thread int ltl{j} = {v[2]};
__thread int ltz{j};
static int priv{j}[3] = {{{v[3]}, {v[4]}, 7}};
int *lptr{j}[4] = {{&lg{j}, &lc{j}, &ww{j}, &priv{j}[1]}};
__attribute__((weak)) int wf{j}(int x){{ return x + {v[5]}; }}
int lf{j}(int x){{
  ltz{j} += x;
  return x * {v[3] % 7 + 1} + lg{j} + lc{j} + ww{j} + ltl{j}++ + *lptr{j}[3] + ltz{j} + wf{j}(x) {nxt};
}}
__attribute__((constructor)) static void lctor{j}(void){{ log_push(100 + {j}); lc{j} += 1; }}
''')
        lib.append(f"l{j}.c")
    orphans = []
    for k in range(norphan):
        w(f"o{k}.c", f'#include "h.h"\nint orphan{k} = {k + 1};\n'
          f"__attribute__((constructor)) static void octor{k}(void){{ log_push(900 + {k}); }}\n")
        orphans.append(f"o{k}.c")

    # which exe TU owns each override
    owner = {j: rng.randrange(nexe) for j in range(nlib) if plan[j] != "none"}
    exe = []
    for i in range(nexe):
        v = [rng.randrange(1, 900) for _ in range(4)]
        over = []
        for j, o in owner.items():
            if o != i:
                continue
            attr = "__attribute__((weak)) " if plan[j] == "exe_weak" else ""
            over.append(f"{attr}int ww{j} = {v[0] + j};")
            over.append(f"{attr}int wf{j}(int x){{ return x * 2 + {v[1]}; }}")
        # the same tentative definition in every exe TU merges into one common
        common = "int ecs;\n"
        entries = []
        for j in rng.sample(range(nlib), min(nlib, 3)):
            entries.append(f"lf{j}")
            entries.append(f"wf{j}")
        table = ", ".join(entries)
        strs = ", ".join(f'"s{i}_{n}"' for n in range(3))
        calls = " + ".join(f"efp{i}[{n}]({n + 1})" for n in range(len(entries)))
        w(f"t{i}.c", f'''#include "h.h"
{chr(10).join(over)}
{common}int eg{i} = {v[2]};
int ec{i};
__thread int etl{i} = {v[3]};
int (*efp{i}[])(int) = {{{table}}};
const char *estr{i}[] = {{{strs}}};
int ef{i}(int x){{
  ec{i} += x; etl{i} += 2;
  return ({calls}) + eg{i} + ec{i} + etl{i} + (int)estr{i}[1][2] + ecs;
}}
__attribute__((constructor)) static void ector{i}(void){{ log_push({i}); ecs += 3; }}
''')
        exe.append(f"t{i}.c")

    body = []
    for i in range(nexe):
        body.append(f'printf("ef{i}=%d eg=%d\\n", ef{i}({i + 2}), eg{i});')
    for j in range(nlib):
        body.append(f'printf("l{j}: %d %d %d %d %d %d\\n", lg{j}, lc{j}, ww{j}, wf{j}(3), ltl{j}, *lptr{j}[1]);')
    thread_body = " ".join(
        [f"acc = acc * 31 + ltl{j} + ltz{j} + wf{j}(1);" for j in range(nlib)]
        + [f"acc = acc * 31 + etl{i};" for i in range(nexe)])
    w("main.c", f'''#include <stdio.h>
#include <pthread.h>
#include "h.h"
static void *thr(void *p){{ long acc = 0; {thread_body} *(long *)p = acc; return 0; }}
int main(void){{
  {" ".join(body)}
  long tv = -1; pthread_t t; pthread_create(&t, 0, thr, &tv); pthread_join(t, 0);
  printf("thread=%ld ecs=%d\\n", tv, ecs);
  printf("log:"); for (int i = 0; i < log_n(); i++) printf(" %d", log_get(i)); printf("\\n");
  return 3;
}}
''')
    return ["main.c"] + exe, lib, orphans


def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ("timeout", b"")
    return (r.returncode, r.stdout + b"\n--stderr--\n" + r.stderr)


def main():
    argv = sys.argv[1:]
    iters = int(argv[0]) if argv and not argv[0].startswith("-") else 20
    seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 0
    bald = argv[argv.index("--bald") + 1] if "--bald" in argv else BALD
    keep = "--keep" in argv
    only = argv[argv.index("--arch") + 1] if "--arch" in argv else None
    if not (SDK and APPLE_LD and os.path.exists(bald)):
        sys.exit("SKIP: needs Xcode's ld and a built bald (loud skip, not a pass)")
    archs = [only] if only else ["arm64", "x86_64"]
    if "x86_64" in archs and run(["arch", "-x86_64", "/usr/bin/true"])[0] != 0:
        print("note: x86_64 binaries cannot run here (no Rosetta); arm64 only")
        archs = [a for a in archs if a != "x86_64"]
    rng = random.Random(seed)
    compared = bad = skipped = flaky = 0
    for it in range(1, iters + 1):
        d = tempfile.mkdtemp(prefix="bald-macho-run-")
        arch = rng.choice(archs)
        nexe, nlib, norphan = rng.randint(1, 3), rng.randint(2, 5), rng.randint(0, 2)
        exe_src, lib_src, orphan_src = gen_program(rng, d, nexe, nlib, norphan)
        opt = rng.choice(["-O0", "-O1", "-O2"])
        objs = {}
        ok = True
        for s in exe_src + lib_src + orphan_src:
            o = os.path.join(d, s[:-2] + ".o")
            r = subprocess.run(["clang", "-target", f"{arch}-apple-macos11", "-isysroot", SDK,
                                opt, "-fcommon", "-c", s, "-o", o], cwd=d, capture_output=True)
            if r.returncode != 0:
                ok = False
                break
            objs[s] = o
        if not ok:
            skipped += 1
            shutil.rmtree(d, ignore_errors=True)
            continue
        eo = [objs[s] for s in exe_src]
        lo = [objs[s] for s in lib_src]
        oo = [objs[s] for s in orphan_src]
        lo_all = lo + oo
        rng.shuffle(lo_all)
        mode = rng.choice(["archive", "objs", "dylib"])
        # 11.0 links with classic dyld info; 13.0 with chained fixups.
        minos = rng.choice(["11.0", "13.0"])
        plat = ["-arch", arch, "-platform_version", "macos", minos, SDK_VERSION,
                "-syslibroot", SDK]

        def linker(who, extra):
            return ([APPLE_LD] if who == "ld" else [bald, "--no-fork"]) + plat + extra

        variants = []  # (label, cmd-builder result path)
        libpath = os.path.join(d, "libx.dylib" if mode == "dylib" else "lib.a")
        built = {}

        def build_lib(who):
            path = libpath.replace("lib.", f"lib_{who}.").replace("libx.", f"libx_{who}.")
            if mode == "archive":
                subprocess.run(["ar", "rcs", path] + lo_all, capture_output=True)
                return path, []
            if mode == "dylib":
                r = subprocess.run(linker(who, ["-dylib", "-install_name", path, "-o", path]
                                          + lo_all + LIBS), capture_output=True)
                return (path, []) if r.returncode == 0 else (None, r.stderr)
            return None, []

        libs_by = {}
        for who in ("ld", "bald"):
            libs_by[who] = build_lib(who) if mode != "objs" else (None, [])
        combos = [("ld", "ld", [])]
        for who in ("bald",):
            combos += [(who, who, []), (who, who, ["-dead_strip"]),
                       (who, who, ["-no_fixup_chains"])]
        if mode == "dylib":
            combos += [("ld", "bald", []), ("bald", "ld", [])]
        def link_run(lib_by, exe_by, extra, attempt=0):
            label = f"{lib_by}-lib/{exe_by}-exe{extra}"
            lp, err = libs_by[lib_by]
            if mode != "objs" and lp is None:
                return label, ("libfail", err)
            inputs = eo + (lo_all if mode == "objs" else [lp])
            out = os.path.join(d, f"exe_{lib_by}_{exe_by}{''.join(extra)}{attempt}")
            lr = subprocess.run(linker(exe_by, extra + ["-o", out] + inputs + LIBS),
                                capture_output=True)
            if lr.returncode != 0:
                return label, ("linkfail", lr.stderr[:300])
            return label, run(["arch", f"-{arch}", out])

        # Apple ld is not deterministic: under load it sometimes drops the
        # weak-bind "strong" entries, so an ld-linked program can behave
        # differently from an identical relink. The reference is therefore the
        # majority of three ld links, and a combination with an ld-linked
        # executable passes if any of three relinks agrees with it.
        refs = [link_run("ld", "ld", [], i)[1] for i in range(3)]
        ref = max(refs, key=refs.count)
        if ref[0] in ("libfail", "linkfail", "timeout"):
            skipped += 1  # the reference declined this shape
            shutil.rmtree(d, ignore_errors=True)
            continue
        # Any value ld itself produced is acceptable: it is the one that drifts.
        accepted = [r for r in refs if r[0] not in ("libfail", "linkfail", "timeout")]
        if len(set(accepted)) > 1:
            flaky += 1
        results = [("ld-lib/ld-exe[]", ref)]
        for lib_by, exe_by, extra in combos[1:]:
            tries = 3 if exe_by == "ld" else 1
            for attempt in range(tries):
                label, result = link_run(lib_by, exe_by, extra, attempt)
                if result in accepted:
                    break
            results.append((label, result))
        compared += 1
        diffs = [(lab, r) for lab, r in results[1:] if r not in accepted]
        if diffs:
            bad += 1
            print(f"[{it}] MISMATCH arch={arch} mode={mode} {opt} minos={minos} dir={d}")
            for lab, r in diffs:
                print(f"     {lab}: {r[0]} {r[1][:400]!r}")
            print(f"     ref: {ref[0]} {ref[1][:400]!r}")
        else:
            if it % 10 == 0:
                print(f"[{it}/{iters}] ok")
            if not keep:
                shutil.rmtree(d, ignore_errors=True)
    print(f"\ndone: {compared - bad}/{compared + skipped} programs behaved identically "
          f"({bad} mismatches, {flaky} flaky, {skipped} skipped: reference declined or "
          "compile failed)")
    if compared == 0:
        print("NOTHING WAS COMPARED — this is a loud skip, not a pass")
    sys.exit(1 if bad or compared == 0 else 0)


main()
