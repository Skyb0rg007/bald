#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential fuzzing for Mach-O identical code folding.

The oracle here cannot be another linker: ld64 folds a different set, so
comparing images against it says nothing. What must hold is that folding
changes NOTHING a program can observe — so each random program is linked
twice by bald, with and without `--icf=all`, and the two are RUN and
compared. A fold that merged two functions that were not really identical
shows up as a different exit code or different output.

The generator is shaped to make folding actually happen: several translation
units share deliberately duplicated function bodies, so there is something to
fold, and each program is checked to confirm something WAS folded rather than
assuming it. An iteration where nothing folded proves nothing, and the run
reports how many did.

Two things this is careful about, both learned from real bugs:

  - EXCEPTIONS. A `__compact_unwind` record names its function and its LSDA
    with SECTION-based relocations, which atom splitting renumbers. Getting
    that wrong points the LSDA at code and the first throw aborts — invisible
    to any structural check, and caught only by running the program. Half the
    programs therefore throw and catch across folded code.

  - FUNCTION POINTER IDENTITY. `--icf=all` may legally make two functions
    share an address, so the generator never compares function pointers; that
    is the documented contract of the flag, not a bug to find.

BOTH ARCHITECTURES, because they exercise different code. arm64 relocations
are almost all extern (symbol-referencing); x86-64 leans far more on
SECTION-based ones, which is exactly the case the splitter treats
conservatively — a target it cannot resolve to an atom leaves that section
unsplit. Testing only the host architecture would leave the half where the
rule actually fires unmeasured. x86-64 images run here through Rosetta;
without it those iterations skip loudly rather than silently not happening.

Usage: difftest-macho-icf.py [iterations] [--seed N] [--bald PATH] [--keep]
                             [--arch arm64|x86_64]

Skips loudly off a macOS arm64 host: the comparison is the program's
behaviour, and that needs a loader that will run the image.
"""
import os, platform, random, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")


def find_tool(name):
    path = shutil.which(name)
    if path or platform.system() != "Darwin":
        return path
    found = subprocess.run(["xcrun", "--find", name], capture_output=True, text=True)
    return found.stdout.strip() if found.returncode == 0 else None


OBJDUMP = find_tool("llvm-objdump")


def gen_program(rng, d, use_cxx):
    """Several TUs with duplicated bodies, plus a main that exercises them."""
    ntu = rng.randint(2, 4)
    # The shared bodies every TU draws from: duplicates are what fold.
    nshared = rng.randint(1, 3)
    bodies = []
    for i in range(nshared):
        k = rng.randrange(1, 97)
        j = rng.randrange(1, 13)
        bodies.append(
            f"{{ int a = x*{k}+{j}; for (int i=0;i<4;i++) a = a*31 ^ (a>>3); return a; }}"
        )

    ext = "cpp" if use_cxx else "c"
    names = []
    for t in range(ntu):
        src = []
        if use_cxx:
            src.append("#include <stdexcept>")
        for c in range(nshared):
            # Same body, different name, in every TU — the fold candidates.
            fn = f"tu{t}_dup{c}"
            names.append(fn)
            src.append(f"int {fn}(int x) {bodies[c]}")
        # One body unique to this TU, so not everything is foldable.
        uniq = f"tu{t}_uniq"
        names.append(uniq)
        src.append(f"int {uniq}(int x) {{ return x*{rng.randrange(3, 999)} + {t}; }}")
        if use_cxx:
            src.append(
                f'void tu{t}_throw(int x) {{ if (x > 0) throw std::runtime_error("t{t}"); }}'
            )
        open(os.path.join(d, f"t{t}.{ext}"), "w").write("\n".join(src) + "\n")

    m = []
    if use_cxx:
        m.append("#include <stdexcept>")
    m.append('extern "C" int printf(const char*, ...);' if use_cxx else "int printf(const char*, ...);")
    for n in names:
        m.append(f"int {n}(int);")
    if use_cxx:
        for t in range(ntu):
            m.append(f"void tu{t}_throw(int);")
    m.append("int main(void) {")
    m.append("    long acc = 0;")
    for i, n in enumerate(names):
        m.append(f"    acc += {n}({i + 1});")
    if use_cxx:
        m.append("    int caught = 0;")
        for t in range(ntu):
            m.append(
                f"    try {{ tu{t}_throw(1); }} catch (const std::exception&) {{ caught++; }}"
            )
        m.append(f"    if (caught != {ntu}) return 3;")
    m.append('    printf("%ld\\n", acc);')
    m.append("    return (int)(acc & 0x3f);")
    m.append("}")
    open(os.path.join(d, f"main.{ext}"), "w").write("\n".join(m) + "\n")
    return [f"t{t}.{ext}" for t in range(ntu)] + [f"main.{ext}"]


def text_size(path):
    """Size of __text, for confirming a fold actually happened."""
    r = subprocess.run([OBJDUMP, "--section-headers", path], capture_output=True)
    for line in r.stdout.decode("utf8", "replace").splitlines():
        f = line.split()
        if len(f) >= 3 and f[1] == "__text":
            return int(f[2], 16)
    return None


def main():
    iters = int(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else 30
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 0
    bald = sys.argv[sys.argv.index("--bald") + 1] if "--bald" in sys.argv else BALD
    keep = "--keep" in sys.argv
    if not os.path.exists(bald):
        sys.exit(f"build the release binary first ({bald} missing)")
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        print("skipping: needs a macOS arm64 host — the comparison is the program's behaviour")
        print("skipping: this is a loud skip, not a pass: no folded programs were run")
        return 0
    if OBJDUMP is None or shutil.which("clang++") is None:
        print("skipping: needs clang++ and llvm-objdump")
        print("skipping: this is a loud skip, not a pass: no folded programs were run")
        return 0
    sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True)
    if sdk.returncode != 0:
        print("skipping: no SDK (xcrun --show-sdk-path)")
        print("skipping: this is a loud skip, not a pass: no folded programs were run")
        return 0
    sdkp = sdk.stdout.decode().strip()

    # Can x86-64 images actually be RUN here? Rosetta answers that, and the
    # answer decides whether those iterations mean anything.
    arches = ["arm64"]
    probe = os.path.join(tempfile.mkdtemp(prefix="bald-icfrosetta-"), "p")
    src = probe + ".c"
    open(src, "w").write("int main(void){ return 42; }\n")
    built = subprocess.run(
        ["clang", "-target", "x86_64-apple-macos11", "-isysroot", sdkp, src, "-o", probe],
        capture_output=True,
    )
    if built.returncode == 0 and subprocess.run([probe], capture_output=True).returncode == 42:
        arches.append("x86_64")
    else:
        print("skipping: x86-64 images cannot run here (no Rosetta) — arm64 only")
    only = sys.argv[sys.argv.index("--arch") + 1] if "--arch" in sys.argv else None
    if only:
        if only not in arches:
            print(f"skipping: --arch {only} is not runnable on this host")
            print("skipping: this is a loud skip, not a pass: no folded programs were run")
            return 0
        arches = [only]

    rng = random.Random(seed)
    root = tempfile.mkdtemp(prefix="bald-icfdiff-")
    bad = skipped = folded = 0
    per_arch = {a: [0, 0] for a in arches}  # arch -> [compared, folded]
    for it in range(iters):
        d = os.path.join(root, f"it{it}")
        os.makedirs(d, exist_ok=True)
        use_cxx = rng.random() < 0.5
        arch = rng.choice(arches)
        srcs = gen_program(rng, d, use_cxx)
        cc = "clang++" if use_cxx else "clang"
        # -isysroot: an explicit -target finds no SDK headers on its own.
        base = [cc, "-target", f"{arch}-apple-macos11", "-isysroot", sdkp]
        opt = rng.choice(["-O0", "-O1", "-O2"])
        objs, ok = [], True
        for s in srcs:
            o = os.path.join(d, s.rsplit(".", 1)[0] + ".o")
            if subprocess.run(base + [opt, "-c", s, "-o", o], cwd=d, capture_output=True).returncode != 0:
                ok = False
                break
            objs.append(o)
        if not ok:
            skipped += 1
            continue

        libs = ["-lSystem", "-L", f"{sdkp}/usr/lib"] + (["-lc++"] if use_cxx else [])
        results = {}
        for label, extra in (("plain", []), ("icf", ["--icf=all"])):
            out = os.path.join(d, f"{label}.out")
            r = subprocess.run(
                [bald, "--no-fork"] + extra + ["-o", out] + objs + libs, capture_output=True
            )
            if r.returncode != 0:
                print(f"[{it}] bald FAILED ({label}, {arch}, {opt}, "
                      f"{'c++' if use_cxx else 'c'})\n"
                      f"     {r.stderr.decode('utf8', 'replace')[:200]}")
                results = None
                bad += 1
                break
            run = subprocess.run([out], capture_output=True, timeout=30)
            results[label] = (run.returncode, run.stdout, text_size(out))
        if not results:
            keep = True
            continue

        (prc, pout, psz), (irc, iout, isz) = results["plain"], results["icf"]
        if prc != irc or pout != iout:
            bad += 1
            keep = True
            print(f"[{it}] BEHAVIOUR DIFFERS ({arch}, {opt}, "
                  f"{'c++' if use_cxx else 'c'}), inputs in {d}")
            print(f"     plain: exit {prc} out {pout[:60]!r}")
            print(f"     icf:   exit {irc} out {iout[:60]!r}")
            continue
        per_arch[arch][0] += 1
        if psz is not None and isz is not None and isz < psz:
            folded += 1
            per_arch[arch][1] += 1

    if not keep:
        shutil.rmtree(root, ignore_errors=True)
    print()
    ran = iters - skipped
    print(f"done: {ran - bad}/{ran} programs behaved identically with and without --icf=all")
    # A run where nothing ever folded would pass while testing nothing.
    print(f"      {folded}/{ran} actually got smaller (i.e. something was folded)")
    for a in arches:
        ran_a, fold_a = per_arch[a]
        print(f"      {a}: {ran_a} compared, {fold_a} folded")
        # Per-arch, not just overall: arm64 folding while x86-64 never does
        # would otherwise read as a pass.
        if ran_a and fold_a == 0:
            print(f"FAILED: nothing folded on {a} — that architecture proved nothing")
            return 1
    if ran and folded == 0:
        print("FAILED: no program folded anything — this proved nothing")
        return 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
