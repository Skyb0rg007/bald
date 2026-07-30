#!/usr/bin/env python3
"""Mutation fuzzer for bald's COFF/PE reader (bald-coff, bald-pe-write).

Feeds malformed COFF objects to the release binary and flags any run that
crashes (signal), panics (Rust unwind, exit 101), or hangs. A linker must
reject bad input with a clean error and never do any of those.

Round 161 audited the 158 panic-capable sites and found the fuzzers covered
ELF (fuzz.py, fuzz-semantic, fuzz-archive, fuzz-dso, fuzz-text) and Mach-O
(fuzz-macho, fuzz-macho-semantic) — and nothing at all covered COFF, which is
the NEWEST reader and therefore the least walked. This closes that gap.

Usage:  python3 scripts/fuzz-coff.py [seconds] [random-seed]

Needs clang with the MSVC target to build its corpus (the same requirement
tests/pe.rs has); skips loudly without it. Import libraries are NOT covered —
that needs llvm-dlltool, which this box lacks — so the short-import record
parser and the .idata synthesiser remain unfuzzed. A loud gap, not a silent
one.
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-fuzzcoff-")
CRASH_DIR = os.path.join(WORK, "crashes")
os.makedirs(CRASH_DIR, exist_ok=True)

SRC = """
__declspec(dllexport) int exported_v = 3;
extern int ext_fn(int);
static int helper(int x){ return x*2+1; }
int twin_a(int x){ return x*7+3; }
int twin_b(int x){ return x*7+3; }
const char *msg = "corpus string for the merge section";
int arr[8] = {1,2,3};
__declspec(thread) int tls_v = 5;
int mainCRTStartup(void){ return helper(ext_fn(2)) + twin_a(1) + twin_b(1); }
"""


def build_corpus():
    src = os.path.join(WORK, "a.c")
    open(src, "w").write(SRC)
    seeds, good = {}, None
    for tag, target in [("x64", "x86_64-pc-windows-msvc"),
                        ("a64", "aarch64-pc-windows-msvc")]:
        o = os.path.join(WORK, f"obj_{tag}.obj")
        r = subprocess.run(["clang", f"--target={target}", "-O1", "-c", src, "-o", o],
                           capture_output=True)
        if r.returncode == 0 and os.path.exists(o):
            seeds[f"obj_{tag}.obj"] = open(o, "rb").read()
            if tag == "x64":
                good = o
    return seeds, good


INTERESTING = [0, 1, 2, 0x7f, 0x80, 0xff, 0xffff, 0x7fffffff, 0x80000000,
               0xffffffff]


def mutate(data):
    """Byte noise, truncation, and COFF-structure-aware field corruption.

    The structured arm is the one that matters: NumberOfSections,
    PointerToSymbolTable/NumberOfSymbols, and each section header's
    SizeOfRawData / PointerToRawData / PointerToRelocations /
    NumberOfRelocations are exactly the fields a reader turns into slice
    ranges, which is where an unchecked range panics.
    """
    b = bytearray(data)
    if len(b) < 64:
        return bytes(b)
    r = random.random()
    if r < 0.30:
        for _ in range(random.randint(1, 12)):
            b[random.randrange(len(b))] = random.randrange(256)
    elif r < 0.45:
        b = b[:random.randrange(1, len(b))]
    elif r < 0.55:
        i = random.randrange(len(b)); j = min(len(b), i + random.randrange(1, 128))
        for k in range(i, j):
            b[k] = 0
    else:
        try:
            nsec = struct.unpack_from("<H", b, 2)[0]
            opt = struct.unpack_from("<H", b, 16)[0]
            val = random.choice(INTERESTING)
            what = random.random()
            if what < 0.12:                      # NumberOfSections
                struct.pack_into("<H", b, 2, val & 0xffff)
            elif what < 0.24:                    # PointerToSymbolTable
                struct.pack_into("<I", b, 8, val & 0xffffffff)
            elif what < 0.36:                    # NumberOfSymbols
                struct.pack_into("<I", b, 12, val & 0xffffffff)
            elif what < 0.44:                    # SizeOfOptionalHeader
                struct.pack_into("<H", b, 16, val & 0xffff)
            elif what < 0.52:                    # Machine (format dispatch)
                struct.pack_into("<H", b, 0, val & 0xffff)
            elif nsec and 20 + opt + nsec * 40 <= len(b):
                si = random.randrange(nsec)
                base = 20 + opt + si * 40
                field, size = random.choice([
                    (8, 4),    # VirtualSize
                    (12, 4),   # VirtualAddress
                    (16, 4),   # SizeOfRawData
                    (20, 4),   # PointerToRawData
                    (24, 4),   # PointerToRelocations
                    (32, 2),   # NumberOfRelocations
                    (36, 4),   # Characteristics
                ])
                fmt = {2: "<H", 4: "<I"}[size]
                struct.pack_into(fmt, b, base + field, val & ((1 << (size * 8)) - 1))
        except Exception:
            b[random.randrange(len(b))] = random.randrange(256)
    return bytes(b)


def classify(args, data):
    with tempfile.NamedTemporaryFile(suffix=".obj", delete=False, dir=WORK) as f:
        f.write(data); path = f.name
    outp = os.path.join(WORK, "out.exe")
    cmd = [BALD, "--no-fork", "-e", "mainCRTStartup", "-o", outp] + \
          [a if a != "@IN@" else path for a in args]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=10)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired:
        rc, err = "TIMEOUT", b""
    finally:
        for p in (path, outp):
            try: os.unlink(p)
            except OSError: pass
    if rc == "TIMEOUT":
        return "HANG", b""
    # Panic before signal: an aborting panic would otherwise be filed as a
    # signal and the two failure classes would stop being distinguishable
    # (round 161 — the reason panic = "abort" was rejected).
    if b"panicked" in err:
        return "PANIC", err
    if isinstance(rc, int) and rc < 0:
        return f"SIGNAL{-rc}", err
    if rc == 101:
        return "PANIC", err
    if isinstance(rc, int) and rc > 128:
        return f"SIGNAL{rc-128}", err
    return None, err


def main():
    budget = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first: cargo build --release ({BALD} missing)")
    seeds, good = build_corpus()
    if not seeds:
        print("skipping: clang cannot emit COFF for *-pc-windows-msvc here")
        print("skipping: this is a loud skip, not a pass: the COFF reader was NOT fuzzed")
        sys.exit(0)
    modes = [["@IN@"], ["-shared", "@IN@"], ["--subsystem", "console", "@IN@"]]
    if good:
        modes += [["@IN@", good], ["--subsystem", "windows", "@IN@", good]]
    names = list(seeds)
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        m = mutate(seeds[random.choice(names)])
        verdict, err = classify(random.choice(modes), m)
        n += 1
        if verdict:
            key = (verdict, err[:80])
            if key not in seen:
                sig = hashlib.sha1(m).hexdigest()[:12]
                seen[key] = sig
                fn = os.path.join(CRASH_DIR, f"{verdict}_{sig}.bin")
                open(fn, "wb").write(m)
                print(f"[{n}] {verdict}: {fn}\n     {err[:160]!r}")
    print(f"\n{n} runs in {budget:.0f}s, {len(seen)} distinct findings")
    if not seen:
        print("clean: no crashes, panics, or hangs")
    else:
        print(f"crash inputs preserved in {CRASH_DIR}")
        sys.exit(1)
    shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
