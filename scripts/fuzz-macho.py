#!/usr/bin/env python3
"""Mutation fuzzer for bald's Mach-O reader (macho_input.rs / macho_layout.rs).

Feeds malformed arm64/x86-64 Mach-O objects and dylibs to the release binary
and flags any run that crashes (signal), panics (Rust unwind, exit 101), or
hangs. Builds its own corpus with clang's Apple cross target; skips cleanly if
that target is unavailable.

Usage:  python3 scripts/fuzz-macho.py [seconds] [random-seed]
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-machofuzz-")
CRASH_DIR = os.path.join(WORK, "crashes")
os.makedirs(CRASH_DIR, exist_ok=True)

SRC = "extern int ext(int);\n__thread int tv = 3;\nint cv;\n" \
      "static int helper(int x){ return x*3; }\n" \
      "int f(int x){ return ext(helper(x)) + cv + tv; }\n" \
      "const char *s = \"macho corpus string\";\nint arr[8] = {1,2,3,4};\n"


def build_corpus():
    cpath = os.path.join(WORK, "m.c")
    open(cpath, "w").write(SRC)  # no #include: Linux headers break the Apple target
    seeds = {}
    for name, tgt in [("m_arm64.o", "arm64-apple-macos11"),
                      ("m_x86.o", "x86_64-apple-macos11")]:
        o = os.path.join(WORK, name)
        r = subprocess.run(["clang", "-target", tgt, "-O1", "-c", cpath, "-o", o],
                           capture_output=True)
        if r.returncode == 0 and os.path.exists(o):
            seeds[name] = open(o, "rb").read()
    return seeds, os.path.join(WORK, "m_arm64.o")


INT = [0, 1, 2, 0x7f, 0x80, 0xff, 0xffff, 0x7fffffff, 0x80000000,
       0xffffffff, 0xffffffffffffffff]


def mutate(data):
    b = bytearray(data)
    if len(b) < 32:
        return bytes(b)
    r = random.random()
    if r < 0.35:
        for _ in range(random.randint(1, 10)):
            b[random.randrange(len(b))] = random.randrange(256)
    elif r < 0.5:
        b = b[:random.randrange(1, len(b))]
    elif r < 0.6:
        i = random.randrange(len(b)); j = min(len(b), i + random.randrange(1, 96))
        for k in range(i, j):
            b[k] = 0
    else:
        # Corrupt a word in the load-command region and the header counts.
        try:
            off = 32 + random.randrange(0, max(1, min(len(b) - 36, 400)))
            struct.pack_into("<I", b, off, random.choice(INT) & 0xffffffff)
            if random.random() < 0.3:
                struct.pack_into("<I", b, 16, random.choice(INT) & 0xffffffff)  # ncmds
            if random.random() < 0.3:
                struct.pack_into("<I", b, 20, random.choice(INT) & 0xffffffff)  # sizeofcmds
        except Exception:
            b[random.randrange(len(b))] = random.randrange(256)
    return bytes(b)


def classify(args, data, good):
    with tempfile.NamedTemporaryFile(suffix=".o", delete=False, dir=WORK) as f:
        f.write(data); path = f.name
    outp = os.path.join(WORK, "out.bin")
    cmd = [BALD, "--no-fork", "-o", outp] + [
        {"@IN@": path, "@GOOD@": good}.get(a, a) for a in args]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=10)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired:
        rc, err = "T", b""
    finally:
        for p in (path, outp):
            try: os.unlink(p)
            except OSError: pass
    if rc == "T":
        return "HANG", b""
    if isinstance(rc, int) and rc < 0:
        return f"SIGNAL{-rc}", err
    if rc == 101 or b"panicked" in err:
        return "PANIC", err
    if isinstance(rc, int) and rc > 128:
        return f"SIGNAL{rc-128}", err
    return None, err


MODES = [["-arch", "arm64", "-dylib", "@IN@"],
         ["-arch", "arm64", "@IN@", "@GOOD@"],
         ["-arch", "x86_64", "-dylib", "@IN@"],
         ["-arch", "arm64", "@IN@"]]


def main():
    budget = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first: cargo build --release ({BALD} missing)")
    seeds, good = build_corpus()
    if not seeds:
        print("skipping: clang Apple cross target not available")
        shutil.rmtree(WORK, ignore_errors=True)
        return
    names = list(seeds)
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        m = mutate(seeds[random.choice(names)])
        verdict, err = classify(random.choice(MODES), m, good)
        n += 1
        if verdict:
            key = (verdict, err[:80])
            if key not in seen:
                sig = hashlib.sha1(m).hexdigest()[:12]
                seen[key] = sig
                fn = os.path.join(CRASH_DIR, f"{verdict}_{sig}.bin")
                open(fn, "wb").write(m)
                print(f"[{n}] {verdict}: {fn}\n     {err[:120]!r}")
    print(f"\n{n} runs in {budget:.0f}s, {len(seen)} distinct findings")
    if not seen:
        print("clean: no crashes, panics, or hangs")
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if seen else 0)


if __name__ == "__main__":
    main()
