#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Mutation fuzzer for bald's input parsing.

Feeds malformed ELF objects/archives/shared-objects to the release binary and
flags any run that crashes (signal), panics (Rust unwind, exit 101), or hangs.
A linker must reject bad input with a clean error and never do any of those.

Usage:  uv run --script scripts/fuzz.py [seconds] [random-seed]

Builds its own corpus with the system compiler on first run.
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-fuzz-")
CRASH_DIR = os.path.join(WORK, "crashes")
os.makedirs(CRASH_DIR, exist_ok=True)


def build_corpus():
    cc = shutil.which("cc") or "cc"
    src = os.path.join(WORK, "a.c")
    open(src, "w").write(
        "__thread int tls_v = 7;\n"
        "int common_v;\n"
        "extern int ext_fn(int);\n"
        "int helper(int x){ return ext_fn(x) + x*2; }\n"
        "const char *msg = \"corpus string for the merge section\";\n"
        "int arr[10] = {1,2,3};\n"
        # ICF fold fodder: identical twins + a distinct one + a string
        # literal reference, so a mutant exercises the fold refinement,
        # FDE, and merge-fragment walkers.
        "int twin_a(int x){ return x*7+3; }\n"
        "int twin_b(int x){ return x*7+3; }\n"
        "int twin_c(int x){ return x*9+1; }\n"
        "extern int use_str(const char*);\n"
        "int refs_a(void){ return use_str(\"icf literal one\"); }\n"
        "int refs_b(void){ return use_str(\"icf literal one\"); }\n"
    )
    seeds = {}
    for name, flags in [("pic", ["-fpic"]), ("np", ["-fno-pic"])]:
        o = os.path.join(WORK, f"obj_{name}.o")
        subprocess.run([cc, "-c", *flags, "-o", o, src], check=True)
        seeds[f"obj_{name}.o"] = open(o, "rb").read()
    ar = os.path.join(WORK, "lib.a")
    subprocess.run(["ar", "rcs", ar,
                    os.path.join(WORK, "obj_pic.o"),
                    os.path.join(WORK, "obj_np.o")], check=True)
    seeds["lib.a"] = open(ar, "rb").read()
    so = os.path.join(WORK, "lib.so")
    subprocess.run([cc, "-shared", "-fpic", "-o", so, src], check=False)
    if os.path.exists(so):
        seeds["lib.so"] = open(so, "rb").read()
    return seeds, os.path.join(WORK, "obj_np.o")


INTERESTING = [0, 1, 2, 0x7f, 0x80, 0xff, 0xffff, 0x7fffffff, 0x80000000,
               0xffffffff, 0xfffffffffffffff, 0xffffffffffffffff]


def mutate(data):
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
            e_shoff = struct.unpack_from("<Q", b, 0x28)[0]
            e_shentsize = struct.unpack_from("<H", b, 0x3a)[0]
            e_shnum = struct.unpack_from("<H", b, 0x3c)[0]
            val = random.choice(INTERESTING)
            what = random.random()
            if what < 0.15:
                struct.pack_into("<Q", b, 0x28, val & 0xffffffffffffffff)
            elif what < 0.3:
                struct.pack_into("<H", b, 0x3c, val & 0xffff)
            elif what < 0.4:
                struct.pack_into("<H", b, 0x38, val & 0xffff)
            elif e_shentsize and e_shnum and e_shoff + e_shentsize * e_shnum <= len(b):
                si = random.randrange(e_shnum)
                base = e_shoff + si * e_shentsize
                field, size = random.choice([
                    (0x04, 4), (0x08, 8), (0x18, 8), (0x20, 8),
                    (0x28, 4), (0x2c, 4), (0x38, 8)])
                fmt = {4: "<I", 8: "<Q"}[size]
                struct.pack_into(fmt, b, base + field, val & ((1 << (size * 8)) - 1))
        except Exception:
            b[random.randrange(len(b))] = random.randrange(256)
    return bytes(b)


def classify(args, data):
    with tempfile.NamedTemporaryFile(suffix=".o", delete=False, dir=WORK) as f:
        f.write(data); path = f.name
    outp = os.path.join(WORK, "out.bin")
    cmd = [BALD, "--no-fork", "-o", outp] + [a if a != "@IN@" else path for a in args]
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
    if isinstance(rc, int) and rc < 0:
        return f"SIGNAL{-rc}", err
    if rc == 101 or b"panicked" in err:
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
    # --icf=all/safe route mutants through the ICF parsers (fde_index,
    # merge_fragment, addrsig ULEB decoder — hand-rolled walkers over
    # attacker-controlled .eh_frame / merge / SHT_LLVM_ADDRSIG bytes).
    modes = [["@IN@"], ["@IN@", good], ["-shared", "@IN@"],
             ["--icf=all", "@IN@", good], ["--icf=safe", "@IN@", good],
             ["--icf=all", "-shared", "@IN@"]]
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
                print(f"[{n}] {verdict}: {fn}\n     {err[:120]!r}")
    print(f"\n{n} runs in {budget:.0f}s, {len(seen)} distinct findings")
    if not seen:
        print("clean: no crashes, panics, or hangs")
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if seen else 0)


if __name__ == "__main__":
    main()
