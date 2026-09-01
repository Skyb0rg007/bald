#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fuzz bald's text parsers: --version-script (version_script.rs) and the
GROUP/INPUT linker-script subset (input.rs). Flags panic/signal/hang.

Usage:  uv run --script scripts/fuzz-text.py [seconds] [random-seed]
"""
import os, sys, random, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-textfuzz-")
CR = os.path.join(WORK, "crashes"); os.makedirs(CR, exist_ok=True)

VS_SEEDS = [
    b"LIBV_1.0 {\n global: a; b_*; c[0-9]*;\n local: *;\n};\n",
    b"{ global: a; local: *; };\n",
    b"V1 { global: a; }; V2 { global: b_impl; } V1;\n",
    b"/* c */ LIB { global:\n a;\n # line\n local: *; };\n",
    b'V1 { global: "a"; "b_*"; local: *; };\n',
    b"V1 { global: a*; }; V2 { global: b_*; local: [ac]*; *; } V1;\n",
]
LS_SEEDS = [b"GROUP ( lib.o )\n", b"INPUT(lib.o)\n",
            b"GROUP ( lib.o lib.o )\n", b"/* c */ INPUT ( lib.o )\n"]
LS_SEEDS += [
    b'OUTPUT_FORMAT("elf64-x86-64") GROUP(lib.o AS_NEEDED("lib.o"))\n',
    b"TARGET(elf64-x86-64) INPUT(GROUP(lib.o) AS_NEEDED(lib.o))\n",
]
TOKENS = [b"{", b"}", b";", b":", b"global", b"local", b"*", b"[", b"]", b"-",
          b"(", b")", b"GROUP", b"INPUT", b'"', b"\\", b"\n", b"a", b"/*", b"*/",
          b"AS_NEEDED", b"extern", b"C++", b"0", b"-l", b" "]


def build_corpus():
    cpath = os.path.join(WORK, "lib.c")
    open(cpath, "w").write("int a(void){return 1;}\nint b_impl(void){return 2;}\n"
                           "int c123(void){return 3;}\n")
    lib = os.path.join(WORK, "lib.o")
    subprocess.run(["cc", "-c", "-fpic", "-o", lib, cpath], check=True)
    return lib


def mutate(data):
    b = bytearray(data)
    for _ in range(random.randint(1, 6)):
        if not b:
            b = bytearray(b"{")
        r = random.random()
        if r < 0.3:
            b[random.randrange(len(b))] = random.randrange(256)
        elif r < 0.5:
            i = random.randrange(len(b))
            b[i:i] = random.choice(TOKENS)
        elif r < 0.65:
            b = b[:random.randrange(0, len(b) + 1)]
        elif r < 0.8:
            b += random.choice(TOKENS) * random.randint(50, 5000)
        else:
            i = random.randrange(len(b))
            b[i:i] = random.choice(TOKENS)
    return bytes(b)


def run(kind, data, lib):
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False, dir=WORK) as f:
        f.write(data); path = f.name
    outp = os.path.join(WORK, "out.bin")
    if kind == "vs":
        cmd = [BALD, "--no-fork", "-shared", "-o", outp, lib, f"--version-script={path}"]
    else:
        cmd = [BALD, "--no-fork", "-o", outp, path, lib]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=10, cwd=WORK)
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
    return None, err


def main():
    budget = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first ({BALD} missing)")
    lib = build_corpus()
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        if random.random() < 0.7:
            kind, data = "vs", random.choice(VS_SEEDS)
        else:
            kind, data = "ls", random.choice(LS_SEEDS)
        v, err = run(kind, mutate(data), lib)
        n += 1
        if v:
            key = (v, err[:80])
            if key not in seen:
                sig = hashlib.sha1(str(key).encode()).hexdigest()[:12]
                seen[key] = sig
                print(f"[{n}] {kind} {v}: {err[:110]!r}")
    print(f"\n{n} runs, {len(seen)} findings" + (" — clean" if not seen else ""))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if seen else 0)


if __name__ == "__main__":
    main()
