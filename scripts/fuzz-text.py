#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fuzz bald's text parsers: --version-script (version_script.rs) and the
GROUP/INPUT linker-script subset (input.rs). Flags panic/signal/hang.

Usage:  uv run --script scripts/fuzz-text.py [seconds] [random-seed]
"""

from fuzz_support import finish_mutations, mutation_settings, record_crash
from fuzz_support import run_crash_command
import os, sys, random, subprocess, tempfile, time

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
    return run_crash_command(cmd, cleanup=(path, outp), cwd=WORK, encoded_signals=False)


def main():
    budget = mutation_settings(BALD, sys.argv)
    lib = build_corpus()
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        if random.random() < 0.7:
            kind, data = "vs", random.choice(VS_SEEDS)
        else:
            kind, data = "ls", random.choice(LS_SEEDS)
        v, err = run(kind, mutate(data), lib)
        n += 1
        if record_crash(seen, v, err) is not None:
            print(f"[{n}] {kind} {v}: {err[:110]!r}")
    sys.exit(finish_mutations(n, seen, WORK))


if __name__ == "__main__":
    main()
