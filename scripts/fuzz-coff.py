#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Mutation fuzzer for bald's COFF/PE reader (bald-coff, bald-pe-write).

Feeds malformed COFF objects AND malformed import libraries to the release
binary and flags any run that crashes (signal), panics (Rust unwind, exit
101), or hangs. A linker must reject bad input with a clean error and never do
any of those.

Round 161 audited the 158 panic-capable sites and found the fuzzers covered
ELF (fuzz.py, fuzz-semantic, fuzz-archive, fuzz-dso, fuzz-text) and Mach-O
(fuzz-macho, fuzz-macho-semantic) — and nothing at all covered COFF, which is
the NEWEST reader and therefore the least walked. This closes that gap.

Two input shapes, because they reach different parsers:

  objects (.obj)  section headers, symbol table, relocations, COMDAT
  imports (.lib)  ar member walk, the first linker member's symbol index,
                  short-import records, and the .idata synthesiser that turns
                  them into an import directory

The import arm needs llvm-dlltool to build its seed and a REAL importing
object to link against, or the import path is never entered and the .lib is
just an archive nobody reads. Both arms skip loudly when their tools are
missing rather than passing silently.

Usage:  uv run --script scripts/fuzz-coff.py [seconds] [random-seed]
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald" + (".exe" if os.name == "nt" else ""))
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


# Source that actually references imports, so linking it against the .lib
# exercises the import directory rather than ignoring the library.
IMP_SRC = """
__declspec(dllimport) void ExitProcess(unsigned);
__declspec(dllimport) int  GetStdHandle(int);
int mainCRTStartup(void){ int h = GetStdHandle(-11); ExitProcess(h); return 0; }
"""


def build_corpus():
    """Returns (seeds, good_obj, good_lib). `seeds` maps name -> (bytes, kind)."""
    src = os.path.join(WORK, "a.c")
    open(src, "w").write(SRC)
    seeds, good = {}, None
    for tag, target in [("x64", "x86_64-pc-windows-msvc"),
                        ("a64", "aarch64-pc-windows-msvc")]:
        o = os.path.join(WORK, f"obj_{tag}.obj")
        r = subprocess.run(["clang", f"--target={target}", "-O1", "-c", src, "-o", o],
                           capture_output=True)
        if r.returncode == 0 and os.path.exists(o):
            seeds[f"obj_{tag}.obj"] = (open(o, "rb").read(), "obj")
            if tag == "x64":
                good = o

    # Import-library arm: a .def -> .lib via llvm-dlltool, plus an object that
    # imports from it. Without BOTH, a mutated .lib is never actually read.
    good_lib = None
    imp_src = os.path.join(WORK, "imp.c")
    open(imp_src, "w").write(IMP_SRC)
    imp_obj = os.path.join(WORK, "imp.obj")
    d = os.path.join(WORK, "k32.def")
    open(d, "w").write("LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nGetStdHandle\nWriteFile\n")
    lib = os.path.join(WORK, "k32.lib")
    ok_lib = subprocess.run(["llvm-dlltool", "-m", "i386:x86-64", "-d", d, "-l", lib],
                            capture_output=True).returncode == 0
    ok_obj = subprocess.run(
        ["clang", "--target=x86_64-pc-windows-msvc", "-O1", "-c", imp_src, "-o", imp_obj],
        capture_output=True).returncode == 0
    if ok_lib and ok_obj and os.path.exists(lib):
        seeds["k32.lib"] = (open(lib, "rb").read(), "lib")
        good_lib = (lib, imp_obj)
    else:
        print("skipping: llvm-dlltool unavailable — import libraries NOT fuzzed")
    return seeds, good, good_lib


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


def ar_members(b):
    """Offsets of each ar member's 60-byte header, following the size field."""
    out, off = [], 8  # past "!<arch>\n"
    while off + 60 <= len(b):
        try:
            size = int(bytes(b[off + 48:off + 58]).decode("ascii", "replace").strip() or 0)
        except ValueError:
            break
        out.append((off, size))
        nxt = off + 60 + size + (size & 1)
        if nxt <= off:
            break
        off = nxt
    return out


def mutate_lib(data):
    """Archive- and short-import-aware mutation.

    The structured arm targets what the object arm cannot reach: the ASCII
    member sizes the ar walk trusts, the first linker member's big-endian
    symbol index, and the short-import records (magic 00 00 FF FF) whose
    size_of_data slices the name/dll strings out of the body.
    """
    b = bytearray(data)
    if len(b) < 64:
        return bytes(b)
    r = random.random()
    if r < 0.25:
        for _ in range(random.randint(1, 10)):
            b[random.randrange(len(b))] = random.randrange(256)
    elif r < 0.40:
        b = b[:random.randrange(1, len(b))]
    else:
        mem = ar_members(b)
        if not mem:
            b[random.randrange(len(b))] = random.randrange(256)
            return bytes(b)
        off, size = random.choice(mem)
        what = random.random()
        if what < 0.30:
            # ASCII size field: the ar walk's stride, and the body slice.
            val = random.choice(["4294967295", "-1", "999999999", "0", "18446744073709551615", "  x "])
            f = val.encode()[:10].ljust(10)
            b[off + 48:off + 58] = f
        elif what < 0.45:
            b[off:off + 16] = random.choice([b"/" + b" " * 15, b"//" + b" " * 14,
                                             b"/4294967295" + b" " * 5])
        else:
            body = off + 60
            if body + 20 <= len(b) and b[body:body + 4] == b"\x00\x00\xff\xff":
                pick = random.random()
                if pick < 0.4:      # size_of_data — slices name/dll out of body
                    struct.pack_into("<I", b, body + 12, random.choice(INTERESTING))
                elif pick < 0.7:    # type/name_type field
                    struct.pack_into("<H", b, body + 18, random.randrange(0x10000))
                else:               # ordinal/hint
                    struct.pack_into("<H", b, body + 16, random.randrange(0x10000))
            elif body + 8 <= len(b):
                # First linker member: BE symbol count, then BE offsets.
                struct.pack_into(">I", b, body, random.choice(INTERESTING))
    return bytes(b)


def classify(args, data, suffix=".obj"):
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False, dir=WORK) as f:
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
    if os.name == "nt" and isinstance(rc, int) and rc >= 0xC0000000:
        return f"EXCEPTION{rc:#x}", err  # Windows reports crashes as NTSTATUS
    if isinstance(rc, int) and rc > 128:
        return f"SIGNAL{rc-128}", err
    return None, err


def main():
    budget = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first: cargo build --release ({BALD} missing)")
    seeds, good, good_lib = build_corpus()
    if not seeds:
        print("skipping: clang cannot emit COFF for *-pc-windows-msvc here")
        print("skipping: this is a loud skip, not a pass: the COFF reader was NOT fuzzed")
        sys.exit(0)
    obj_modes = [["@IN@"], ["-shared", "@IN@"], ["--subsystem", "console", "@IN@"]]
    if good:
        obj_modes += [["@IN@", good], ["--subsystem", "windows", "@IN@", good]]
    # A mutated .lib is only meaningful next to an object that imports from it.
    lib_modes = []
    if good_lib:
        _, imp_obj = good_lib
        lib_modes = [[imp_obj, "@IN@"], ["--subsystem", "console", imp_obj, "@IN@"]]
    names = list(seeds)
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        name = random.choice(names)
        data, kind = seeds[name]
        if kind == "lib":
            m, modes, suffix = mutate_lib(data), lib_modes, ".lib"
        else:
            m, modes, suffix = mutate(data), obj_modes, ".obj"
        verdict, err = classify(random.choice(modes), m, suffix)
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
