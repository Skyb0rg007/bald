#!/usr/bin/env python3
"""Semantic ELF fuzzer: keep the object parseable (section headers intact) but
corrupt relocation entries (type / offset / addend) and symbol values, driving
bald's relocation-apply, GOT/PLT, and TLS-relaxation logic with adversarial-but-
valid input — the paths a purely structural fuzzer rarely reaches because its
mutations fail at parse. Flags panic/signal/hang.

Usage:  python3 scripts/fuzz-semantic.py [seconds] [random-seed]
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-semfuzz-")
CR = os.path.join(WORK, "crashes"); os.makedirs(CR, exist_ok=True)

# A TU rich in relocation kinds: TLS (TLSGD/GOTTPOFF), GOT (REX_GOTPCRELX),
# PLT calls (PLT32), absolute (R_X86_64_64), and a merge string.
SRC = """
__thread int tls_a = 1;
__thread int tls_b;
extern int ext_data;
extern int ext_fn(int);
extern __thread int ext_tls;
int use_tls(void){ return tls_a + tls_b + ext_tls; }
int use_got(void){ return ext_data + ext_fn(tls_a); }
int (*fp)(int) = ext_fn;
const char *msg = "sem string for merge";
"""

SHT_SYMTAB = 2
SHT_RELA = 4
RTYPES = [0, 1, 2, 4, 9, 10, 11, 17, 18, 19, 20, 21, 22, 23, 24, 41, 42, 0xff, 0x1000]


def build_corpus():
    c = os.path.join(WORK, "s.c")
    open(c, "w").write(SRC)
    seeds = {}
    for name, flags in [("s_pic.o", ["-fpic"]), ("s_np.o", ["-fno-pic"])]:
        o = os.path.join(WORK, name)
        if subprocess.run(["cc", "-O2", *flags, "-c", "-o", o, c],
                          capture_output=True).returncode == 0:
            seeds[name] = open(o, "rb").read()
    open(os.path.join(WORK, "m.c"), "w").write(
        "extern int use_tls(void);int main(void){return use_tls();}\n")
    subprocess.run(["cc", "-O2", "-fpic", "-c", "-o", os.path.join(WORK, "m.o"),
                    os.path.join(WORK, "m.c")], check=True)
    return seeds, os.path.join(WORK, "m.o")


def sections(b):
    if len(b) < 64 or b[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", b, 0x28)[0]
    e_shent = struct.unpack_from("<H", b, 0x3a)[0]
    e_shnum = struct.unpack_from("<H", b, 0x3c)[0]
    out = []
    for i in range(e_shnum):
        base = e_shoff + i * e_shent
        if base + 64 > len(b):
            break
        out.append((struct.unpack_from("<I", b, base + 4)[0],
                    struct.unpack_from("<Q", b, base + 0x18)[0],
                    struct.unpack_from("<Q", b, base + 0x20)[0]))
    return out


def mutate(data):
    b = bytearray(data)
    secs = sections(b)
    if not secs:
        b[random.randrange(len(b))] = random.randrange(256)
        return bytes(b)
    relas = [(o, s) for (t, o, s) in secs if t == SHT_RELA and s]
    syms = [(o, s) for (t, o, s) in secs if t == SHT_SYMTAB and s]
    for _ in range(random.randint(1, 4)):
        if relas and random.random() < 0.7:
            off, size = random.choice(relas)
            nent = size // 24
            if nent == 0:
                continue
            e = off + random.randrange(nent) * 24
            if e + 24 > len(b):
                continue
            what = random.random()
            if what < 0.4:  # reloc type (keep sym index)
                info = struct.unpack_from("<Q", b, e + 8)[0]
                struct.pack_into("<Q", b, e + 8,
                                 (info & 0xffffffff00000000) | random.choice(RTYPES))
            elif what < 0.7:  # r_offset (patch site) — boundary values
                struct.pack_into("<Q", b, e,
                                 random.choice([0, 1, 2, 3, 4, 0x10, 0xffffffff, size]))
            else:  # r_addend
                struct.pack_into("<q", b, e + 16,
                                 random.choice([0, -1, 1 << 31, -(1 << 31), 1 << 62]))
        elif syms:
            off, size = random.choice(syms)
            nent = size // 24
            if nent == 0:
                continue
            s = off + random.randrange(nent) * 24
            if s + 24 > len(b):
                continue
            f = random.random()
            if f < 0.4:  # st_value
                struct.pack_into("<Q", b, s + 8,
                                 random.choice([0, 1, 1 << 31, 1 << 63, (1 << 64) - 1]))
            elif f < 0.7:  # st_info
                b[s + 4] = random.randrange(256)
            else:  # st_other
                b[s + 5] = random.randrange(256)
        else:
            b[random.randrange(len(b))] = random.randrange(256)
    return bytes(b)


MODES = [["-shared", "@IN@"], ["@IN@", "@GOOD@"], ["-shared", "@IN@", "@GOOD@"],
         ["-pie", "@IN@"], ["@IN@"]]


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


def main():
    budget = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first ({BALD} missing)")
    seeds, good = build_corpus()
    if not seeds:
        print("skipping: no corpus could be built")
        shutil.rmtree(WORK, ignore_errors=True)
        return
    names = list(seeds)
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        m = mutate(seeds[random.choice(names)])
        v, err = classify(random.choice(MODES), m, good)
        n += 1
        if v:
            key = (v, err[:90])
            if key not in seen:
                sig = hashlib.sha1(m).hexdigest()[:12]
                seen[key] = sig
                fn = os.path.join(CR, f"{v}_{sig}.bin")
                open(fn, "wb").write(m)
                print(f"[{n}] {v}: {fn}\n     {err[:120]!r}")
    print(f"\n{n} runs, {len(seen)} findings" + (" — clean" if not seen else ""))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if seen else 0)


if __name__ == "__main__":
    main()
