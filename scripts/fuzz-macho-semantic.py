#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Semantic Mach-O fuzzer: keep the object parseable but corrupt relocation
packed fields (type / length / pcrel / extern) and r_address, plus symbol
values, to drive apply_relocs_arm64 / apply_relocs_x86_64. Builds its own corpus
with clang's Apple cross target; skips cleanly if unavailable.

Usage:  uv run --script scripts/fuzz-macho-semantic.py [seconds] [random-seed]
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-msemfuzz-")
CR = os.path.join(WORK, "crashes"); os.makedirs(CR, exist_ok=True)

SRC = ("extern int ext_fn(int);\nextern int ext_data;\n__thread int tv = 1;\n"
       "static int loc(int x){ return x*3; }\n"
       "int a(int x){ return ext_fn(loc(x)) + ext_data + tv; }\n"
       "long (*fp)(void) = (long(*)(void))a;\n"
       "const char *s = \"msem string\";\nlong arr[4] = {1,2,3,4};\n")

def build_corpus():
    c = os.path.join(WORK, "s.c"); open(c, "w").write(SRC)
    seeds = {}
    for name, tgt in [("s_arm64.o","arm64-apple-macos11"), ("s_x86.o","x86_64-apple-macos11")]:
        o = os.path.join(WORK, name)
        if subprocess.run(["clang","-target",tgt,"-O1","-c","-o",o,c], capture_output=True).returncode == 0:
            seeds[name] = open(o, "rb").read()
    mc = os.path.join(WORK, "m.c")
    open(mc, "w").write("extern int a(int);int main(void){return a(1);}\n")
    good = os.path.join(WORK, "m_arm64.o")
    subprocess.run(["clang","-target","arm64-apple-macos11","-O1","-c","-o",good,mc], capture_output=True)
    return seeds, good

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2

def reloc_arrays(b):
    """(reloff, nreloc) for each section, plus (symoff, nsyms) for the symtab."""
    if len(b) < 32: return [], (0, 0)
    ncmds = struct.unpack_from("<I", b, 16)[0]
    off = 32; relocs = []; sym = (0, 0)
    for _ in range(min(ncmds, 10000)):
        if off + 8 > len(b): break
        cmd, cmdsize = struct.unpack_from("<II", b, off)
        if cmdsize < 8 or off + cmdsize > len(b): break
        if cmd == LC_SEGMENT_64 and off + 72 <= len(b):
            nsects = struct.unpack_from("<I", b, off + 64)[0]
            so = off + 72
            for _ in range(min(nsects, 1000)):
                if so + 80 > len(b): break
                reloff, nreloc = struct.unpack_from("<II", b, so + 64)
                if nreloc: relocs.append((reloff, nreloc))
                so += 80
        elif cmd == LC_SYMTAB and off + 24 <= len(b):
            symoff, nsyms = struct.unpack_from("<II", b, off + 8)
            sym = (symoff, nsyms)
        off += cmdsize
    return relocs, sym

def mutate(data):
    b = bytearray(data)
    relocs, (symoff, nsyms) = reloc_arrays(b)
    for _ in range(random.randint(1, 4)):
        if relocs and random.random() < 0.75:
            reloff, nreloc = random.choice(relocs)
            e = reloff + random.randrange(nreloc) * 8
            if e + 8 > len(b): continue
            what = random.random()
            if what < 0.35:  # r_address (first 4 bytes)
                struct.pack_into("<i", b, e, random.choice([0, 1, 2, 4, -1, 0x7fffffff, -0x80000000]))
            else:
                packed = struct.unpack_from("<I", b, e + 4)[0]
                symnum = packed & 0xffffff
                pcrel = (packed >> 24) & 1
                length = (packed >> 25) & 3
                extern = (packed >> 27) & 1
                rtype = (packed >> 28) & 0xf
                w = random.random()
                if w < 0.4: rtype = random.randrange(16)
                elif w < 0.7: length = random.randrange(4)
                elif w < 0.85: pcrel ^= 1
                else: extern ^= 1
                packed = (symnum & 0xffffff) | (pcrel << 24) | (length << 25) | (extern << 27) | (rtype << 28)
                struct.pack_into("<I", b, e + 4, packed)
        elif nsyms:
            s = symoff + random.randrange(nsyms) * 16
            if s + 16 > len(b): continue
            # nlist_64: n_strx(4) n_type(1) n_sect(1) n_desc(2) n_value(8)
            f = random.random()
            if f < 0.5:
                struct.pack_into("<Q", b, s + 8, random.choice([0, 1, 1<<31, 1<<63, (1<<64)-1]))
            else:
                b[s + 4] = random.randrange(256)  # n_type
        else:
            b[random.randrange(len(b))] = random.randrange(256)
    return bytes(b)

MODES = [["-arch","arm64","-dylib","@IN@"], ["-arch","arm64","@IN@","@GOOD@"],
         ["-arch","x86_64","-dylib","@IN@"], ["-arch","arm64","@IN@"]]

def classify(args, data):
    with tempfile.NamedTemporaryFile(suffix=".o", delete=False, dir=WORK) as f:
        f.write(data); path = f.name
    outp = os.path.join(WORK, "out.bin")
    cmd = [BALD,"--no-fork","-o",outp] + [{"@IN@":path,"@GOOD@":GOOD}.get(a,a) for a in args]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=10); rc,err=r.returncode,r.stderr
    except subprocess.TimeoutExpired: rc,err="T",b""
    finally:
        for p in (path,outp):
            try: os.unlink(p)
            except OSError: pass
    if rc=="T": return "HANG",b""
    if isinstance(rc,int) and rc<0: return f"SIGNAL{-rc}",err
    if rc==101 or b"panicked" in err: return "PANIC",err
    if isinstance(rc,int) and rc>128: return f"SIGNAL{rc-128}",err
    return None,err

def main():
    budget = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 0)
    if not os.path.exists(BALD):
        sys.exit(f"build the release binary first ({BALD} missing)")
    global SEEDS, GOOD
    SEEDS, GOOD = build_corpus()
    if not SEEDS:
        print("skipping: clang Apple cross target not available")
        shutil.rmtree(WORK, ignore_errors=True); return
    names = list(SEEDS); t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        m = mutate(SEEDS[random.choice(names)]); v, err = classify(random.choice(MODES), m); n += 1
        if v:
            key = (v, err[:90])
            if key not in seen:
                sig = hashlib.sha1(m).hexdigest()[:12]; seen[key] = sig
                open(os.path.join(CR, f"{v}_{sig}.bin"), "wb").write(m)
                print(f"[{n}] {v}: {err[:110]!r}")
    print(f"\n{n} runs, {len(seen)} findings" + (" — clean" if not seen else ""))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if seen else 0)

if __name__ == "__main__":
    main()
