#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fuzz bald's shared-object reader and .eh_frame parser with structure-rich
seeds: a versioned DSO (.gnu.version_d / verdef), the system libc (a heavily
versioned DSO), and a C++ object carrying rich .eh_frame / .gcc_except_table /
COMDAT groups. Exercises dynamic.rs and eh_frame.rs. Flags panic/signal/hang.

Usage:  uv run --script scripts/fuzz-dso.py [seconds] [random-seed]
"""
import os, sys, random, struct, subprocess, tempfile, time, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
WORK = tempfile.mkdtemp(prefix="bald-dsofuzz-")
CR = os.path.join(WORK, "crashes"); os.makedirs(CR, exist_ok=True)

CPP = """
#include <stdexcept>
template<class T> T tw(T a){ return a + a; }
struct B { virtual ~B(){} virtual int f()=0; };
struct D : B { int f() override { return 7; } };
int risky(int x){ if(x<0) throw std::runtime_error("neg"); return tw(x); }
int run(){ D d; try { return risky(d.f()); } catch(const std::exception&e){ return -1; } }
"""


def build_corpus():
    seeds = {}
    cpp = os.path.join(WORK, "cpp.cpp")
    open(cpp, "w").write(CPP)
    o = os.path.join(WORK, "cpp.o")
    if subprocess.run(["c++", "-O1", "-c", cpp, "-o", o], capture_output=True).returncode == 0:
        seeds["cpp.o"] = open(o, "rb").read()
    # Versioned DSO (verdef).
    vc = os.path.join(WORK, "v.c")
    open(vc, "w").write("int pub(int x){return x+1;}\nint intern(int x){return x*2;}\n")
    vmap = os.path.join(WORK, "v.map")
    open(vmap, "w").write("LIBV_2.0 {\n global: pub;\n local: *;\n};\n")
    so = os.path.join(WORK, "libv.so")
    if subprocess.run(["cc", "-shared", "-fpic", f"-Wl,--version-script={vmap}",
                       "-Wl,-soname,libv.so.1", "-o", so, vc],
                      capture_output=True).returncode == 0:
        seeds["libv.so"] = open(so, "rb").read()
    # The system libc: a heavily versioned DSO (rich verneed/verdef + symbols).
    libc = subprocess.run(["cc", "-print-file-name=libc.so.6"],
                          capture_output=True, text=True).stdout.strip()
    if libc and os.path.exists(libc):
        seeds["libc.so"] = open(libc, "rb").read()
    # A user object referencing the DSOs so they are actually parsed.
    open(os.path.join(WORK, "m.c"), "w").write(
        "extern int pub(int);\nint puts(const char*);\n"
        "int main(void){ puts(\"x\"); return pub(1); }\n")
    subprocess.run(["cc", "-c", "-fpic", "-o", os.path.join(WORK, "m.o"),
                    os.path.join(WORK, "m.c")], check=True)
    return seeds, os.path.join(WORK, "m.o")


INT = [0, 1, 0x7f, 0xff, 0xffff, 0x7fffffff, 0xffffffff, 0xffffffffffffffff]


def mutate(data):
    b = bytearray(data)
    if len(b) < 64:
        return bytes(b)
    r = random.random()
    if r < 0.4:
        for _ in range(random.randint(1, 10)):
            b[random.randrange(len(b))] = random.randrange(256)
    elif r < 0.5:
        b = b[:random.randrange(1, len(b))]
    else:
        try:
            e_shoff = struct.unpack_from("<Q", b, 0x28)[0]
            e_shent = struct.unpack_from("<H", b, 0x3a)[0]
            e_shnum = struct.unpack_from("<H", b, 0x3c)[0]
            if e_shent and e_shnum and e_shoff + e_shent * e_shnum <= len(b):
                si = random.randrange(e_shnum); base = e_shoff + si * e_shent
                field, sz = random.choice([(0x18, 8), (0x20, 8), (0x28, 4),
                                           (0x2c, 4), (0x38, 8)])
                struct.pack_into({4: "<I", 8: "<Q"}[sz], b, base + field,
                                 random.choice(INT) & ((1 << (sz * 8)) - 1))
        except Exception:
            b[random.randrange(len(b))] = random.randrange(256)
    return bytes(b)


def modes(path, name, mo):
    if name.endswith(".so"):
        return [[BALD, "--no-fork", "-o", "@O", mo, path],
                [BALD, "--no-fork", "-shared", "-o", "@O", mo, path]]
    return [[BALD, "--no-fork", "-shared", "-o", "@O", path],
            [BALD, "--no-fork", "-e", "run", "-o", "@O", path]]


def run(cmd):
    outp = os.path.join(WORK, "out.bin")
    cmd = [c if c != "@O" else outp for c in cmd]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=10)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired:
        rc, err = "T", b""
    finally:
        try: os.unlink(outp)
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
    seeds, mo = build_corpus()
    if not seeds:
        print("skipping: no corpus could be built")
        shutil.rmtree(WORK, ignore_errors=True)
        return
    names = list(seeds)
    t0 = time.time(); n = 0; seen = {}
    while time.time() - t0 < budget:
        name = random.choice(names)
        m = mutate(seeds[name])
        with tempfile.NamedTemporaryFile(suffix=os.path.splitext(name)[1],
                                         delete=False, dir=WORK) as f:
            f.write(m); path = f.name
        v, err = run(random.choice(modes(path, name, mo)))
        n += 1
        try: os.unlink(path)
        except OSError: pass
        if v:
            key = (v, err[:80])
            if key not in seen:
                sig = hashlib.sha1(m).hexdigest()[:12]
                seen[key] = sig
                fn = os.path.join(CR, f"{v}_{sig}.bin")
                open(fn, "wb").write(m)
                print(f"[{n}] {name} {v}: {err[:100]!r}")
    print(f"\n{n} runs, {len(seen)} findings" + (" — clean" if not seen else ""))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if seen else 0)


if __name__ == "__main__":
    main()
