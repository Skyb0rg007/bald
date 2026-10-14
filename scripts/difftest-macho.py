#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential linker fuzzing for Mach-O: random multi-TU programs linked by
bald and by ld64.lld must agree on what every instruction in __text REFERS TO,
once each image's own layout is accounted for.

Mach-O was the only backend with no differential. It is also the one with the
most recent churn, and the existing ld64.lld test is a CONSUMABILITY check —
"the real linker accepts bald's dylib" — not "link the same objects both ways
and compare", which is a much weaker statement.

Two things make a naive comparison useless, both worth recording:

1. LAYOUT. bald and ld64.lld put __text at different addresses, so every
   absolute operand differs while meaning the same thing. Fixed the same way
   difftest-pe.py fixes it: resolve each address through that image's own
   section table into <segment,section+offset> and compare the symbolic form.

2. LINKER OPTIMIZATION HINTS. clang emits LOHs, and ld64.lld applies them:
   an `adrp x8, page` + `ldr w0, [x8]` pair becomes `nop` + `ldr w0, _gdata`
   (a PC-relative literal load) when the target is within +/-1MB. Both linkers
   implement these relaxations, but this differential deliberately passes
   `-ignore_optimization_hints` to each of them so relocation arithmetic is
   compared independently of the optimizer.

What this therefore does NOT test: bald's behaviour against an LOH-optimising
linker. It tests symbol resolution, section placement and relocation
arithmetic, which is what a differential is for.

Weak and common symbols are deliberately absent from the generator, though a
weak/strong pair is exactly what exposed a real bug (see
weak_definition_yields_to_strong_in_either_order in tests/macho_fixups.rs). Two
further LEGITIMATE differences make them unusable here: ld64.lld discards the
atom of a weak definition that lost, where bald keeps its bytes in __text, and
ld64.lld relaxes a GOT load of an image-local symbol into adrp+add where bald
emits the indirection. Both change the instruction stream without either
linker being wrong, and at this level of comparison that is indistinguishable
from a resolution bug. They belong in targeted tests, and that is where they
are.

Usage: difftest-macho.py [iterations] [--seed N] [--bald PATH] [--keep]

Skips loudly without clang's arm64-apple target or an Apple SDK. The reference
is the pinned toolchain's ld64.lld (scripts/reference_lld.py).
"""
import os, random, re, shutil, struct, subprocess, sys, tempfile

from reference_lld import reference_lld

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.path.join(ROOT, "target", "release", "bald")
TARGET = "arm64-apple-macos11"
LLD = [reference_lld("ld64.lld"), "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0",
       "-e", "_main", "-ignore_optimization_hints"]


def find_tool(name):
    path = shutil.which(name)
    if path or sys.platform != "darwin":
        return path
    found = subprocess.run(["xcrun", "--find", name], capture_output=True, text=True)
    return found.stdout.strip() if found.returncode == 0 else None


OBJDUMP = find_tool("llvm-objdump")


def system_libs():
    """`-lSystem` plus the SDK lib dir: bald, like ld64, refuses an executable
    that does not link libSystem, so both linkers get the same explicit libs."""
    sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True)
    root = sdk.stdout.strip() if sdk.returncode == 0 else ""
    return ["-lSystem", "-L", f"{root}/usr/lib"]

LC_SEGMENT_64 = 0x19
MH_MAGIC_64 = 0xFEEDFACF


def macho_sections(path):
    """`segment,section` -> (vmaddr, size), read from the load commands."""
    d = open(path, "rb").read()
    if len(d) < 32 or struct.unpack_from("<I", d, 0)[0] != MH_MAGIC_64:
        raise ValueError("not a 64-bit little-endian Mach-O")
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off, out = 32, {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", d, off)
        if cmdsize == 0:
            break
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", d, off + 64)[0]
            for i in range(nsects):
                b = off + 72 + i * 80
                sect = d[b:b + 16].rstrip(b"\0").decode("ascii", "replace")
                seg = d[b + 16:b + 32].rstrip(b"\0").decode("ascii", "replace")
                addr, size = struct.unpack_from("<QQ", d, b + 32)
                out[f"{seg},{sect}"] = (addr, size)
        off += cmdsize
    return out


ADDR_RE = re.compile(r"0x([0-9a-f]{6,16})")
LEAD_RE = re.compile(r"^\s*[0-9a-f]+:\s*")
ADRP_RE = re.compile(r"^adrp\s+(\w+),\s*-?\d+\s*;\s*0x([0-9a-f]+)$")
ADD_RE = re.compile(r"^add\s+(\w+),\s+(\w+),\s+#(0x[0-9a-f]+|\d+)$")
# Any base+displacement operand, whatever the mnemonic. Enumerating the
# load/store family missed ldrsb and would have missed the next one too;
# matching the ADDRESSING FORM covers ldr/ldrb/ldrsb/ldrh/str/... alike.
BASE_DISP_RE = re.compile(r"\[(\w+)(?:,\s*#(0x[0-9a-f]+|\d+))?\]")


def normalized_text(path):
    """__text disassembly reduced to what it MEANS.

    Three layout-dependent things are resolved away, and nothing else:

      - branch/call targets, via each image's own section table
      - `adrp` page bases, which are meaningless alone
      - the `add`/`ldr` immediate that COMPLETES an adrp pair — an ARM64
        address is computed across two instructions, so the pair is
        reconstructed (page + offset) and reported as one resolved target
        rather than two layout-dependent numbers

    `--no-symbolic-operands` is essential: objdump prints a symbol NAME where
    the image has one, and bald emits far fewer local symbols than ld64.lld
    (13 vs 44 on one sample), so symbolised output compares symbol tables
    rather than code. Raw addresses put both sides on the same footing.
    """
    secs = macho_sections(path)

    def sym(addr):
        for name, (a, size) in secs.items():
            if a <= addr < a + max(size, 1):
                return f"<{name}+{addr - a:#x}>"
        return f"<abs {addr:#x}>"

    r = subprocess.run([OBJDUMP, "--macho", "-d", "--no-show-raw-insn",
                        "--no-symbolic-operands", "--section=__TEXT,__text", path],
                       capture_output=True)
    out, page = [], {}
    for line in r.stdout.decode("utf8", "replace").splitlines():
        # `--macho -d --section=` prints the disassembly, then repeats it under
        # a "Contents of" header. Harmless (both sides doubled) but it doubled
        # the work and put a header line in the instruction stream.
        if line.startswith("Contents of"):
            break
        s = LEAD_RE.sub("", line.strip())
        if not s or s.endswith(":") or s.startswith("Disassembly"):
            continue
        s = s.replace("\t", " ")
        s = re.sub(r"\s+", " ", s)

        m = ADRP_RE.match(s)
        if m:
            page[m.group(1)] = int(m.group(2), 16)
            out.append(f"adrp {m.group(1)}, PAGE")
            continue
        m = ADD_RE.match(s)
        if m and m.group(1) == m.group(2) and m.group(2) in page:
            tgt = page.pop(m.group(2)) + int(m.group(3), 0)
            out.append(f"add {m.group(1)}, ADRP_PAIR {sym(tgt)}")
            continue
        m = BASE_DISP_RE.search(s)
        if m and m.group(1) in page:
            tgt = page.pop(m.group(1)) + int(m.group(2) or "0", 0)
            s = s[:m.start()] + f"[ADRP_PAIR {sym(tgt)}]" + s[m.end():]
            out.append(s)
            continue
        out.append(ADDR_RE.sub(lambda mm: sym(int(mm.group(1), 16)), s))
    return out


def gen_program(rng, d):
    """Cross-TU calls and data references, COMDAT-ish duplicated inlines,
    string literals, and static data — the paths a linker actually resolves."""
    ntu = rng.randint(2, 6)
    nshared = rng.randint(1, 4)
    hdr = []
    for c in range(nshared):
        k = rng.randrange(1, 97)
        hdr.append(f"static inline int shared_{c}(int x){{ return x*{k} + {c}; }}")
    open(os.path.join(d, "sh.h"), "w").write("\n".join(hdr) + "\n")

    names = []
    for t in range(ntu):
        src = ['#include "sh.h"']
        fn = f"tu{t}_fn"
        names.append(fn)
        lit = "".join(rng.choice("abcdefghijklmnop") for _ in range(rng.randint(3, 12)))
        src.append(f'static const char s{t}[] = "{lit}";')
        src.append(f"int g{t} = {rng.randrange(0, 9999)};")
        src.append(f"static const int tbl{t}[4] = {{{rng.randrange(1,99)},2,3,4}};")
        body = [f"int a = x + g{t};"]
        for c in range(nshared):
            body.append(f"a += shared_{c}(x + {c});")
        body.append(f"a += tbl{t}[x & 3];")
        if t + 1 < ntu:
            src.append(f"int tu{t+1}_fn(int);")
            body.append(f"a += tu{t+1}_fn(x >> 1);")
        body.append(f"a += (int)s{t}[0];")
        src.append(f"int {fn}(int x){{ {' '.join(body)} return a; }}")
        open(os.path.join(d, f"t{t}.c"), "w").write("\n".join(src) + "\n")

    main = ['#include "sh.h"']
    for n in names:
        main.append(f"int {n}(int);")
    calls = " + ".join(f"{n}({i+1})" for i, n in enumerate(names))
    main.append(f"int main(void){{ return ({calls}) & 0x7f; }}")
    open(os.path.join(d, "main.c"), "w").write("\n".join(main) + "\n")
    return [f"t{t}.c" for t in range(ntu)] + ["main.c"]


def compare(bald_out, lld_out):
    a, b = normalized_text(bald_out), normalized_text(lld_out)
    if a == b:
        return []
    if len(a) != len(b):
        return [f"__text line count differs: bald {len(a)} vs lld {len(b)}"]
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return [f"__text differs at line {i}: bald {x!r} vs lld {y!r}"]
    return []


def main():
    iters = int(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else 30
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 0
    bald = sys.argv[sys.argv.index("--bald") + 1] if "--bald" in sys.argv else BALD
    keep = "--keep" in sys.argv
    if not os.path.exists(bald):
        sys.exit(f"build the release binary first ({bald} missing)")
    probe = subprocess.run(["clang", "-target", TARGET, "-c", "-x", "c", "-",
                            "-o", os.devnull], input=b"int f(void){return 0;}",
                           capture_output=True)
    if probe.returncode != 0 or OBJDUMP is None or shutil.which("xcrun") is None:
        print(f"skipping: needs clang -target {TARGET}, llvm-objdump and an Apple SDK (xcrun)")
        print("skipping: this is a loud skip, not a pass: no Mach-O links were compared")
        return 0

    rng = random.Random(seed)
    root = tempfile.mkdtemp(prefix="bald-diffmacho-")
    bad = 0
    skipped = 0
    for it in range(iters):
        d = os.path.join(root, f"it{it}")
        os.makedirs(d, exist_ok=True)
        srcs = gen_program(rng, d)
        opt = rng.choice(["-O0", "-O1", "-O2"])
        objs = []
        ok = True
        for s in srcs:
            o = os.path.join(d, s.replace(".c", ".o"))
            if subprocess.run(["clang", "-target", TARGET, opt, "-c", s, "-o", o],
                              cwd=d, capture_output=True).returncode != 0:
                ok = False
                break
            objs.append(o)
        if not ok:
            skipped += 1
            continue
        be, le = os.path.join(d, "bald.out"), os.path.join(d, "lld.out")
        libs = system_libs()
        rl = subprocess.run(LLD + ["-o", le] + objs + libs, capture_output=True)
        if rl.returncode != 0:
            skipped += 1
            continue  # reference declined this shape
        rb = subprocess.run([bald, "--no-fork", "-ignore_optimization_hints", "-o", be] + objs + libs,
                            capture_output=True)
        if rb.returncode != 0:
            print(f"[{it}] bald FAILED where ld64.lld succeeded ({opt})\n"
                  f"     {rb.stderr.decode('utf8', 'replace')[:200]}")
            bad += 1
            continue
        try:
            diffs = compare(be, le)
        except ValueError as e:
            print(f"[{it}] bald produced an unparseable image: {e}")
            bad += 1
            continue
        if diffs:
            bad += 1
            keep = True
            print(f"[{it}] MISMATCH ({opt}), inputs in {d}")
            for m in diffs:
                print(f"     {m}")
        if (it + 1) % 10 == 0:
            print(f"[{it+1}/{iters}] " + ("ok" if not bad else f"{bad} bad"))
            sys.stdout.flush()
    compared = iters - bad - skipped
    print(f"\ndone: {compared}/{iters} compared and agreed with ld64.lld"
          + (f" ({skipped} skipped: input did not build, or ld64.lld declined it)" if skipped else ""))
    if compared == 0:
        print("NOTHING WAS COMPARED — this is a loud skip, not a pass")
    if keep:
        print(f"inputs preserved in {root}")
    else:
        shutil.rmtree(root, ignore_errors=True)
    return 1 if bad else 0


sys.exit(main())
