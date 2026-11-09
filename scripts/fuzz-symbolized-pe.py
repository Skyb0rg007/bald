#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz PE/COFF symbol resolution with layout-independent probes.

Random COFF objects (locals, globals, weak externals, COMDAT groups with
`discard`/`same_size`/`largest` selections, commons, `$`-grouped sections)
carry probe tables of `IMAGE_REL_AMD64_ADDR64` words. Each case is linked
by the pinned lld-link and by bald run as lld-link with `/debug:symtab`, and
every probe word is mapped back to `symbol+offset` through the image's COFF
symbol table; the two must agree. Modes: `/opt:ref`, `/opt:icf`, `/order`,
`/merge`, `/fixed`, `/lldmingw` and archives. See scripts/fuzz_probes.py.

Usage: uv run --script scripts/fuzz-symbolized-pe.py [--seed N] [--seeds N] [--bald PATH]

Exits 1 when any case disagrees; those cases stay in --work.
"""

import argparse
import json
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fuzz_probes import require_tools, resolve_seed, common_arguments, compare, default_bald, driver_dir, failure, new_case, reference_lld, seeds, shell  # noqa: E402

def gen(rng, nobj):
    names_g = [f"g{i}" for i in range(rng.randint(3, 15))]
    weak = [f"w{i}" for i in range(rng.randint(0, 5))]
    comdats = [f"c{i}" for i in range(rng.randint(0, 4))]
    commons = [f"m{i}" for i in range(rng.randint(0, 4))]
    defs = {n: rng.randrange(nobj) for n in names_g}
    sizes = {}; objs = {}; defined_c = set(); wdef = {n: [o for o in range(nobj) if rng.random() < 0.4] for n in weak}
    sel = {c: rng.choice(["discard", "discard", "same_size", "largest"]) for c in comdats}
    for o in range(nobj):
        L = [".text\n"]; locs = []
        if o == 0: L.append(".globl start\nstart: ret\n")
        for s in range(rng.randint(1, 4)):
            kind = rng.choice(["data", "rdata", "text", "bss"])
            suffix = rng.choice(["", "$a", "$b", "$zz", "$m1"])
            flags = {"data": "dw", "rdata": "dr", "text": "xr", "bss": "bw"}[kind]
            L.append(f'.section .{kind}{suffix},"{flags}"\n.p2align {rng.choice([0,1,2,3,4])}\n')
            for k in range(rng.randint(1, 3)):
                nm = f"l{o}_{s}_{k}"; locs.append(nm); sz = rng.randint(1, 30); sizes[nm] = sz
                L.append(f"{nm}:\n" + (f" .zero {sz}\n" if kind == "bss" else " .byte " + ",".join(str(rng.randint(0,255)) for _ in range(sz)) + "\n"))
            for n in [n for n, d in defs.items() if d == o and rng.random() < 0.5]:
                sz = rng.randint(1, 20); sizes[n] = sz
                L.append(f".globl {n}\n{n}:\n" + (f" .zero {sz}\n" if kind == "bss" else " .byte " + ",".join(str(rng.randint(0,255)) for _ in range(sz)) + "\n"))
                defs[n] = ("done", o)
        for n, d in list(defs.items()):
            if d == o:
                sizes[n] = 8; L.append(f".data\n.globl {n}\n{n}: .quad {rng.randint(0, 1<<40)}\n"); defs[n] = ("done", o)
        for n in weak:
            sizes[n] = 4
            if o in wdef[n]: L.append(f".data\n.weak {n}\n{n}: .long {o}\n")
        for c in comdats:
            sizes.setdefault(c, 8)
            if rng.random() < 0.5 or (o == nobj - 1 and c not in defined_c):
                defined_c.add(c); sz = 8 if sel[c] != "largest" else rng.choice([8, 16])
                L.append(f'.section .data${c},"dw",{sel[c]},{c}\n.globl {c}\n{c}: .quad {len(c)}\n' + (" .quad 9\n" if sz == 16 else ""))
        for c in commons:
            if rng.random() < 0.4 or (o == nobj - 1 and c not in sizes):
                csz = rng.choice([4, 8, 16, 64]); sizes[c] = min(sizes.get(c, 1 << 30), csz)
                L.append(f".comm {c},{csz},{rng.choice([2,3,4])}\n")
        L.append(f'.section .data$probe{o},"dw"\n.p2align 3\n.globl probe{o}\nprobe{o}:\n')
        targets = locs + names_g + [w for w in weak if any(wdef[w])] + comdats + commons + [f"probe{p}" for p in range(nobj)]
        for k in range(rng.randint(5, 20)):
            t = rng.choice(targets); add = rng.randrange(sizes[t]) if t in sizes and sizes[t] < (1 << 30) and rng.random() < 0.4 else 0
            L.append(f" .quad {t}+{add}\n")
        L.append(f".globl probe{o}_end\nprobe{o}_end:\n")
        objs[f"o{o}"] = "".join(L)
    return objs
def info(path):
    syms = []
    for l in subprocess.run(["llvm-nm", path], capture_output=True, text=True).stdout.split("\n"):
        p = l.split()
        if len(p) == 3 and re.match(r"^(l\d+_\d+_\d+|g\d+|w\d+|c\d+|m\d+|probe\d+(_end)?)$", p[2]): syms.append((int(p[0], 16), p[2]))
    secs = []
    out = subprocess.run(["llvm-readobj", "--sections", path], capture_output=True, text=True).stdout
    base = int(re.search(r"ImageBase: (0x[0-9A-Fa-f]+)", subprocess.run(["llvm-readobj", "--file-headers", path], capture_output=True, text=True).stdout).group(1), 16)
    for m in re.finditer(r"Name: (\S+).*?VirtualSize: (0x[0-9A-F]+)\s+VirtualAddress: (0x[0-9A-F]+)\s+RawDataSize: (\d+)\s+PointerToRawData: (0x[0-9A-F]+)", out, re.S):
        secs.append((m.group(1), base + int(m.group(3), 16), int(m.group(2), 16), int(m.group(4)), int(m.group(5), 16)))
    return open(path, "rb").read(), sorted(syms), secs
def rd(data, secs, va, n):
    for name, a, vs, rs, off in secs:
        if a <= va < a + vs:
            o = va - a
            return data[off + o: off + o + n] if o + n <= rs else b"\0" * n
    return None
def symbolize(syms, secs, v):
    if v == 0: return "0"
    sec = next((s for s in secs if s[2] and s[1] <= v < s[1] + s[2]), None)
    best = None
    for a, n in syms:
        if n.endswith("_end"): continue
        if a <= v and (best is None or a > best[0] or (a == best[0] and n < best[1])):
            if sec and sec[1] <= a: best = (a, n)
    return f"{best[1]}+{v-best[0]}" if best else f"?{sec[0] if sec else 'unmapped'}"
def probes(path, nobj):
    data, syms, secs = info(path); d = dict((n, a) for a, n in syms); res = {}
    for o in range(nobj):
        if f"probe{o}" not in d: res[o] = "missing"; continue
        res[o] = [symbolize(syms, secs, struct.unpack("<Q", rd(data, secs, va, 8))[0]) for va in range(d[f"probe{o}"], d[f"probe{o}_end"], 8)]
    return res


MODES = ["", "/opt:ref", "/opt:icf", "/opt:noref /opt:noicf", "/fixed", "/dynamicbase:no", "/merge:.rdata=.data",
         "/order:@order.txt", "/lldmingw", "LIB", "/opt:ref /include:probe1 LIB"]


def run_case(seed, args, bald, reference):
    rng = random.Random(seed)
    nobj = rng.randint(1, 5)
    objs = gen(rng, nobj)
    case = new_case(args.work, f"pe-{seed}")
    driver_dir(case, bald, ["lld-link"])
    for name, text in objs.items():
        (case / f"{name}.s").write_text(text)
        result = shell(f"llvm-mc -filetype=obj -triple=x86_64-pc-windows-msvc {name}.s -o {name}.obj", case)
        if result.returncode:
            raise SystemExit(f"llvm-mc failed on seed {seed}: {result.stderr[:300]}")
    (case / "order.txt").write_text("\n".join(rng.sample([f"l{o}_0_0" for o in range(nobj)] + ["g0", "g1"], 2)) + "\n")
    objects = " ".join(f"{name}.obj" for name in objs)
    keep = " ".join(f"/include:probe{o}" for o in range(nobj))
    base = "/entry:start /subsystem:console /nodefaultlib /debug:symtab"
    found = []
    for mode in MODES:
        outputs = {}
        for who, linker in (("ref", reference), ("bald", "./lld-link")):
            if "LIB" in mode:
                members = " ".join(f"{name}.obj" for name in list(objs)[1:])
                shell(f"rm -f l.{who}.lib; llvm-ar rcs l.{who}.lib {members}", case)
                result = shell(f"BALD_CACHE=0 {linker} {base} {mode.replace('LIB', '')} o0.obj l.{who}.lib /out:{who}.exe", case)
            else:
                result = shell(f"BALD_CACHE=0 {linker} {base} {keep} {mode} {objects} /out:{who}.exe", case)
            outputs[who] = failure(result) if result.returncode else probes(case / f"{who}.exe", nobj)
        found += [(mode, *difference) for difference in compare(outputs["ref"], outputs["bald"], range(nobj))]
    if not found:
        shutil.rmtree(case)
    return found


def main():
    parser = common_arguments(argparse.ArgumentParser(description=__doc__.split("\n")[0]))
    args = resolve_seed(parser.parse_args())
    require_tools("llvm-mc", "llvm-nm", "llvm-readobj", "llvm-ar")
    bald = (args.bald or default_bald()).resolve()
    reference = str(reference_lld("lld-link"))
    print(f"bald {bald}; reference {reference}; first seed {args.seed}", flush=True)
    failed = ran = 0
    for seed in seeds(args):
        ran += 1
        found = run_case(seed, args, bald, reference)
        if found:
            failed += 1
            print(seed, json.dumps(found)[:1500], flush=True)
    print(f"{failed} of {ran} cases disagree")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
