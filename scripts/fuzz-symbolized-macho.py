#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz Mach-O symbol resolution with layout-independent probes.

Random Mach-O objects (locals, globals, weak definitions, commons,
`__cstring` literals, zerofill sections, `.subsections_via_symbols`) carry
probe tables of pointer words. Each case is linked into a dylib with
`-no_fixup_chains` (so words hold plain addresses) by the pinned ld64.lld and
by bald run as ld64.lld, and every probe is mapped back to `symbol+offset`
(or a C string's contents); the two must agree. Modes: `-dead_strip`,
`--icf=all`, `-order_file`, `-no_deduplicate`, archives with `-all_load` and
`-ObjC`. See scripts/fuzz_probes.py.

Usage: uv run --script scripts/fuzz-symbolized-macho.py [--seed N] [--seeds N] [--bald PATH] [--arch arm64|x86_64]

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
    names_g = [f"_g{i}" for i in range(rng.randint(3, 15))]
    weak = [f"_w{i}" for i in range(rng.randint(0, 5))]
    commons = [f"_m{i}" for i in range(rng.randint(0, 4))]
    defs = {n: rng.randrange(nobj) for n in names_g}
    sizes = {}; objs = {}; wdef = {n: [o for o in range(nobj) if rng.random() < 0.5] for n in weak}
    for n in weak:
        if not wdef[n]: wdef[n] = [rng.randrange(nobj)]
    for o in range(nobj):
        L = []; locs = []; strs = []
        for s in range(rng.randint(1, 4)):
            kind = rng.choice(["data", "const", "text", "bss"])
            if kind == "bss":
                for k in range(rng.randint(1, 3)):
                    nm = f"_q{o}_{s}_{k}"; sz = rng.randint(1, 30); sizes[nm] = sz; locs.append(nm)
                    L.append(f".zerofill __DATA,__bss{s},{nm},{sz},{rng.choice([0,1,2,3,4])}\n")
                continue
            seg, sect = {"data": ("__DATA", f"__d{s}"), "const": ("__TEXT", f"__c{s}"), "text": ("__TEXT", "__text")}[kind]
            attr = ",regular,pure_instructions" if kind == "text" else ""
            L.append(f".section {seg},{sect}{attr}\n.p2align {rng.choice([0,1,2,3,4])}\n")
            for k in range(rng.randint(1, 3)):
                nm = f"_q{o}_{s}_{k}"; locs.append(nm); sz = rng.randint(1, 30); sizes[nm] = sz
                L.append(f"{nm}:\n .byte " + ",".join(str(rng.randint(0,255)) for _ in range(sz)) + "\n")
            for n in [n for n, d in defs.items() if d == o and rng.random() < 0.5]:
                sz = rng.randint(1, 20); sizes[n] = sz
                L.append(f".globl {n}\n{n}:\n .byte " + ",".join(str(rng.randint(0,255)) for _ in range(sz)) + "\n"); defs[n] = ("done", o)
        for n, d in list(defs.items()):
            if d == o: sizes[n] = 8; L.append(f".data\n.globl {n}\n{n}: .quad {rng.randint(0, 1<<40)}\n"); defs[n] = ("done", o)
        for n in weak:
            sizes[n] = 4
            if o in wdef[n]: L.append(f".data\n.globl {n}\n.weak_definition {n}\n{n}: .long {o}\n")
        for c in commons:
            if rng.random() < 0.4 or (o == nobj - 1 and c not in sizes):
                csz = rng.choice([4, 8, 16, 64]); sizes[c] = min(sizes.get(c, 1 << 30), csz)
                L.append(f".comm {c},{csz},{rng.choice([2,3,4])}\n")
        if rng.random() < 0.7:
            L.append(".cstring\n")
            for k in range(rng.randint(1, 4)):
                s = rng.choice(["abc", "bc", "hello", "lo", "xyz", "c"]); L.append(f"Ls{o}_{k}: .asciz \"{s}\"\n"); strs.append((f"Ls{o}_{k}", len(s)))
        L.append(f".data\n.p2align 3\n.globl _probe{o}\n_probe{o}:\n")
        targets = locs + names_g + weak + commons + [f"_probe{p}" for p in range(nobj)]
        for k in range(rng.randint(5, 20)):
            if strs and rng.random() < 0.2:
                s, ln = rng.choice(strs); L.append(f" .quad {s}+{rng.randint(0, ln)}\n"); continue
            t = rng.choice(targets); add = rng.randrange(sizes[t]) if t in sizes and sizes[t] < (1 << 30) and rng.random() < 0.4 else 0
            L.append(f" .quad {t}+{add}\n")
        L.append(f".globl _probe{o}_end\n_probe{o}_end:\n .quad 0\n")
        if rng.random() < 0.5: L.append(".subsections_via_symbols\n")
        objs[f"o{o}"] = "".join(L)
    return objs
def info(path):
    syms = []
    for l in subprocess.run(["llvm-nm", path], capture_output=True, text=True).stdout.split("\n"):
        p = l.split()
        if len(p) == 3 and re.match(r"^(_q\d+_\d+_\d+|_g\d+|_w\d+|_m\d+|_probe\d+(_end)?)$", p[2]): syms.append((int(p[0], 16), p[2]))
    out = subprocess.run(["llvm-objdump", "-h", path], capture_output=True, text=True).stdout
    secs = []
    for m in re.finditer(r"^\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\S+)", out, re.M):
        secs.append((m.group(1), int(m.group(3), 16), int(m.group(2), 16), m.group(4)))
    lc = subprocess.run(["llvm-objdump", "--macho", "--section-headers", path], capture_output=True, text=True).stdout
    data = open(path, "rb").read()
    # file offsets: use otool-like load commands
    lcs = subprocess.run(["llvm-objdump", "--macho", "--private-headers", path], capture_output=True, text=True).stdout
    offs = {}
    for m in re.finditer(r"sectname (\S+)\s+segname (\S+)\s+addr (0x[0-9a-f]+)\s+size (0x[0-9a-f]+)\s+offset (\d+)", lcs):
        offs[(m.group(1), m.group(2))] = (int(m.group(3), 16), int(m.group(4), 16), int(m.group(5)))
    return data, sorted(syms), list(offs.items())
def rd(data, secs, va, n):
    for (sn, sg), (a, sz, off) in secs:
        if a <= va < a + sz:
            if off == 0: return b"\0" * n
            return data[off + va - a: off + va - a + n]
    return None
def symbolize(data, syms, secs, v):
    if v == 0: return "0"
    sec = next((s for s in secs if s[1][1] and s[1][0] <= v < s[1][0] + s[1][1]), None)
    if sec and sec[0][0] == "__cstring":
        return "str:" + (rd(data, secs, v, 16) or b"").split(b"\0")[0].decode("latin1")
    best = None
    for a, n in syms:
        if n.endswith("_end"): continue
        if a <= v and sec and sec[1][0] <= a and (best is None or a > best[0] or (a == best[0] and n < best[1])): best = (a, n)
    return f"{best[1]}+{v-best[0]}" if best else f"?{sec[0][0] if sec else 'unmapped'}"
def probes(path, nobj):
    data, syms, secs = info(path); d = dict((n, a) for a, n in syms); res = {}
    for o in range(nobj):
        if f"_probe{o}" not in d: res[o] = "missing"; continue
        res[o] = [symbolize(data, syms, secs, struct.unpack("<Q", rd(data, secs, va, 8))[0]) for va in range(d[f"_probe{o}"], d[f"_probe{o}_end"], 8)]
    return res


MODES = ["", "-dead_strip", "--icf=all", "-order_file order.txt", "-no_deduplicate", "-dead_strip --icf=all",
         "LIB", "-all_load LIB", "-ObjC LIB"]


def run_case(seed, args, bald, reference):
    rng = random.Random(seed)
    nobj = rng.randint(1, 5)
    objs = gen(rng, nobj)
    case = new_case(args.work, f"macho-{args.arch}-{seed}")
    driver_dir(case, bald, ["ld64.lld"])
    triple = {"arm64": "arm64-apple-macos11", "x86_64": "x86_64-apple-macos11"}[args.arch]
    for name, text in objs.items():
        (case / f"{name}.s").write_text(text)
        result = shell(f"llvm-mc -filetype=obj -triple={triple} {name}.s -o {name}.o", case)
        if result.returncode:
            raise SystemExit(f"llvm-mc failed on seed {seed}: {result.stderr[:300]}")
    (case / "order.txt").write_text("\n".join(rng.sample([f"_q{o}_0_0" for o in range(nobj)] + ["_g0", "_g1", "_probe0"], 3)) + "\n")
    objects = " ".join(f"{name}.o" for name in objs)
    found = []
    for mode in MODES:
        outputs = {}
        for who, linker in (("ref", reference), ("bald", "./ld64.lld")):
            base = f"BALD_CACHE=0 {linker} -arch {args.arch} -platform_version macos 11.0 11.0 -dylib -no_fixup_chains"
            if "LIB" in mode:
                members = " ".join(f"{name}.o" for name in list(objs)[1:])
                shell(f"rm -f l.{who}.a; llvm-ar rcs l.{who}.a {members}", case)
                result = shell(f"{base} {mode.replace('LIB', '')} o0.o l.{who}.a -o {who}.dylib", case)
            else:
                result = shell(f"{base} {mode} {objects} -o {who}.dylib", case)
            outputs[who] = failure(result) if result.returncode else probes(case / f"{who}.dylib", nobj)
        found += [(mode, *difference) for difference in compare(outputs["ref"], outputs["bald"], range(nobj))]
    if not found:
        shutil.rmtree(case)
    return found


def main():
    parser = common_arguments(argparse.ArgumentParser(description=__doc__.split("\n")[0]))
    parser.add_argument("--arch", choices=["arm64", "x86_64"], default="arm64")
    args = resolve_seed(parser.parse_args())
    require_tools("llvm-mc", "llvm-nm", "llvm-objdump", "llvm-ar")
    bald = (args.bald or default_bald()).resolve()
    reference = str(reference_lld("ld64.lld"))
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
