#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differentially fuzz linker-script layouts with exact address comparison.

Random `SECTIONS` scripts over random objects: top-level and in-section
assignments, `PROVIDE[_HIDDEN]`, `. = ALIGN`, `. +=`, data commands, `KEEP`,
`SORT_BY_NAME`/`SORT_BY_ALIGNMENT`, `AT`, `: ALIGN`, `SUBALIGN`, address
expressions using `ADDR`/`SIZEOF`/`LOADADDR`/`ALIGNOF`/`MAX`/`MIN`/`DEFINED`
and forward references. Under a script both personalities promise the
reference's addresses, so every output section's address and size and every
symbol's value must match exactly: GNU ld (`BALD_REFERENCE_GNU_LD`, default
`ld`) for bald run as `ld`, the pinned LLD for bald run as `ld.lld`. A link
only one side refuses also counts.

Usage:
  uv run --script scripts/fuzz-script-exact.py [--seed N] [--seeds N] [--personality gnu,lld] [--bald PATH]
  uv run --script scripts/fuzz-script-exact.py --reduce WORK/c<seed> --symbol NAME [--personality gnu]

`--reduce` shrinks a kept case's script (statements, then items inside
section bodies) while the reference and bald still disagree on NAME's value
(or, with `--symbol rc`, while only bald refuses), and prints the result.

Exit status: by default only crash-class findings fail (bald's internal
errors, panics, signals, links that hang past 60 seconds): the layouts still differ from the references on a
few percent of random scripts for reasons docs/audit34/DIFFUZZ.md lists
(and LLD 23 itself fails some scripts bald lays out), so a sweep would never
pass. `--strict` fails on every disagreement. Disagreeing cases stay in
--work either way.
"""

import argparse
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fuzz_probes import default_bald, driver_dir, new_case, reference_lld, require_tools, resolve_seed, seeds, shell, time_arguments  # noqa: E402

# bald run as `ld` follows LLD unless asked (`ld.lld` follows it regardless);
# these links are compared with GNU ld, so they ask for its behaviour.
os.environ["BALD_PERSONALITY"] = "gnu"

INSECS = [(".text.a", "ax", "progbits"), (".text.b", "ax", "progbits"), (".data.x", "aw", "progbits"), (".data.y", "aw", "progbits"), (".rodata.r", "a", "progbits"), (".bss.z", "aw", "nobits"), (".foo", "aw", "progbits"), (".bar", "a", "progbits")]
def objects(rng, nobj):
    objs = {}
    for o in range(nobj):
        L = [f".globl osym{o}\n"]
        for name, fl, ty in rng.sample(INSECS, rng.randint(2, len(INSECS))):
            al = rng.choice([1, 2, 4, 8, 16, 64, 256])
            sz = rng.randint(1, 300)
            L.append(f'.section {name},"{fl}",@{ty}\n.p2align {al.bit_length()-1}\n')
            L.append(f".globl {name[1:].replace('.', '_')}_{o}\n{name[1:].replace('.', '_')}_{o}:\n")
            L.append(f" .zero {sz}\n" if ty == "nobits" else f" .fill {sz},1,{rng.randint(1,255)}\n")
        L.append(".text\nosym%d: ret\n" % o)
        objs[f"o{o}"] = "".join(L)
    return objs
class G:
    def __init__(s, rng): s.rng = rng; s.syms = []; s.secs = []; s.n = 0
    def num(s): return s.rng.choice(["0", "1", "4", "16", "0x100", "0x1000", "3", str(s.rng.randint(0, 5000)), "0x40"])
    def p2(s): return s.rng.choice(["1", "2", "4", "8", "16", "32", "0x100", "0x1000"])
    def expr(s, d=0):
        r = s.rng.random()
        if d > 2 or r < 0.25: return s.rng.choice([s.num(), ".", s.num()] + s.syms[-3:])
        if r < 0.4 and s.secs: sec = s.rng.choice(s.secs); return f"{s.rng.choice(['ADDR', 'SIZEOF', 'LOADADDR', 'ALIGNOF'])}({sec})"
        if r < 0.5: return f"ALIGN({s.p2()})"
        if r < 0.55: return f"ALIGN({s.expr(d+1)}, {s.p2()})"
        if r < 0.65: return f"{s.rng.choice(['MAX', 'MIN'])}({s.expr(d+1)}, {s.expr(d+1)})"
        if r < 0.7 and s.syms: return f"DEFINED({s.rng.choice(s.syms + ['nosuch'])}) ? {s.expr(d+1)} : {s.expr(d+1)}"
        if r < 0.75: return "ABSOLUTE(.)"
        if r < 0.8: return f"({s.expr(d+1)})"
        op = s.rng.choice(["+", "-", "*", "&", "|", "<<", ">>", "/", "%"])
        if op in "/%": return f"({s.expr(d+1)} {op} {s.rng.choice(['3', '16', '7'])})"
        if op in ("<<", ">>"): return f"({s.expr(d+1)} {op} {s.rng.choice(['1', '2', '4'])})"
        if op == "*": return f"({s.expr(d+1)} * {s.rng.choice(['2', '3'])})"
        return f"({s.expr(d+1)} {op} {s.expr(d+1)})"
    def sym(s):
        s.n += 1; nm = f"s{s.n}"; e = s.expr();
        k = s.rng.random()
        st = f"{nm} = {e};" if k < 0.7 else (f"PROVIDE({nm} = {e});" if k < 0.85 else f"PROVIDE_HIDDEN({nm} = {e});")
        s.syms.append(nm); return st
    def dot(s):
        return s.rng.choice([f". = ALIGN({s.p2()});", f". += {s.rng.choice(['1', '7', '16', '0x30'])};", f". = . + {s.rng.choice(['2','9'])};"])
    def items(s, pats):
        out = []
        for p in pats:
            r = s.rng.random()
            if r < 0.15: out.append(s.sym())
            elif r < 0.25: out.append(s.dot())
            elif r < 0.3: out.append(f"{s.rng.choice(['BYTE', 'SHORT', 'LONG', 'QUAD'])}({s.rng.randint(0, 255)})")
            k = s.rng.random()
            if k < 0.15: out.append(f"KEEP(*({p}))")
            elif k < 0.25: out.append(f"*(SORT_BY_NAME({p}))")
            elif k < 0.3: out.append(f"*(SORT_BY_ALIGNMENT({p}))")
            else: out.append(f"*({p})")
        if s.rng.random() < 0.3: out.append(s.sym())
        return " ".join(out)
    def script(s):
        L = ["SECTIONS {", f". = {s.rng.choice(['0x10000', '0x400000', '0x1000 + SIZEOF_HEADERS', 'SIZEOF_HEADERS', '0x200000'])};"]
        groups = [[".text.a", ".text.b"], [".rodata.r", ".bar"], [".data.x"], [".data.y", ".foo"], [".bss.z"]]
        s.rng.shuffle(groups[1:4])
        names = [".text", ".rodata", ".data", ".data2", ".bss"]
        for gname, pats in zip(names, groups):
            if s.rng.random() < 0.3: L.append(s.sym())
            if s.rng.random() < 0.2: L.append(s.dot())
            addr = ""
            r = s.rng.random()
            if r < 0.15: addr = f" {s.expr()}"
            elif r < 0.25: addr = f" ALIGN({s.p2()})"
            at = f" AT({s.expr()})" if s.rng.random() < 0.1 else ""
            al = f" ALIGN({s.p2()})" if s.rng.random() < 0.1 else ""
            sub = f" SUBALIGN({s.p2()})" if s.rng.random() < 0.08 else ""
            L.append(f"{gname}{addr} :{at}{al}{sub} {{ {s.items(pats)} }}")
            s.secs.append(gname)
        if s.rng.random() < 0.5: L.append(s.sym())
        L.append("/DISCARD/ : { *(.note.GNU-stack) }")
        L.append("}")
        return "\n".join(L) + "\n"


def result(path):
    out = subprocess.run(["llvm-readelf", "-SsW", path], capture_output=True, text=True).stdout
    secs = {}
    for m in re.finditer(r"\[\s*\d+\]\s+(\.\S+)\s+(\S+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", out):
        if m.group(1) in (".text", ".rodata", ".data", ".data2", ".bss"): secs[m.group(1)] = (m.group(3), m.group(4))
    syms = {}
    for line in out.split("\n"):
        p = line.split()
        if len(p) >= 8 and p[0].endswith(":") and re.match(r"^(s\d+|\w+_\d+|osym\d+)$", p[7]): syms[p[7]] = p[1]
    ph = subprocess.run(["llvm-readelf", "-lW", path], capture_output=True, text=True).stdout
    loads = re.findall(r"LOAD\s+\S+\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)", ph)
    return {"secs": secs, "syms": syms, "loads": loads}


def linkers(personality, bald_dir):
    if personality == "gnu":
        return os.environ.get("BALD_REFERENCE_GNU_LD") or shutil.which("ld"), f"{bald_dir}/ld"
    return str(reference_lld("ld.lld")), f"{bald_dir}/ld.lld"


def run_case(seed, args, bald):
    rng = random.Random(seed)
    nobj = rng.randint(1, 3)
    objs = objects(rng, nobj)
    script = G(rng).script()
    case = new_case(args.work, f"c{seed}")
    driver_dir(case, bald, ["ld", "ld.lld"])
    for name, text in objs.items():
        (case / f"{name}.s").write_text(text)
        shell(f"llvm-mc -filetype=obj -triple=x86_64 {name}.s -o {name}.o", case)
    (case / "t.ld").write_text(script)
    inputs = " ".join(f"{name}.o" for name in objs)
    found = []
    for personality in args.personality.split(","):
        reference, candidate = linkers(personality, case)
        rr = shell(f"timeout 60 {reference} -T t.ld -e 0 {inputs} -o r.out", case)
        rb = shell(f"BALD_CACHE=0 timeout -s KILL 60 {candidate} --no-fork -T t.ld -e 0 {inputs} -o b.out", case)
        # 137: killed by the timeout (a hang); 128+n: a signal.
        if rb.returncode < 0 or rb.returncode >= 128 or "internal error" in rb.stderr or "panicked" in rb.stderr:
            found.append((personality, "crash", rb.returncode, rb.stderr[:300]))
            continue
        if (rr.returncode == 0) != (rb.returncode == 0):
            found.append((personality, "rc", rr.returncode, rb.returncode, rr.stderr[:200], rb.stderr[:200]))
            continue
        if rr.returncode:
            continue
        a, b = result(case / "r.out"), result(case / "b.out")
        if a["secs"] != b["secs"] or a["syms"] != b["syms"]:
            sections = {k: (a["secs"].get(k), b["secs"].get(k)) for k in set(a["secs"]) | set(b["secs"]) if a["secs"].get(k) != b["secs"].get(k)}
            symbols = {k: (a["syms"].get(k), b["syms"].get(k)) for k in set(a["syms"]) | set(b["syms"]) if a["syms"].get(k) != b["syms"].get(k)}
            found.append((personality, "layout", sections, dict(sorted(symbols.items())[:6])))
    if not found:
        shutil.rmtree(case)
    return found


def reduce(case, symbol, personality):
    case = Path(case)
    objs = sorted(p.name for p in case.glob("o*.o"))
    reference, candidate = linkers(personality, case)

    def outcome(linker, script):
        (case / "red.ld").write_text(script)
        r = subprocess.run([linker, "-T", "red.ld", "-e", "0", *objs, "-o", "red.out"], cwd=case,
                           capture_output=True, text=True, env={**os.environ, "BALD_CACHE": "0"})
        if r.returncode:
            return ("fail", r.stderr)
        nm = subprocess.run(["nm", str(case / "red.out")], capture_output=True, text=True).stdout
        return ("ok", tuple(line.split()[0] for line in nm.split("\n") if line.endswith(" " + symbol)))

    def disagrees(lines):
        script = "\n".join(lines) + "\n"
        a, b = outcome(reference, script), outcome(candidate, script)
        if symbol == "rc":
            return a[0] == "ok" and b[0] == "fail"
        return a[0] == b[0] == "ok" and a[1] and b[1] and a[1] != b[1]

    lines = (case / "t.ld").read_text().strip().split("\n")
    if not disagrees(lines):
        raise SystemExit("the case does not disagree on that symbol")
    changed = True
    while changed:
        changed = False
        for i in range(1, len(lines) - 1):
            if disagrees(lines[:i] + lines[i + 1:]):
                lines = lines[:i] + lines[i + 1:]
                changed = True
                break
        for i in range(len(lines)):
            match = re.match(r"^(.*\{ )(.*)( \}.*)$", lines[i])
            if changed or not match:
                continue
            items = re.findall(r"[^;]+;|\S+\([^)]*\)\)?|\S+", match.group(2))
            for j in range(len(items)):
                trial = lines[:]
                trial[i] = match.group(1) + " ".join(items[:j] + items[j + 1:]) + match.group(3)
                if disagrees(trial):
                    lines, changed = trial, True
                    break
    script = "\n".join(lines) + "\n"
    print(script)
    print("reference:", outcome(reference, script)[1:], "\nbald:", outcome(candidate, script)[1:])
    return 0


def main():
    parser = time_arguments(argparse.ArgumentParser(description=__doc__.split("\n")[0]))
    parser.add_argument("--bald", type=Path, default=None)
    parser.add_argument("--seed", type=int, default=random.randrange(1 << 20))
    parser.add_argument("--seeds", type=int, default=None, help="number of seeds (default 100, or unbounded with a time budget)")
    parser.add_argument("--strict", action="store_true", help="fail on every disagreement, not only crashes")
    parser.add_argument("--personality", default="gnu,lld")
    parser.add_argument("--work", type=Path, default=Path(os.environ.get("TMPDIR", "/tmp")) / "bald-fuzz-script-exact")
    parser.add_argument("--reduce", type=Path, help="a kept case directory to shrink")
    parser.add_argument("--symbol", help="with --reduce: the symbol that differs, or rc")
    args = resolve_seed(parser.parse_args())
    require_tools("llvm-mc", "llvm-readelf", "nm")
    if args.seeds is None and not args.budget:
        args.seeds = 100
    bald = (args.bald or default_bald()).resolve()
    if args.reduce:
        driver_dir(args.reduce, bald, ["ld", "ld.lld"])
        return reduce(args.reduce, args.symbol, args.personality.split(",")[0])
    print(f"bald {bald}; first seed {args.seed}", flush=True)
    failed = crashed = ran = 0
    for seed in seeds(args):
        ran += 1
        found = run_case(seed, args, bald)
        if found:
            failed += 1
            crashed += any(item[1] == "crash" for item in found)
            print(seed, json.dumps(found)[:1200], flush=True)
    print(f"{failed} of {ran} cases disagree; {crashed} crash bald")
    return 1 if crashed or args.strict and failed else 0


if __name__ == "__main__":
    sys.exit(main())
