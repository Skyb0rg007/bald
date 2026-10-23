#!/usr/bin/env python3
"""Enumerated PE/COFF relocation differential grid: bald as lld-link against
LLD's lld-link, and bald as MinGW GNU ld (`ld -m i386pep|i386pe`) and as
ld.lld's MinGW driver (`ld.lld -m ...`) against GNU ld and LLD's MinGW
driver, for AMD64 and i386 (ARM64: structural only). See README.md.

  grid.py run    [--arch A,B] [--jobs N] [--filter REGEX] [--limit N] [--keep] [--fail-on-untriaged]
  grid.py report [--arch A,B] [-v] [--fail-on-untriaged]
  grid.py one    CELL_ID
  grid.py list   [--arch A,B] [--filter REGEX]
  grid.py warm   [--arch A,B] [--jobs N] [--budget S] [--sample N] [--edits E,F] [--modes M]
  grid.py warm-report [--arch A,B] [-v]
  grid.py warm-one CELL_ID [--edits E,F] [--modes M] [--personalities P]
"""

import argparse
import concurrent.futures as cf
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import coff_cells as cells  # noqa: E402
import coff_config as config  # noqa: E402
import coff_triage as triage  # noqa: E402
import arm64eval  # noqa: E402
import coffpatch  # noqa: E402
import peshape  # noqa: E402


def _load_reloc_grid():
    """The ELF grid's driver, for its shell helpers (sh, first_line)."""
    spec = importlib.util.spec_from_file_location("rg_grid",
                                                  os.path.join(config.RELOC_GRID, "grid.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rg = _load_reloc_grid()
sh = rg.sh
first_line = rg.first_line

RESULTS = os.path.join(config.WORK, "results")
BIN = os.path.join(config.WORK, f"bin.{os.getpid()}")
WINE_ENV = dict(os.environ, WINEDEBUG="-all", LC_ALL="C")

# linker name -> (driver family, personality judged against the family's
# references, or None for a reference)
LINKERS = {
    "lld_link": ("link", None),
    "bald_link": ("link", "link"),
    "gnu": ("mingw", None),
    "lld_mingw": ("mingw", None),
    "bald_ld": ("mingw", "ld"),
    "bald_lld": ("mingw", "lld"),
}
EXE_RELOC_BASE = 0x7FFE0000  # KUSER_SHARED_DATA: the loader must relocate


class Ctx:
    def __init__(self, arch):
        self.m = config.MACHINES[arch]
        self.common = os.path.join(config.WORK, arch, "common")
        self.work = os.path.join(config.WORK, arch, "work")
        e = self.m.emul
        # No GNU ld targets ARM64 PE here: its MinGW cells have LLD alone as
        # the reference (both personalities follow it).
        self.linkers = [n for n in LINKERS if self.m.gnu or n != "gnu"]
        self.cmds = {
            "lld_link": [config.LLD, "-flavor", "link"],
            "bald_link": [os.path.join(BIN, "lld-link")],
            "gnu": [self.m.gnu_ld, "-m", e],
            "lld_mingw": [config.LLD, "-flavor", "gnu", "-m", e],
            "bald_ld": [os.path.join(BIN, "ld"), "-m", e],
            "bald_lld": [os.path.join(BIN, "ld.lld"), "-m", e],
        }

    def c(self, name):
        return os.path.join(self.common, name)

    def mc(self, src, obj, cwd):
        return sh(self.m.mc() + [src, "-o", obj], cwd)

    def build_common(self):
        os.makedirs(self.common, exist_ok=True)
        os.makedirs(self.work, exist_ok=True)
        m = self.m.name
        if m == "arm64":
            srcs = {"other.s": cells.ARM64_OTHER, "libdef.s": cells.ARM64_LIBDEF,
                    "tlssup.s": cells.ARM64_TLSSUP}
        else:
            srcs = {"other.s": cells.other_object(m), "libdef.s": cells.libdef(m),
                    "tlssup.s": cells.tlssup(m)}
        files = {**srcs, "libdef.def": cells.LIBDEF_DEF,
                 "t.def": "LIBRARY t.dll\nEXPORTS\n  observe\n  cell_expected\n"}
        k32 = ["ExitProcess", "GetStdHandle", "WriteFile", "SetUnhandledExceptionFilter"]
        if m == "i386":
            k32 = ["ExitProcess@4", "GetStdHandle@4", "WriteFile@20",
                   "SetUnhandledExceptionFilter@4"]
        files["kernel32.def"] = "LIBRARY kernel32.dll\nEXPORTS\n" + "".join(
            f"  {n}\n" for n in k32)
        for name, text in files.items():
            with open(self.c(name), "w") as f:
                f.write(text)
        cc = [config.CLANG, f"--target={self.m.triple}", "-c", "-O1", "-ffreestanding",
              "-fno-builtin", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
              os.path.join(HERE, "start.c")]
        lld = self.cmds["lld_link"] + ["/nologo", "/nodefaultlib", f"/machine:{self.m.lld_machine}"]
        if m == "i386":
            lld.append("/safeseh:no")
        kill = ["-k"] if m == "i386" else []
        steps = [
            cc + ["-o", "start.o"],
            cc + ["-DLOADER", "-o", "loader.o"],
            cc + ["-DDLLMAIN", "-o", "dllmain.o"],
            cc + ["-DDLLMAIN", "-DNO_DRECTVE", "-o", "dllmain_link.o"],
            self.m.mc() + ["other.s", "-o", "other.o"],
            self.m.mc() + ["libdef.s", "-o", "libdef.o"],
            self.m.mc() + ["tlssup.s", "-o", "tlssup.o"],
            [config.DLLTOOL, "-m", self.m.dlltool_m, *kill, "-d", "kernel32.def", "-l",
             "kernel32.lib"],
            [config.DLLTOOL, "-m", self.m.dlltool_m, "-d", "libdef.def", "-l", "libdef.lib"],
            [config.DLLTOOL, "-m", self.m.dlltool_m, "-d", "t.def", "-l", "t.lib"],
            lld + ["/dll", "/noentry", f"/base:{self.m.default_dll_base + 0x20000000:#x}",
                   "/export:dso_d,DATA", "/export:dso_f", "libdef.o", "/out:libdef.dll"],
        ]
        if self.m.runs:
            steps.append(lld + ["/entry:start", "/subsystem:console", "/fixed",
                                f"/base:{self.m.default_exe_base:#x}", "loader.o", "t.lib",
                                "kernel32.lib", "/out:loader.exe"])
        for cmd in steps:
            rc, _, e = sh(cmd, self.common)
            if rc:
                sys.exit(f"common build failed: {cmd}\n{e}")

    # ------------------------------------------------------------ linking
    def link_cmd(self, lname, cell, outdir, tls, f=None, extra=()):
        """(arguments, product path) of the cell's link by lname, run in
        outdir. f overrides the t.o and other.o paths and adds options
        (warm.py); extra goes right after the linker's own words."""
        m = self.m
        out = cell["out"]
        dll = out.startswith("dll")
        product = os.path.join(outdir, "t.dll" if dll else "t.exe")
        link = LINKERS[lname][0] == "link"
        entry_obj = ("dllmain_link.o" if link else "dllmain.o") if dll else "start.o"
        f = f or {}
        objs = [self.c(entry_obj), f.get("t", "../t.o"), f.get("other", self.c("other.o"))]
        if tls:
            objs.append(self.c("tlssup.o"))
        libs = [self.c("libdef.lib"), self.c("kernel32.lib")]
        opts = list(f.get("opts", {}).get(LINKERS[lname][0], ()))
        if LINKERS[lname][0] == "link":
            a = self.cmds[lname] + list(extra) + opts + [
                "/nologo", "/nodefaultlib", f"/machine:{m.lld_machine}", "/subsystem:console"]
            if m.name == "i386":
                a.append("/safeseh:no")
            a += ["/dll", "/entry:dllmain", f"/def:{self.c('t.def')}"] if dll else ["/entry:start"]
            a += {"exe_fixed": ["/fixed"],
                  "exe_low": ["/base:0x400000", "/largeaddressaware:no"],
                  "exe_reloc": [f"/base:{EXE_RELOC_BASE:#x}"],
                  "dll_reloc": [f"/base:{m.default_exe_base:#x}"]}.get(out, [])
            return a + objs + libs + [f"/out:{product}"], product
        u = m.u
        a = self.cmds[lname] + list(extra) + opts + ["--subsystem", "console"]
        if dll:
            a += ["--dll", "-e", f"{u}dllmain" + ("@12" if m.name == "i386" else "")]
        else:
            a += ["-e", f"{u}start"]
        if out == "exe_fixed":
            a += ["--disable-dynamicbase", "--disable-reloc-section"]
        elif out == "exe_low":
            # (GNU ld 2.42 has no --disable-large-address-aware for pep, and
            # LLD's MinGW driver none at all: the flag stays as each sets it.)
            a += ["--image-base=0x400000"]
        elif out == "exe_reloc":
            a += [f"--image-base={EXE_RELOC_BASE:#x}"]
        elif out == "dll_reloc":
            a += [f"--image-base={m.default_exe_base:#x}"]
        return a + ["-o", product] + objs + libs, product

    def link_one(self, lname, cell, d, tls):
        outdir = os.path.join(d, lname)
        os.makedirs(outdir, exist_ok=True)
        cmd, product = self.link_cmd(lname, cell, outdir, tls)
        rc, _, e = sh(cmd, outdir)
        bald = lname.startswith("bald")
        if bald and (rc == 101 or "panicked" in e or (rc < 0 and rc != -999)):
            line = next((x for x in e.splitlines() if "panicked" in x), first_line(e))
            return "PANIC", line[:300], None
        if rc == -999:
            return ("PANIC" if bald else "REFUSE"), "TIMEOUT", None
        if rc != 0 or not os.path.exists(product):
            return "REFUSE", first_line(e), None
        return self.run_product(cell, outdir, product), "", product

    def run_product(self, cell, outdir, product):
        """Runs a linked image (a DLL through loader.exe) in outdir."""
        if not self.m.runs:
            return arm64eval.evaluate(product, cell)
        os.link(self.c("libdef.dll"), os.path.join(outdir, "libdef.dll"))
        exe = product
        if cell["out"].startswith("dll"):
            exe = os.path.join(outdir, "loader.exe")
            os.link(self.c("loader.exe"), exe)
        return run_exe(exe, outdir)

    def do_cell(self, cell, keep=False):
        d = os.path.join(self.work, cell["id"])
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        src, expected, patches = cells.cell_source(cell)
        with open(os.path.join(d, "t.s"), "w") as f:
            f.write(src)
        rc, _, e = self.mc("t.s", "t.o", d)
        rec = dict(cell)
        rec["expected"] = None if expected is None else "%x" % expected
        if not rc and patches:
            try:
                coffpatch.patch(os.path.join(d, "t.o"), patches)
            except ValueError as ex:
                rc, e = 1, f"coffpatch: {ex}"
        if rc:
            rec["verdict"] = {"link": "harness_asm_error", "mingw": "harness_asm_error"}
            rec["asm_error"] = first_line(e)
        else:
            tls = cell["sym"].startswith("tl_")
            res, products = {}, {}
            for lname in self.linkers:
                o, det, prod = self.link_one(lname, cell, d, tls)
                res[lname] = (o, det)
                products[lname] = prod
            rec["res"] = res
            rec["verdict"] = {f: judge(res, rec["expected"], f) for f in ("link", "mingw")}
            rec["shape_verdict"] = {}
            shapes = {}
            for fam in ("link", "mingw"):
                names = [n for n in self.linkers if LINKERS[n][0] == fam]
                if all(res[n][0].startswith("RUN:") for n in names):
                    for n in names:
                        shapes[n] = peshape.shape(products[n])
                    v = judge_shape(shapes, fam)
                    rec["shape_verdict"][fam] = v
                    if v != "shape_agree":
                        rec.setdefault("shape", {}).update({n: shapes[n] for n in names})
        if not keep:
            shutil.rmtree(d, ignore_errors=True)
        return rec


def run_exe(path, cwd):
    outf = os.path.join(cwd, "run.out")
    try:
        with open(outf, "w") as o:
            p = subprocess.run([config.WINE, path], cwd=cwd, stdin=subprocess.DEVNULL, stdout=o,
                               stderr=subprocess.STDOUT, timeout=30, env=WINE_ENV)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        return "RUN:TIMEOUT"
    text = open(outf, errors="replace").read()
    mt = re.search(r"^V (\S+)", text, re.M)
    if mt:
        v = mt.group(1)
        return "RUN:" + (v if v == "CRASH" else "%x" % int(v, 16))
    if rc < 0:
        return f"RUN:SIG{-rc}"
    return f"RUN:EXIT{rc}:{text.strip()[:80]}"


def judge(res, expected, fam):
    """The ELF grid's oracle per driver family. lld-link: bald must match LLD.
    MinGW: when GNU ld and LLD agree both personalities must match them, else
    bald-as-ld follows GNU ld and bald-as-ld.lld follows LLD."""
    refs = triage.references(res, fam, lambda n: res[n][0])
    pers = [(p, b) for b, (f, p) in LINKERS.items() if f == fam and p]
    outs = {b: res[b][0] for _, b in pers}
    if "PANIC" in outs.values():
        return "panic"
    if all(outs[b] in refs[p][1] for p, b in pers):
        vals = list(outs.values()) + [res[refs[p][0]][0] for p, _ in pers]
        if all(v == "REFUSE" for v in vals):
            return "all_refuse"
        if all(v.startswith("RUN:") for v in vals) and len(set(vals)) == 1:
            exp = "RUN:" + expected if expected is not None else None
            if exp and vals[0] not in (exp, "RUN:LINKED"):
                return "agree_unexpected"
            return "agree_run"
        return "agree_mixed"
    kinds = set()
    for p, b in pers:
        o, (rname, acc) = outs[b], refs[p]
        r = res[rname][0]
        if o in acc:
            continue
        if o.startswith("RUN:") and r.startswith("RUN:"):
            kinds.add("cand_runtime")
        elif o == "REFUSE" and r.startswith("RUN:"):
            kinds.add("cand_bald_refuses")
        elif o.startswith("RUN:") and r == "REFUSE":
            kinds.add("cand_bald_accepts")
        else:
            kinds.add("cand_other")
    return "+".join(sorted(kinds))


def judge_shape(shapes, fam):
    names = [n for n in LINKERS if LINKERS[n][0] == fam and n in shapes]
    if any(shapes.get(n) is None for n in names):
        return "shape_unreadable"
    refs = triage.references(shapes, fam, lambda n: shapes[n])
    pers = [(p, b) for b, (f, p) in LINKERS.items() if f == fam and p]
    if all(shapes[b] in refs[p][1] for p, b in pers):
        rs = {shapes[n] for n in names if LINKERS[n][1] is None}
        return "shape_agree" if len(rs) == 1 else "shape_mixed"
    return "shape_cand"


def snapshot_bald():
    """Hard-links the bald binary (as rg's snapshot does) so a concurrent
    rebuild does not change it mid-run; personalities by symlink name."""
    os.makedirs(BIN, exist_ok=True)
    snap = os.path.join(BIN, "bald")
    if os.path.lexists(snap):
        os.unlink(snap)
    try:
        os.link(config.BALD, snap)
    except OSError:
        snap = config.BALD
    for name in ("lld-link", "ld", "ld.lld"):
        link = os.path.join(BIN, name)
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(snap, link)
    st = os.stat(snap)
    return dict(bald=config.BALD, bald_mtime=time.strftime("%Y-%m-%d %H:%M:%S",
                                                           time.localtime(st.st_mtime)))


def release_snapshot():
    for name in ("bald", "lld-link", "ld", "ld.lld"):
        path = os.path.join(BIN, name)
        if os.path.lexists(path):
            os.unlink(path)
    if os.path.isdir(BIN):
        os.rmdir(BIN)


def start_wine():
    """A persistent wineserver and a booted prefix, so that runs do not pay
    for (or race on) prefix start-up, and no service holds our pipes."""
    subprocess.run(["wineserver", "-p"], env=WINE_ENV, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([config.WINE, "cmd", "/c", "exit"], env=WINE_ENV, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)


def tool_versions(ctx):
    def first(cmd):
        try:
            rc, o, e = sh(cmd, "/")
        except OSError:
            return "?"
        return (o or e).splitlines()[0] if (o or e) else "?"
    return dict(gnu=first([ctx.m.gnu_ld, "--version"]) if ctx.m.gnu else "-",
                lld=first([config.LLD, "-flavor", "gnu", "--version"]),
                llvm_mc=first([config.LLVM_MC, "--version"])[:60] + " " +
                first([config.LLVM_MC, "--version"])[60:],
                wine=first([config.WINE, "--version"]))


def selected_cells(arch, args):
    cs = cells.enumerate_cells(arch)
    if args.filter:
        rx = re.compile(args.filter)
        cs = [c for c in cs if rx.search(c["id"])]
    if getattr(args, "limit", None):
        cs = cs[: args.limit]
    return cs


def arches(args):
    names = args.arch.split(",") if args.arch else ["amd64", "i386"]
    for n in names:
        if n not in config.MACHINES:
            sys.exit(f"unknown arch {n}; known: {', '.join(config.MACHINES)}")
    return names


def cmd_run(args):
    os.makedirs(RESULTS, exist_ok=True)
    meta = snapshot_bald()
    start_wine()
    try:
        for arch in arches(args):
            ctx = Ctx(arch)
            cs = selected_cells(arch, args)
            if not cs:
                continue
            ctx.build_common()
            shutil.rmtree(ctx.work, ignore_errors=True)
            os.makedirs(ctx.work)
            t0 = time.time()
            path = os.path.join(RESULTS, f"{arch}.jsonl")
            keep = {}
            if args.filter or args.limit:
                valid = {c["id"] for c in cells.enumerate_cells(arch)}
                keep = {r["id"]: r for r in load_results([arch]) if r["id"] in valid}
            n = 0
            with cf.ThreadPoolExecutor(args.jobs) as ex:
                for rec in ex.map(lambda c: ctx.do_cell(c, args.keep), cs):
                    keep[rec["id"]] = rec
                    n += 1
                    if n % 250 == 0:
                        print(f"{arch}: {n}/{len(cs)} {time.time() - t0:.0f}s", flush=True)
            with open(path + ".tmp", "w") as f:
                for rec in keep.values():
                    f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            os.replace(path + ".tmp", path)
            el = time.time() - t0
            mt = dict(meta, arch=arch, cells=len(cs), seconds=round(el), jobs=args.jobs,
                      filter=args.filter, **tool_versions(ctx))
            if args.filter or args.limit:
                mt["partial"] = True
            with open(os.path.join(RESULTS, f"{arch}.meta.json"), "w") as f:
                json.dump(mt, f, indent=1)
            print(f"{arch}: {len(cs)} cells in {el:.0f}s")
            if not args.keep:
                shutil.rmtree(ctx.work, ignore_errors=True)
    finally:
        release_snapshot()
    cmd_report(args)


def load_results(names):
    recs = []
    for arch in names:
        path = os.path.join(RESULTS, f"{arch}.jsonl")
        if os.path.exists(path):
            recs += [json.loads(x) for x in open(path)]
    return recs


def rejudge(rec):
    """Recompute a stored record's expected value and run verdicts from the
    current cell definitions, so that a fix to an expected value needs no
    relink (the value cell_expected() returned only set the exit code)."""
    if not rec.get("res"):
        return rec
    exp = cells.cell_source(rec)[1]
    rec["expected"] = None if exp is None else "%x" % exp
    rec["verdict"] = {f: judge(rec["res"], rec["expected"], f) for f in ("link", "mingw")}
    return rec


def cmd_report(args):
    names = arches(args)
    recs = [rejudge(r) for r in load_results(names)]
    if not recs:
        sys.exit(f"no results under {RESULTS}")
    text = triage.report(recs, names, verbose=getattr(args, "verbose", False))
    path = os.path.join(RESULTS, "report.txt")
    with open(path, "w") as f:
        f.write(text)
    summary = text.split("\n## ")[0]
    print(summary)
    print(f"full report: {path}")
    if getattr(args, "fail_on_untriaged", False):
        bad = re.findall(r"\b(?:UNTRIAGED|panic)=(\d+)", summary)
        if any(int(n) for n in bad):
            sys.exit("untriaged mismatches or panics: see the report above")


def cmd_one(args):
    arch = args.id.split("-", 1)[0]
    if arch not in config.MACHINES:
        sys.exit(f"cell ids start with a machine: {', '.join(config.MACHINES)}")
    ctx = Ctx(arch)
    cs = {c["id"]: c for c in cells.enumerate_cells(arch)}
    if args.id not in cs:
        sys.exit(f"no cell {args.id}")
    snapshot_bald()
    start_wine()
    try:
        ctx.build_common()
        rec = ctx.do_cell(cs[args.id], keep=True)
    finally:
        release_snapshot()
    print(json.dumps(rec, indent=1))
    print("kept in", os.path.join(ctx.work, args.id))


def cmd_list(args):
    for arch in arches(args):
        cs = selected_cells(arch, args)
        for c in cs:
            print(c["id"])
        print(f"# {arch}: {len(cs)} cells", file=sys.stderr)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = p.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run")
    r.add_argument("--fail-on-untriaged", action="store_true")
    r.add_argument("--arch")
    r.add_argument("--jobs", type=int, default=os.cpu_count())
    r.add_argument("--filter")
    r.add_argument("--limit", type=int)
    r.add_argument("--keep", action="store_true")
    r.add_argument("-v", "--verbose", action="store_true")
    rp = sp.add_parser("report")
    rp.add_argument("--fail-on-untriaged", action="store_true")
    rp.add_argument("--arch")
    rp.add_argument("-v", "--verbose", action="store_true")
    o = sp.add_parser("one")
    o.add_argument("id")
    ls = sp.add_parser("list")
    ls.add_argument("--arch")
    ls.add_argument("--filter")
    import coff_warm as warm  # the warm mode (coff_warm.py): warm, warm-report, warm-one
    cmds = {"run": cmd_run, "report": cmd_report, "one": cmd_one, "list": cmd_list,
            **warm.add_parsers(sp)}
    a = p.parse_args()
    cmds[a.cmd](a)


if __name__ == "__main__":
    main()
