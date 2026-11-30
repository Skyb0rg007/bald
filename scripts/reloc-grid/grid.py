#!/usr/bin/env python3
"""Enumerated four-way relocation differential grid (bald as ld and as
ld.lld, GNU ld, LLD) for x86-64, aarch64, riscv64, i386, arm, ppc64le,
ppc64, loongarch64, s390x, sparc64, ppc32, m68k, sh4, riscv32, aarch64_be
and armeb. See README.md.

  grid.py run    [--arch A,B] [--jobs N] [--filter REGEX] [--limit N] [--keep] [--options P]
  grid.py report [--arch A,B] [-v] [--options P]
  grid.py one    CELL_ID
  grid.py list   [--arch A,B] [--filter REGEX] [--options P]
  grid.py warm   [--arch A,B] [--jobs N] [--budget S] [--sample N] [--edits E,F] [--modes M]
  grid.py warm-report [--arch A,B] [-v]
  grid.py warm-one CELL_ID [--edits E,F] [--modes M] [--personalities P]

--options takes none (the plain grid, the default), all, or a comma list of
option profiles (options.py); option cells run on x86_64 and aarch64 and are
stored apart from the plain ones (results/<arch>.opt.jsonl, report-opt.txt).
"""

import argparse
import concurrent.futures as cf
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402
import elfshape  # noqa: E402
import options  # noqa: E402
import triage  # noqa: E402

RESULTS = os.path.join(config.WORK, "results")
# Per-process, so that concurrent runs (say, one per architecture) do not
# share the bald snapshot.
BIN = os.path.join(config.WORK, f"bin.{os.getpid()}")
# bald as `ld` follows LLD unless asked (`ld.lld` follows it regardless); the
# `bald_ld` column is compared with GNU ld.
BASE_ENV = dict(os.environ, BALD_CACHE="0", BALD_PERSONALITY="gnu", BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL="0", LC_ALL="C")


def cells_module(arch):
    return importlib.import_module(f"cells_{arch}")


def sh(cmd, cwd, timeout=60, env=None):
    e = dict(BASE_ENV, **(env or {}))
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=e,
                           errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -999, "", "TIMEOUT"


class Ctx:
    """Per-architecture linkers and shared inputs."""

    def __init__(self, arch):
        self.arch = config.ARCHES[arch]
        self.mod = cells_module(arch)
        self.common = os.path.join(config.WORK, arch, "common")
        self.work = os.path.join(config.WORK, arch, "work")
        gnu = self.arch.gnu_ld_path()
        m = self.arch.link_m
        self.linkers = {
            "gnu": ([gnu, *m], self.arch.gnu_env()),
            "lld": ([config.LLD, "-flavor", "gnu", *m], {}),
            "bald_ld": ([os.path.join(BIN, "ld"), *m], {}),
            "bald_lld": ([os.path.join(BIN, "ld.lld"), *m], {}),
        }
        # The fetched 2.44 assembler needs its libraries, as its ld does.
        g = self.arch.gas[0]
        self.gas_env = self.arch.gnu_env() if config.BINUTILS != "system" and \
            g.startswith(config.BINUTILS) else {}

    def asm(self, src, obj, cwd, extra=()):
        """extra: assembler options a cell module's assembler() asks for
        (a list instead of "llvm-mc"; sparc64's `-K PIC` forms)."""
        extra = list(extra) if isinstance(extra, (list, tuple)) else []
        return sh(self.arch.gas + extra + [src, "-o", obj], cwd, env=self.gas_env)

    def build_common(self, opts=False):
        os.makedirs(self.common, exist_ok=True)
        os.makedirs(self.work, exist_ok=True)
        for name, text in (("other.s", self.mod.OTHER_OBJECT), ("libdef.s", self.mod.LIBDEF)):
            with open(os.path.join(self.common, name), "w") as f:
                f.write(text)
        gnu, genv = self.linkers["gnu"]
        cflags = [*self.arch.cc, "-c", "-O1", "-fPIE", "-ffreestanding", "-fno-stack-protector",
                  "-fno-builtin", "-fno-asynchronous-unwind-tables", *self.arch.cflags,
                  os.path.join(config.HERE, f"start_{self.arch.name}.c")]
        steps = [
            (cflags + ["-o", "start.o"], {}),
            # Static outputs also set up TLS and apply IRELATIVE records.
            (cflags + ["-DSTATIC_START", "-o", "start_static.o"], {}),
            (self.arch.gas + ["other.s", "-o", "other.o"], self.gas_env),
            (self.arch.gas + ["libdef.s", "-o", "libdef.o"], self.gas_env),
            (gnu + ["-shared", "-soname", "libdef.so", "-o", "libdef.so", "libdef.o"], genv),
        ]
        for cmd, env in steps:
            rc, _, e = sh(cmd, self.common, env=env)
            if rc:
                sys.exit(f"common build failed: {cmd}\n{e}")
        if opts:
            options.write_common(self.mod, self.common,
                                 lambda src, obj: self.asm(src, obj, self.common))

    def files(self):
        """The cell's inputs: t.o in the cell directory, the rest shared."""
        c = self.common
        return dict(t="t.o", start=os.path.join(c, "start.o"),
                    start_static=os.path.join(c, "start_static.o"),
                    other=os.path.join(c, "other.o"), libdef=os.path.join(c, "libdef.so"))

    def link_cmd(self, lname, cell, f=None, extra=()):
        """(command, environment, product name) of the cell's link by lname,
        run in the cell's directory. f overrides the input paths (files());
        extra goes right after the linker's own words (warm.py)."""
        cmd0, env = self.linkers[lname]
        cmd0 = cmd0 + list(extra)
        f = f or self.files()
        a = self.arch
        out = cell["out"]
        tag = lname
        start, t, other, libdef = f["start"], f["t"], f["other"], f["libdef"]
        dyn = ["-dynamic-linker", a.ldso, "-rpath", os.path.dirname(libdef)]
        # Without a sysroot dynamic outputs link against libdef.so alone and
        # are not run (RUN:LINKED); their shapes are still compared.
        sysdeps = [libdef, a.libc, a.ldso_file] if a.dynamic else [libdef]
        product = tag
        # -z notext and nothing else, unless the cell has an option profile.
        notext, opt = options.link_args(cell, self.common)
        opt = opt + list(f.get("opts", ()))
        if out == "static":
            cmd = cmd0 + ["-static", *notext, *opt, "-o", tag, f["start_static"], t, other]
        elif out in ("nopie", "pie"):
            flag = "-no-pie" if out == "nopie" else "-pie"
            cmd = cmd0 + [flag, *notext, *opt, "-o", tag] + dyn + [start, t, other] + sysdeps
        elif out == "shared":
            product = f"lib{tag}.so"
            cmd = cmd0 + ["-shared", *notext, *opt, "-o", product, t, other] + sysdeps
        else:
            product = f"{tag}.r.o"
            cmd = cmd0 + ["-r", *f.get("opts", ()), "-o", product, t, other]
        return cmd, env, product

    def link_one(self, lname, cell, d):
        """(outcome, detail, output path). outcome: REFUSE | PANIC | FINAL_REFUSE | RUN:..."""
        cmd, env, product = self.link_cmd(lname, cell)
        rc, _, e = sh(cmd, d, env=env)
        return self.finish(lname, cell, d, rc, e)

    def finish(self, lname, cell, d, rc, e, f=None):
        """Judges a link of link_cmd's (exit code rc, stderr e) and runs its
        output: GNU ld's second step for -shared and -r, then the program."""
        gnu, genv = self.linkers["gnu"]
        f = f or self.files()
        a = self.arch
        out = cell["out"]
        tag = lname
        start, libdef = f["start"], f["libdef"]
        libdir = os.path.dirname(libdef)
        dyn = ["-dynamic-linker", a.ldso, "-rpath", libdir]
        sysdeps = [libdef, a.libc, a.ldso_file] if a.dynamic else [libdef]
        product = os.path.join(d, tag)
        if out == "shared":
            product = os.path.join(d, f"lib{tag}.so")
        elif out == "r":
            product = None
        bald = lname.startswith("bald")
        if bald and (rc == 101 or "panicked" in e or (rc < 0 and rc != -999)):
            line = next((x for x in e.splitlines() if "panicked" in x), first_line(e))
            return "PANIC", line[:300], None
        if rc == -999:
            return ("PANIC" if bald else "REFUSE"), "TIMEOUT", None
        if rc != 0:
            return "REFUSE", first_line(e), None
        if out == "shared":
            # The interposition variant: the executable also defines the
            # target (another magic word) and exports it.
            ipos = [os.path.join(self.common, f"ipos_{cell['sym']}.o"), "--export-dynamic"] \
                if cell.get("ipos") else []
            rc, _, e = sh(gnu + ["-pie", "-o", tag, "-dynamic-linker", a.ldso, "-rpath",
                                 f"{d}:{libdir}", start, *ipos, f"lib{tag}.so"] + sysdeps,
                          d, env=genv)
            if rc:
                return "FINAL_REFUSE", first_line(e), product
        elif out == "r":
            rc, _, e = sh(gnu + ["-no-pie", "-o", tag] + dyn + [start, f"{tag}.r.o"] + sysdeps, d,
                          env=genv)
            if rc:
                return "FINAL_REFUSE", first_line(e), None
        if not a.dynamic and out != "static":
            return "RUN:LINKED", "", product
        executable = os.path.join(d, tag)
        result = self.run_exe(executable, d)
        check = getattr(self.mod, "check_run_value", None)
        if check is not None and re.fullmatch(r"RUN:[0-9a-fA-F]{16}", result):
            result = "RUN:" + check(cell, lname, result[4:], executable)
        return result, "", product

    def run_exe(self, path, cwd):
        rc, out, err = sh(self.arch.runner + [path], cwd, timeout=20, env=self.arch.run_env())
        if rc == 0 and out.startswith("V "):
            return "RUN:" + out.split()[1]
        if rc == -999:
            return "RUN:TIMEOUT"
        if rc < 0:
            return f"RUN:SIG{-rc}"
        if rc >= 128 and self.arch.runner:  # qemu reports a guest signal as 128+n
            return f"RUN:SIG{rc - 128}"
        diagnostic = (out + err).strip()
        # QEMU prints register contents and guest addresses after this trap
        # header. Compare the trap number, independent of image placement.
        if self.arch.runner and (trap := re.match(r"Unhandled trap: (0x[0-9a-fA-F]+)\b", diagnostic)):
            diagnostic = trap[0]
        return f"RUN:EXIT{rc}:{diagnostic[:80]}"

    def do_cell(self, cell, keep=False):
        d = os.path.join(self.work, cell["id"])
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        src, expected = self.mod.cell_source(cell)
        with open(os.path.join(d, "t.s"), "w") as f:
            f.write(src)
        which = getattr(self.mod, "assembler", lambda _: None)(src)
        if which == "llvm-mc":
            rc, _, e = sh(self.arch.llvm_mc() + ["t.s", "-o", "t.o"], d)
        else:
            rc, _, e = self.asm("t.s", "t.o", d, which)
        expected = options.adjust_expected(cell, expected, self.mod)
        rec = dict(cell)
        rec["expected"] = None if expected is None else "%016x" % expected
        if rc:
            rec["verdict"] = "harness_asm_error"
            rec["asm_error"] = first_line(e)
        else:
            post = getattr(self.mod, "post_assemble", None)
            if post:
                post(cell, os.path.join(d, "t.o"))
            res, products = {}, {}
            for lname in self.linkers:
                o, det, prod = self.link_one(lname, cell, d)
                res[lname] = (o, det)
                products[lname] = prod
            rec["res"] = res
            rec["verdict"] = judge(res, rec["expected"], cell, self.mod)
            # A module whose only reference is GNU ld (SHAPE_WITHOUT_LLD: LLD
            # lacks the target, or links nothing dynamic) compares shapes
            # when GNU ld and bald ran, with GNU's shape standing in for LLD's.
            ran = {k for k, (o, _) in res.items() if o.startswith("RUN:")}
            standin = getattr(self.mod, "SHAPE_WITHOUT_LLD", False) and \
                {"gnu", "bald_ld", "bald_lld"} <= ran
            if cell["out"] != "r" and (len(ran) == len(res) or standin):
                extra = options.shape_extras(cell)
                shapes = {k: elfshape.shape(p, cell["sym"], self.mod.DYN_TYPES, extra)
                          for k, p in products.items() if k != "lld" or "lld" in ran}
                if "lld" not in shapes:
                    shapes["lld"] = shapes["gnu"]
                rec["shape_verdict"] = judge_shape(shapes, cell, self.mod)
                if rec["shape_verdict"] != "shape_agree":
                    rec["shape"] = shapes
        # Sources are deterministic: `grid.py one CELL_ID` regenerates any cell.
        if not keep:
            shutil.rmtree(d, ignore_errors=True)
        return rec


def first_line(err):
    for line in err.splitlines():
        line = line.strip()
        # skip warnings and GNU ld's "x.o: in function `f':" context lines
        if not line or "warning" in line.lower() or line.endswith(":"):
            continue
        return line[:300]
    return err.strip()[:300]


oracle = triage.oracle


def judge(res, expected, cell, mod):
    g, l, bg, bl = (res[k][0] for k in ("gnu", "lld", "bald_ld", "bald_lld"))
    if "PANIC" in (bg, bl):
        return "panic"
    how = oracle(cell, mod)
    if how == "none":
        exp = None if expected is None else "RUN:" + expected
        if cell["out"] != "r" and any(b.startswith("RUN:") and exp and b != exp
                                      for b in (bg, bl)):
            return "cand_selfcheck"
        return "no_oracle"
    refs = triage.references(g, l, how)
    rg, rl = res[refs["ld"][0]][0], res[refs["lld"][0]][0]
    if bg in refs["ld"][1] and bl in refs["lld"][1]:
        vals = [g, l, bg, bl] if how == "both" else [rg, bg, bl]
        if all(v == "REFUSE" for v in vals):
            return "all_refuse"
        if all(v.startswith("RUN:") for v in vals) and len(set(vals)) == 1:
            if expected is not None and rg not in ("RUN:" + expected, "RUN:LINKED"):
                return "agree_unexpected"
            return "agree_run"
        return "agree_mixed"
    kinds = set()
    for b, r, acc in ((bg, rg, refs["ld"][1]), (bl, rl, refs["lld"][1])):
        if b in acc:
            continue
        if b.startswith("RUN:") and r.startswith("RUN:"):
            kinds.add("cand_runtime")
        elif b == "REFUSE" and r.startswith("RUN:"):
            kinds.add("cand_bald_refuses")
        elif b.startswith("RUN:") and r == "REFUSE":
            kinds.add("cand_bald_accepts")
        else:
            kinds.add("cand_other")
    return "+".join(sorted(kinds))


def judge_shape(shapes, cell, mod):
    g, l, bg, bl = (shapes[k] for k in ("gnu", "lld", "bald_ld", "bald_lld"))
    if None in (g, l, bg, bl):
        return "shape_unreadable"
    how = oracle(cell, mod)
    if how == "none":
        return "shape_agree"
    refs = triage.references(g, l, how)
    if bg in refs["ld"][1] and bl in refs["lld"][1]:
        return "shape_agree" if g == l else "shape_mixed"
    return "shape_cand"


def snapshot_bald():
    """Hard-links the bald binary so a concurrent rebuild does not change it
    mid-run (falls back to a copy, then to the path itself)."""
    os.makedirs(BIN, exist_ok=True)
    snap = os.path.join(BIN, "bald")
    if os.path.lexists(snap):
        os.unlink(snap)
    try:
        os.link(config.BALD, snap)
    except OSError:
        snap = config.BALD
    for name in ("ld", "ld.lld"):
        link = os.path.join(BIN, name)
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(snap, link)
    st = os.stat(snap)
    return dict(bald=config.BALD, bald_mtime=time.strftime("%Y-%m-%d %H:%M:%S",
                                                           time.localtime(st.st_mtime)),
                bald_size=st.st_size)


def release_snapshot():
    for name in ("bald", "ld", "ld.lld"):
        path = os.path.join(BIN, name)
        if os.path.lexists(path):
            os.unlink(path)
    if os.path.isdir(BIN):
        os.rmdir(BIN)


def tool_versions(ctx):
    def first(cmd, env=None):
        rc, o, e = sh(cmd + ["--version"], "/", env=env)
        return (o or e).splitlines()[0] if (o or e) else "?"
    gnu, genv = ctx.linkers["gnu"]
    return dict(gnu=first(gnu, genv), lld=first([config.LLD, "-flavor", "gnu"]),
                gas=first(ctx.arch.gas))


def all_cells(mod, args):
    names = options.select(getattr(args, "options", None))
    return options.enumerate_cells(mod, names) if names else mod.enumerate_cells()


def results_path(arch, args, ext="jsonl"):
    opt = options.select(getattr(args, "options", None))
    return os.path.join(RESULTS, f"{arch}.opt.{ext}" if opt else f"{arch}.{ext}")


def selected_cells(mod, args):
    cells = all_cells(mod, args)
    if args.filter:
        rx = re.compile(args.filter)
        cells = [c for c in cells if rx.search(c["id"])]
    if getattr(args, "limit", None):
        cells = cells[: args.limit]
    return cells


def arches(args):
    names = args.arch.split(",") if args.arch else list(config.ARCHES)
    for n in names:
        if n not in config.ARCHES:
            sys.exit(f"unknown arch {n}; known: {', '.join(config.ARCHES)}")
    return names


def cmd_run(args):
    os.makedirs(RESULTS, exist_ok=True)
    meta = snapshot_bald()
    try:
        for arch in arches(args):
            ctx = Ctx(arch)
            cells = selected_cells(ctx.mod, args)
            if not cells:
                continue
            ctx.build_common(opts=bool(options.select(args.options)))
            shutil.rmtree(ctx.work, ignore_errors=True)
            os.makedirs(ctx.work)
            t0 = time.time()
            path = results_path(arch, args)
            # A filtered run replaces only its own cells' records.
            keep = {}
            if args.filter or args.limit:
                # ... and drops records of cells the module no longer has.
                valid = {c["id"] for c in all_cells(ctx.mod, args)}
                keep = {r["id"]: r for r in load_results([arch], args) if r["id"] in valid}
            n = 0
            with cf.ThreadPoolExecutor(args.jobs) as ex:
                for rec in ex.map(lambda c: ctx.do_cell(c, args.keep), cells):
                    keep[rec["id"]] = rec
                    n += 1
                    if n % 500 == 0:
                        print(f"{arch}: {n}/{len(cells)} {time.time() - t0:.0f}s", flush=True)
            with open(path + ".tmp", "w") as f:
                for rec in keep.values():
                    f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            os.replace(path + ".tmp", path)
            el = time.time() - t0
            m = dict(meta, arch=arch, cells=len(cells), seconds=round(el), jobs=args.jobs,
                     filter=args.filter, options=args.options, binutils=config.BINUTILS,
                     **tool_versions(ctx))
            if args.filter or args.limit:
                m["partial"] = True
            with open(results_path(arch, args, "meta.json"), "w") as f:
                json.dump(m, f, indent=1)
            print(f"{arch}: {len(cells)} cells in {el:.0f}s")
            if not args.keep:
                shutil.rmtree(ctx.work, ignore_errors=True)
    finally:
        release_snapshot()
    cmd_report(args)


def load_results(names, args=None):
    recs = []
    for arch in names:
        path = results_path(arch, args)
        if os.path.exists(path):
            recs += [json.loads(x) for x in open(path)]
    return recs


def cmd_report(args):
    names = arches(args)
    recs = load_results(names, args)
    if not recs:
        sys.exit(f"no results under {RESULTS}")
    opts = bool(options.select(getattr(args, "options", None)))
    twins = [t for t in {triage.TWIN.get(n) for n in names} - set(names) if t]
    text = triage.report(recs, names, verbose=getattr(args, "verbose", False),
                         twin_recs=load_results(twins, args), opts=opts)
    path = os.path.join(RESULTS, "report-opt.txt" if opts else "report.txt")
    with open(path, "w") as f:
        f.write(text)
    summary = text.split("\n## ")[0]
    print(summary)
    print(f"full report: {path}")
    if getattr(args, "fail_on_untriaged", False):
        # A panic, or a mismatch no rule explains, is something new: a
        # regression, a new bald bug or a reference change to triage.
        bad = re.findall(r"\b(?:UNTRIAGED|panic)=(\d+)", summary)
        if any(int(n) for n in bad):
            sys.exit("untriaged mismatches or panics: see the report above")


def cmd_one(args):
    arch = max((a for a in config.ARCHES if args.id.startswith(a + "-")), key=len, default=None)
    if arch is None:
        sys.exit(f"cell ids start with an architecture: {', '.join(config.ARCHES)}")
    ctx = Ctx(arch)
    opts = "+" in args.id
    if opts:
        args.options = args.id.split("+")[1]
    cells = {c["id"]: c for c in all_cells(ctx.mod, args)}
    if args.id not in cells:
        sys.exit(f"no cell {args.id}")
    snapshot_bald()
    try:
        ctx.build_common(opts=opts)
        rec = ctx.do_cell(cells[args.id], keep=True)
    finally:
        release_snapshot()
    print(json.dumps(rec, indent=1))
    print("kept in", os.path.join(ctx.work, args.id))


def cmd_list(args):
    for arch in arches(args):
        cells = selected_cells(cells_module(arch), args)
        for c in cells:
            print(c["id"])
        print(f"# {arch}: {len(cells)} cells", file=sys.stderr)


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
    r.add_argument("--options", default="none")
    rp = sp.add_parser("report")
    rp.add_argument("--fail-on-untriaged", action="store_true")
    rp.add_argument("--arch")
    rp.add_argument("-v", "--verbose", action="store_true")
    rp.add_argument("--options", default="none")
    o = sp.add_parser("one")
    o.add_argument("id")
    ls = sp.add_parser("list")
    ls.add_argument("--arch")
    ls.add_argument("--filter")
    ls.add_argument("--options", default="none")
    import warm  # the warm mode (warm.py): warm, warm-report, warm-one
    cmds = {"run": cmd_run, "report": cmd_report, "one": cmd_one, "list": cmd_list,
            **warm.add_parsers(sp)}
    a = p.parse_args()
    cmds[a.cmd](a)


if __name__ == "__main__":
    main()
