"""Warm mode of the PE/COFF grid: bald's incremental relinks (lld-link
`/incremental`, MinGW `--incremental`) against cold links (BALD_CACHE=0) of
the same inputs. The ELF grid's warm mode (scripts/reloc-grid/warm.py)
describes the procedure; this module supplies the COFF cells, edits, link
commands and Wine runs, and shares its sampling, judging and report
(scripts/reloc-grid/warmcore.py). See README.md (Warm mode).

The repo's definition of equal is byte-identical (docs/compatibility.md,
"Incremental relinking": "Supported cases are tested against scratch links
with the same incremental layout"), except for a re-placing patch, whose
"output matches a full link in behaviour, not bytes": there only the run
result is compared (rule DOC-pe-replace in warm-known-differences.toml).
"""

import collections
import concurrent.futures as cf
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import time

import coff_cells as cells
import coff_config as config
import coffpatch


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


warmcore = _load("rg_warmcore", os.path.join(config.RELOC_GRID, "warmcore.py"))
grid = None  # coff-grid/grid.py, set by add_parsers (it imports this module)

# PE reuse needs /incremental (--incremental): without it bald keeps no
# cache, so "plain" only checks that nothing is reused.
MODES = {"incr": {"link": ["/incremental"], "mingw": ["--incremental"]},
         "plain": {"link": [], "mingw": []}}
DEFAULT_MODES = "incr"
PERSONALITIES = ("bald_link", "bald_ld", "bald_lld")
DEFAULT_PERSONALITIES = "bald_link,bald_ld"
EDITS = ("null", "bytes", "addend", "vis", "weak", "undefweak", "move_obj", "grow", "pad",
         "opt", "rename")
OPT = {"link": ["/nxcompat:no"], "mingw": ["--disable-nxcompat"]}
RENAMED = "otheR.o"
RULES = os.environ.get("COFF_GRID_WARM_RULES",
                       os.path.join(config.HERE, "warm-known-differences.toml"))


def env(cache):
    e = dict(os.environ, LC_ALL="C")
    e.pop("BALD_CACHE", None)
    if not cache:
        e["BALD_CACHE"] = "0"
    return e


def sh(cmd, cwd, cache, timeout=60):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           env=env(cache), errors="replace")
        return p.returncode, p.stderr
    except subprocess.TimeoutExpired:
        return -999, "TIMEOUT"


def link_state(rc, err, product):
    if rc == 101 or "panicked" in err or rc == -999 or rc < 0:
        return "PANIC"
    return "OK" if rc == 0 and os.path.exists(product) else "REFUSE"


# ---------------------------------------------------------------- sources
SECTION_LINE = re.compile(r"^(\.data|\.text|\.section [^\n]*)$", re.M)


def find_def(text, name):
    """(block, section directive) of name's definition in text, or None."""
    if name.endswith("abs_sym"):
        m = re.search(rf"^\.globl {re.escape(name)}\n\.set {re.escape(name)}, \S+\n", text, re.M)
    else:
        m = re.search(rf"^(?:\.(?:globl|weak) {re.escape(name)}\n)?{re.escape(name)}:[^\n]*\n"
                      r"(?:    [^\n]*\n)*", text, re.M)
    if not m:
        return None
    secs = [s.group(1) for s in SECTION_LINE.finditer(text, 0, m.start())]
    return m.group(0), (secs[-1] if secs else ".text")


def where(st, name):
    for key in ("t", "other"):
        d = find_def(st[key], name)
        if d:
            return key, d
    return None, None


def set_bind(block, name, bind):
    """globl | weak | local."""
    body = "\n".join(x for x in block.split("\n")
                     if x not in (f".globl {name}", f".weak {name}"))
    return (f".{bind} {name}\n" if bind != "local" else "") + body


def bind_of(block, name):
    if f".globl {name}\n" in block:
        return "globl"
    if f".weak {name}\n" in block:
        return "weak"
    return "local"


def flip_magic(block):
    m = re.search(r"0x[0-9a-f]+", block)
    if not m:
        return None
    v = int(m.group(0), 16) ^ (1 << 16)
    return block[:m.start()] + f"{v:#x}" + block[m.end():]


def apply_edit(cell, st, edit):
    m = cell["arch"]
    u = "_" if m == "i386" else ""
    name = cells.sym_name(cell["sym"], m)
    n = dict(st)
    if edit == "null":
        return n, None
    if edit == "opt":
        n["opts"] = OPT
        return n, None
    if edit == "rename":
        n["other_name"] = RENAMED
        return n, None
    if edit == "grow":
        n["t"] = st["t"] + f".text\n.globl {u}pad_fn\n{u}pad_fn:\n    .zero 16\n"
        return n, None
    if edit == "pad":
        n["t"] = st["t"] + ".text\n    .zero 16\n"
        return n, None
    if edit == "addend":
        for a in (8, 0, -8, 16):
            if a == cell["addend"]:
                continue
            c2 = dict(cell, addend=a)
            try:
                src, _, _ = cells.cell_source(c2)
            except Exception:
                continue
            if src != st["t"]:
                n["t"], n["cell"] = src, c2
                return n, None
        return None, "no other addend"
    key, d = where(st, name)
    if edit == "bytes":
        if d is None or flip_magic(d[0]) is None:
            key, d = where(st, f"{u}gs_d")
        n[key] = st[key].replace(d[0], flip_magic(d[0]))
        return n, None
    if edit == "undefweak" and cell["sym"] == "wu":
        n["other"] = st["other"] + (f".data\n.globl {name}\n{name}: .quad 0x5a5a\n"
                                    "    .zero 24\n")
        return n, None
    if d is None:
        return None, "target not defined in the inputs"
    block, sec = d
    b = bind_of(block, name)
    if edit == "vis":  # COFF has no visibility: external <-> static
        n[key] = st[key].replace(block, set_bind(block, name, "local" if b != "local"
                                                 else "globl"))
        return n, None
    if edit == "weak":
        n[key] = st[key].replace(block, set_bind(block, name, "globl" if b == "weak"
                                                 else "weak"))
        return n, None
    if edit == "undefweak":
        n[key] = st[key].replace(block, "")
        if f".weak {name}\n" not in n["t"]:
            n["t"] += f".weak {name}\n"
        return n, None
    if edit == "move_obj":
        dest = "other" if key == "t" else "t"
        moved = block if b != "local" else set_bind(block, name, "globl")
        n[key] = st[key].replace(block, "")
        n[dest] = n[dest] + f"{sec}\n{moved}"
        return n, None
    raise ValueError(edit)


# ---------------------------------------------------------------- building
def build(ctx, st, d, prev=None):
    os.makedirs(d, exist_ok=True)
    if prev is None or st["t"] != prev["t"] or st["cell"] != prev["cell"]:
        with open(os.path.join(d, "t.s"), "w") as f:
            f.write(st["t"])
        rc, _, e = ctx.mc("t.s", "t.o", d)
        if rc:
            return False, "t.s: " + grid.first_line(e)
        patches = cells.cell_source(st["cell"])[2]
        if patches:
            try:
                coffpatch.patch(os.path.join(d, "t.o"), patches)
            except ValueError as ex:
                return False, f"coffpatch: {ex}"
    if prev is None or st["other"] != prev["other"]:
        with open(os.path.join(d, "other.s"), "w") as f:
            f.write(st["other"])
        rc, _, e = ctx.mc("other.s", "other.o", d)
        if rc:
            return False, "other.s: " + grid.first_line(e)
    return True, ""


def changed_files(st, prev):
    out = []
    if st["t"] != prev["t"] or st["cell"] != prev["cell"]:
        out.append("t.o")
    if st["other"] != prev["other"]:
        out.append("other.o")
    return out


def put(src, dst):
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "r+b" if os.path.exists(dst) else "wb") as f:
        f.write(data)
        f.truncate()


def pe_diff(a, b):
    """The differing parts of two PE images: "headers" (DOS, COFF and
    optional headers; "timestamp" when only TimeDateStamp moved), "sectab",
    section names, or "size"."""
    try:
        pa, pb = struct.unpack_from("<I", a, 0x3C)[0], struct.unpack_from("<I", b, 0x3C)[0]
        na, nb = struct.unpack_from("<HH", a, pa + 4)[1], struct.unpack_from("<HH", b, pb + 4)[1]
        oa = struct.unpack_from("<H", a, pa + 20)[0]
        ob = struct.unpack_from("<H", b, pb + 20)[0]
    except struct.error:
        return "unreadable"
    parts = []
    ha, hb = a[:pa + 24 + oa], b[:pb + 24 + ob]
    if ha != hb:
        if len(ha) == len(hb) and ha[:pa + 8] + ha[pa + 12:] == hb[:pb + 8] + hb[pb + 12:]:
            parts.append("timestamp")
        else:
            parts.append("headers")

    def secs(x, p, n, o):
        out = {}
        for i in range(n):
            nm, vs, va, rs, rp = struct.unpack_from("<8sIIII", x, p + 24 + o + 40 * i)
            out[nm.rstrip(b"\0").decode("latin-1")] = (vs, va, x[rp:rp + rs])
        return out

    sa, sb = secs(a, pa, na, oa), secs(b, pb, nb, ob)
    if a[pa + 24 + oa:pa + 24 + oa + 40 * na] != b[pb + 24 + ob:pb + 24 + ob + 40 * nb]:
        parts.append("sectab")
    for k in sorted(set(sa) | set(sb)):
        if sa.get(k) != sb.get(k):
            parts.append(("+" if k not in sa else "-" if k not in sb else "") + k)
    if not parts:
        parts.append("size" if len(a) != len(b) else "padding")
    return " ".join(parts)


# ---------------------------------------------------------------- one relink
def relink(ctx, cell, root, base, st, edit, mode, lname, edir, keep, tls):
    fam = grid.LINKERS[lname][0]
    d = os.path.join(root, f"{edit}-{mode}-{lname}")
    shutil.rmtree(d, ignore_errors=True)
    cold = os.path.join(d, "cold")
    os.makedirs(cold)
    for name in ("t.o", "other.o"):
        put(os.path.join(root, "base", name), os.path.join(d, name))

    def files(s):
        return dict(t=os.path.join(d, "t.o"), other=os.path.join(d, s["other_name"]),
                    opts=s["opts"])

    flags = ["--no-fork", "--stats"] + MODES[mode][fam]
    cmd, product = ctx.link_cmd(lname, cell, d, tls, files(base), flags)
    rc, err = sh(cmd, d, True)
    seed = link_state(rc, err, product)
    for name in changed_files(st, base):
        put(os.path.join(edir, name), os.path.join(d, name))
    if st["other_name"] != base["other_name"]:
        os.rename(os.path.join(d, base["other_name"]), os.path.join(d, st["other_name"]))
    cmd, product = ctx.link_cmd(lname, cell, d, tls, files(st), flags)
    wrc, werr = sh(cmd, d, True)
    path, why = warmcore.fast_path(werr)
    werr = warmcore.strip_stats(werr)
    ccmd, cprod = ctx.link_cmd(lname, cell, cold, tls, files(st), flags)
    crc, cerr = sh(ccmd, cold, False)
    cerr = warmcore.strip_stats(cerr)
    warm, cold_s = link_state(wrc, werr, product), link_state(crc, cerr, cprod)
    r = dict(e=edit, m=mode, p=lname, path=path)
    if seed != "OK":
        r["seed"] = seed
    if why:
        r["why"] = why
    equal = None
    if warm == "OK" and cold_s == "OK":
        wb, cb = open(product, "rb").read(), open(cprod, "rb").read()
        equal = wb == cb
        if not equal:
            r["diff"] = pe_diff(wb, cb)
    wrun = crun = None
    if warm == "OK":
        wrun = ctx.run_product(cell, d, product)
    if cold_s == "OK" and (not equal or wrun is None):
        crun = ctx.run_product(cell, cold, cprod)
    elif equal:
        crun = wrun
    kind = warmcore.divergence(seed, warm, cold_s, equal, wrun, crun)
    r["run"] = wrun
    if kind:
        r.update(kind=kind, seed=seed, warm=warm if warm != "OK" else wrun,
                 cold=cold_s if cold_s != "OK" else crun,
                 msg=grid.first_line(werr if warm != "OK" else cerr) if warm != cold_s else "")
        if seed == "PANIC":
            r["msg"] = "seed: " + grid.first_line(err)
        elif "PANIC" in (warm, cold_s):
            r["msg"] = next((x for x in (werr + cerr).splitlines() if "panicked" in x),
                            grid.first_line(werr or cerr))[:300]
    if not keep:
        shutil.rmtree(d, ignore_errors=True)
    return r


def do_cell(ctx, cell, edits, modes, pers, keep=False):
    root = os.path.join(ctx.work, cell["id"])
    shutil.rmtree(root, ignore_errors=True)
    rec = dict(arch=cell["arch"], id=cell["id"], out=cell["out"], fam=cell["fam"],
               type=f"{cell['rtype']}/{cell['form']}", sym=cell["sym"], relinks=[], na=[])
    src, _, _ = cells.cell_source(cell)
    other = cells.other_object(cell["arch"])
    base = dict(t=src, other=other, cell=cell, opts={}, other_name="other.o")
    ok, e = build(ctx, base, os.path.join(root, "base"))
    if not ok:
        rec["asm_error"] = e
        shutil.rmtree(root, ignore_errors=True)
        return rec
    tls = cell["sym"].startswith("tl_")
    for edit in edits:
        st, why = apply_edit(cell, base, edit)
        if st is None:
            rec["na"].append(edit)
            continue
        edir = os.path.join(root, "edit-" + edit)
        if changed_files(st, base):
            shutil.copytree(os.path.join(root, "base"), edir, dirs_exist_ok=True)
            ok, e = build(ctx, st, edir, base)
            if not ok:
                rec["na"].append(edit)
                rec.setdefault("edit_errors", {})[edit] = e
                continue
        for mode in modes:
            for lname in pers:
                rec["relinks"].append(relink(ctx, cell, root, base, st, edit, mode, lname,
                                             edir, keep, tls))
        if not keep:
            shutil.rmtree(edir, ignore_errors=True)
    if not keep:
        shutil.rmtree(root, ignore_errors=True)
    return rec


# ---------------------------------------------------------------- commands
def features(c):
    t = f"{c['rtype']}/{c['form']}"
    k, o = c["sym"], c["out"]
    return [("t", t), ("k", k), ("o", o), ("tk", t, k), ("to", t, o), ("ko", k, o),
            ("p", c["place"]), ("a", c["addend"] == 0)]


AXES = {"type": lambda c: f"{c['rtype']}/{c['form']}", "target": lambda c: c["sym"],
        "out": lambda c: c["out"], "type×out": lambda c: (c["rtype"], c["form"], c["out"])}


def results_path(arch, ext="jsonl"):
    return os.path.join(grid.RESULTS, f"{arch}.warm.{ext}")


def pick(spec, known, what):
    if spec == "all":
        return list(known)
    names = spec.split(",")
    for n in names:
        if n not in known:
            raise SystemExit(f"unknown {what} {n}; known: {', '.join(known)}")
    return names


def cmd_warm(args):
    os.makedirs(grid.RESULTS, exist_ok=True)
    edits = pick(args.edits, EDITS, "edit")
    modes = pick(args.modes, MODES, "mode")
    pers = pick(args.personalities, PERSONALITIES, "personality")
    meta = grid.snapshot_bald()
    grid.start_wine()
    try:
        for arch in args.arch.split(","):
            if arch == "arm64":
                raise SystemExit("warm mode covers amd64 and i386 (ARM64 cells do not run)")
            ctx = grid.Ctx(arch)
            allc = cells.enumerate_cells(arch)
            cs = allc
            if args.filter:
                rx = re.compile(args.filter)
                cs = [c for c in cs if rx.search(c["id"])]
            order = warmcore.sample(cs, features, args.sample or len(cs), args.seed)
            ctx.build_common()
            shutil.rmtree(ctx.work, ignore_errors=True)
            os.makedirs(ctx.work)
            t0 = time.time()
            done = []

            def one(c):
                if args.budget and time.time() - t0 > args.budget:
                    return None
                return do_cell(ctx, c, edits, modes, pers, args.keep)

            with cf.ThreadPoolExecutor(args.jobs) as ex:
                for rec in ex.map(one, order):
                    if rec is None:
                        continue
                    done.append(rec)
                    if len(done) % 25 == 0:
                        nd = sum(1 for r in done for x in r["relinks"] if x.get("kind"))
                        print(f"{arch}: {len(done)} cells {time.time() - t0:.0f}s,"
                              f" {nd} divergences", flush=True)
            el = time.time() - t0
            with open(results_path(arch) + ".tmp", "w") as f:
                for rec in done:
                    f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            os.replace(results_path(arch) + ".tmp", results_path(arch))
            ids = {r["id"] for r in done}
            sampled = [c for c in cs if c["id"] in ids]
            m = dict(meta, arch=arch, cells=len(done), universe_cells=len(allc),
                     seconds=round(el), jobs=args.jobs, budget=args.budget, seed=args.seed,
                     filter=args.filter, edits=edits, modes=modes, personalities=pers,
                     relinks=sum(len(r["relinks"]) for r in done),
                     coverage=warmcore.coverage(sampled, AXES),
                     universe=warmcore.coverage(allc, AXES))
            with open(results_path(arch, "meta.json"), "w") as f:
                json.dump(m, f, indent=1)
            print(f"{arch}: {len(done)} cells, {m['relinks']} relinks in {el:.0f}s")
            if not args.keep:
                shutil.rmtree(ctx.work, ignore_errors=True)
    finally:
        grid.release_snapshot()
    cmd_warm_report(args)


def divergences(rec):
    out = []
    for x in rec.get("relinks", []):
        if not x.get("kind"):
            continue
        out.append(dict(arch=rec["arch"], cell=rec["id"], out=rec["out"], fam=rec["fam"],
                        type=rec["type"], sym=rec["sym"], kind=x["kind"], edit=x["e"],
                        mode=x["m"], personality=x["p"].replace("bald_", ""), path=x["path"],
                        why=x.get("why", ""), diff=x.get("diff", ""), msg=x.get("msg", ""),
                        warm=x.get("warm"), cold=x.get("cold")))
    return out


def cmd_warm_report(args):
    names = args.arch.split(",")
    recs, metas = [], {}
    for arch in names:
        if os.path.exists(results_path(arch)):
            recs += [json.loads(x) for x in open(results_path(arch))]
            if os.path.exists(results_path(arch, "meta.json")):
                metas[arch] = json.load(open(results_path(arch, "meta.json")))
    if not recs:
        raise SystemExit(f"no warm results under {grid.RESULTS}")
    text = warmcore.report(recs, names, divergences, warmcore.load_rules(RULES), metas,
                           verbose=getattr(args, "verbose", False))
    why = collections.Counter((x["p"], x["m"], warmcore.short_reason(x.get("why", "")))
                              for r in recs for x in r["relinks"] if x["path"] == "full")
    text += "\n## Full-link reasons (personality, mode, reason)\n\n" + "".join(
        f"{n:6d} {p} {m} {w}\n" for (p, m, w), n in why.most_common(40))
    path = os.path.join(grid.RESULTS, "report-warm.txt")
    with open(path, "w") as f:
        f.write(text)
    print(text.split("\n## ")[0])
    print(f"full report: {path}")
    if getattr(args, "fail_on_untriaged", False) and "UNTRIAGED" in text.split("## Full")[0]:
        raise SystemExit("untriaged warm divergences: see the report above")


def cmd_warm_one(args):
    arch = args.id.split("-", 1)[0]
    ctx = grid.Ctx(arch)
    cs = {c["id"]: c for c in cells.enumerate_cells(arch)}
    if args.id not in cs:
        raise SystemExit(f"no cell {args.id}")
    grid.snapshot_bald()
    grid.start_wine()
    try:
        ctx.build_common()
        rec = do_cell(ctx, cs[args.id], pick(args.edits, EDITS, "edit"),
                      pick(args.modes, MODES, "mode"),
                      pick(args.personalities, PERSONALITIES, "personality"), keep=True)
    finally:
        grid.release_snapshot()
    for x in rec["relinks"]:
        print(json.dumps(x))
    if rec.get("na"):
        print("not applicable:", ", ".join(rec["na"]), rec.get("edit_errors", ""))
    print("kept in", os.path.join(ctx.work, args.id))


def add_parsers(sp):
    global grid
    import sys
    grid = sys.modules["__main__"]
    w = sp.add_parser("warm", help="warm-versus-cold incremental relinks (coff_warm.py)")
    w.add_argument("--arch", default="amd64")
    w.add_argument("--jobs", type=int, default=os.cpu_count())
    w.add_argument("--filter")
    w.add_argument("--sample", type=int, default=0)
    w.add_argument("--budget", type=int, default=900)
    w.add_argument("--seed", type=int, default=0)
    w.add_argument("--edits", default="all")
    w.add_argument("--modes", default=DEFAULT_MODES)
    w.add_argument("--personalities", default=DEFAULT_PERSONALITIES)
    w.add_argument("--keep", action="store_true")
    w.add_argument("--fail-on-untriaged", action="store_true")
    w.add_argument("-v", "--verbose", action="store_true")
    wr = sp.add_parser("warm-report")
    wr.add_argument("--arch", default="amd64")
    wr.add_argument("-v", "--verbose", action="store_true")
    wr.add_argument("--fail-on-untriaged", action="store_true")
    wo = sp.add_parser("warm-one")
    wo.add_argument("id")
    wo.add_argument("--edits", default="all")
    wo.add_argument("--modes", default=DEFAULT_MODES)
    wo.add_argument("--personalities", default=DEFAULT_PERSONALITIES)
    return {"warm": cmd_warm, "warm-report": cmd_warm_report, "warm-one": cmd_warm_one}
