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

import importlib.util
import os
import re
import shutil
import struct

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


sh, put = warmcore.sh, warmcore.put


def link_state(rc, err, product):
    if rc == 101 or "panicked" in err or rc == -999 or rc < 0:
        return "PANIC"
    return "OK" if rc == 0 and os.path.exists(product) else "REFUSE"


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
    r = warmcore.relink_record(
        edit, mode, lname, path, why,
        (seed, link_state(wrc, werr, product), link_state(crc, cerr, cprod)), (err, werr, cerr),
        (product, cprod), pe_diff, lambda: ctx.run_product(cell, d, product),
        lambda: ctx.run_product(cell, cold, cprod), grid.first_line)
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
    tls = cell["sym"].startswith("tl_")
    return warmcore.relink_edits(
        rec, root, base, edits, modes, pers, keep,
        lambda st, d, prev=None: build(ctx, st, d, prev),
        lambda edit: apply_edit(cell, base, edit), changed_files,
        lambda st, edit, mode, lname, edir: relink(ctx, cell, root, base, st, edit, mode, lname,
                                                   edir, keep, tls))


def features(c):
    t = f"{c['rtype']}/{c['form']}"
    k, o = c["sym"], c["out"]
    return [("t", t), ("k", k), ("o", o), ("tk", t, k), ("to", t, o), ("ko", k, o),
            ("p", c["place"]), ("a", c["addend"] == 0)]


AXES = {"type": lambda c: f"{c['rtype']}/{c['form']}", "target": lambda c: c["sym"],
        "out": lambda c: c["out"], "type×out": lambda c: (c["rtype"], c["form"], c["out"])}


def cmd_warm(args):
    os.makedirs(grid.RESULTS, exist_ok=True)
    edits = warmcore.pick(args.edits, EDITS, "edit")
    modes = warmcore.pick(args.modes, MODES, "mode")
    pers = warmcore.pick(args.personalities, PERSONALITIES, "personality")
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
            warmcore.run_arch(ctx, arch, allc, cs, features, AXES, do_cell, args, meta, edits,
                              modes, pers, grid.RESULTS)
    finally:
        grid.release_snapshot()
    cmd_warm_report(args)


def cmd_warm_report(args):
    warmcore.write_report(args, args.arch.split(","), grid.RESULTS, RULES)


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
        rec = do_cell(ctx, cs[args.id], warmcore.pick(args.edits, EDITS, "edit"),
                      warmcore.pick(args.modes, MODES, "mode"),
                      warmcore.pick(args.personalities, PERSONALITIES, "personality"), keep=True)
    finally:
        grid.release_snapshot()
    warmcore.show_one(rec, ctx.work, args.id)


def add_parsers(sp):
    global grid
    import sys
    grid = sys.modules["__main__"]
    return warmcore.add_parsers(sp, (cmd_warm, cmd_warm_report, cmd_warm_one), "coff_warm.py",
                                arch="amd64", modes=DEFAULT_MODES,
                                personalities=DEFAULT_PERSONALITIES)
