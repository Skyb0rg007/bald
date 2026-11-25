"""Warm mode of the relocation grid: bald's incremental relinks against cold
links of the same inputs. See README.md (Warm mode).

For a sampled cell, each (edit, mode, personality) gets its own directory
with private copies of the cell's inputs (t.o, other.o, libdef.so, the
start objects):

  1. seed: the cell's link with the cache enabled (`<out>.bald-cache*`),
  2. the edit rewrites some inputs in place (or the command line),
  3. warm: the same link again, through the cache,
  4. cold: the same command with BALD_CACHE=0, in `cold/`, so the output's
     own name is the same,

and the warm and cold outputs must be byte-identical. Both outputs then go through the grid's
run step (GNU ld's loading PIE for -shared, its final link for -r); the
cold output is run only when the bytes differ. Every link passes --no-fork
(the cache is written before the process exits, so the next link sees it)
and --stats (which fast path the warm link took); neither is part of the
command identity (bald-args `relink_ignored_args`).
"""

import os
import re
import shutil
import threading

import grid
import triage
import warmcore

MODES = {"plain": [], "incr": ["--incremental"]}
PERSONALITIES = ("bald_ld", "bald_lld")
EDITS = ("null", "bytes", "addend", "vis", "weak", "undefweak", "move_obj", "move_dso",
         "grow", "pad", "opt", "rename")
RULES = os.environ.get("RELOC_GRID_WARM_RULES",
                       os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "warm-known-differences.toml"))
DEF_FNS = ("data_def", "func_def", "ifunc_def", "tls_def", "thumb_def")
RENAMED = "otheR.o"  # same length as other.o: the rename proof still applies
_lock = threading.Lock()
SELFTEST = os.environ.get("RELOC_GRID_WARM_SELFTEST") == "1"


sh, put = warmcore.sh, warmcore.put


def link_state(rc, err):
    if rc == 101 or "panicked" in err or rc == -999 or (rc < 0):
        return "PANIC"
    return "OK" if rc == 0 else "REFUSE"


def defs_module(mod):
    """The module whose *_def helpers generated mod's sources (ppc64 reuses
    ppc64le's)."""
    if hasattr(mod, "data_def"):
        return mod
    return grid.cells_module(mod.__name__.split("_", 1)[1] + "le")


ABS_BLOCK = re.compile(r"    \.globl abs_sym\n    abs_sym = \S+\n")


def find_def(mod, text, sym):
    """(block, generator, vis, glob) of sym's definition in text, or None.
    abs_sym's block has no generator."""
    if sym == "abs_sym":
        m = ABS_BLOCK.search(text)
        return (m.group(0), None, None, True) if m else None
    dm = defs_module(mod)
    for name in DEF_FNS:
        fn = getattr(dm, name, None)
        if fn is None:
            continue
        for vis in (None, "hidden", "protected"):
            for glob in (True, False):
                try:
                    b = fn(sym, vis, glob)
                except Exception:
                    continue
                if b in text:
                    return b, fn, vis, glob
    return None


def where(st, mod, sym):
    """(file key, def) of sym's definition among the cell's sources."""
    for key in ("t", "other", "lib"):
        d = find_def(mod, st[key], sym)
        if d:
            return key, d
    return None, None


def set_head(block, sym, vis="keep", bind="keep"):
    """Rewrites a definition's binding (globl | weak | local) and visibility
    (None | hidden | protected) lines."""
    lines = block.split("\n")
    cur_bind = "local"
    for x in lines:
        if x.strip() == f".globl {sym}":
            cur_bind = "globl"
        elif x.strip() == f".weak {sym}":
            cur_bind = "weak"
    cur_vis = next((v for v in ("hidden", "protected") if f"    .{v} {sym}" in lines), None)
    bind = cur_bind if bind == "keep" else bind
    vis = cur_vis if vis == "keep" else vis
    drop = {f"    .{w} {sym}" for w in ("globl", "weak", "hidden", "protected")}
    body = [x for x in lines if x not in drop]
    head = ([f"    .{bind} {sym}"] if bind != "local" else []) + \
        ([f"    .{vis} {sym}"] if vis else [])
    # The binding lines go right before the label (or abs_sym's assignment).
    at = next((i for i, x in enumerate(body) if x == f"{sym}:" or x.startswith(f"    {sym} =")
               or x.startswith(f"    .type {sym},")), len(body))
    return "\n".join(body[:at] + head + body[at:])


def magic_variant(fn, sym, vis, glob):
    """The definition with another magic word (the generator run for another
    name, renamed back), as options.ipos_source makes its interposers."""
    alt = "W" + sym
    return fn(alt, vis, glob).replace(alt, sym)


def is_relaxable(cell):
    return cell["fam"] != "field" and bool(re.search(r"got|tls|^(apx\d_)?(ie|gd|ld|desc)(_|$)",
                                                     cell.get("form", ""), re.I))


def apply_edit(ctx, cell, st, edit):
    """A new state for edit, or (None, reason) when it does not apply. The
    state: sources t/other/lib, cell (t.s's cell, for the addend edit), opts
    (extra link options), other (other.o's file name)."""
    mod = ctx.mod
    sym = cell["sym"]
    n = dict(st)
    tdir = "%" if ctx.arch.name in ("aarch64", "arm") else "@"
    if edit == "null":
        return n, None
    if edit == "opt":
        n["opts"] = ["--no-relax"] if is_relaxable(cell) else ["-z", "now"]
        return n, None
    if edit == "rename":
        n["other_name"] = RENAMED
        return n, None
    if edit == "grow":
        n["t"] = st["t"] + (f"    .text\n    .balign 4\n    .globl pad_fn\n"
                            f"    .type pad_fn, {tdir}function\npad_fn:\n    .zero 16\n"
                            "    .size pad_fn, 16\n")
        return n, None
    if edit == "pad":
        n["t"] = st["t"] + "    .text\n    .zero 16\n"
        return n, None
    if edit == "addend":
        for a in (8, 0, -8, 16):
            if a == cell["addend"]:
                continue
            c2 = dict(cell, addend=a)
            try:
                src, _ = mod.cell_source(c2)
            except Exception:
                continue
            if src != st["t"]:
                n["t"], n["cell"] = src, c2
                return n, None
        return None, "no other addend"
    key, d = where(st, mod, sym)
    if edit == "bytes":
        if d is None or d[1] is None:
            key, d = where(st, mod, "gs_d")  # an unrelated definition, same size
        block, fn, vis, glob = d
        with _lock:
            n[key] = st[key].replace(block, magic_variant(fn, block_sym(block, fn, sym), vis,
                                                          glob))
        return n, None
    if edit == "undefweak" and sym == "wu":
        dm = defs_module(mod)
        n["other"] = st["other"] + dm.data_def("wu")  # define the undefined weak target
        return n, None
    if d is None:
        return None, "target not defined in the inputs"
    block, fn, vis, glob = d
    if edit == "vis":
        if not glob:
            new = set_head(block, sym, bind="globl")
        elif vis:
            new = set_head(block, sym, vis=None)
        else:
            new = set_head(block, sym, vis="protected" if key == "lib" else "hidden")
        n[key] = st[key].replace(block, new)
        return n, None
    if edit == "weak":
        n[key] = st[key].replace(block, set_head(block, sym, bind="weak"))
        return n, None
    if edit == "undefweak":
        n[key] = st[key].replace(block, "")
        if f"    .weak {sym}\n" not in n["t"]:
            n["t"] = n["t"] + f"    .weak {sym}\n"
        return n, None
    if edit in ("move_obj", "move_dso"):
        dest = {"move_obj": {"t": "other", "other": "t", "lib": "other"},
                "move_dso": {"t": "lib", "other": "lib", "lib": "t"}}[edit][key]
        moved = block if glob else set_head(block, sym, bind="globl")
        n[key] = st[key].replace(block, "")
        n[dest] = n[dest] + moved
        return n, None
    raise ValueError(edit)


def block_sym(block, fn, sym):
    return sym if f"{sym}:" in block else "gs_d"


def build(ctx, st, d, prev=None):
    """Assembles the state's sources into d (only those that differ from
    prev, a state already built there). (ok, error)."""
    os.makedirs(d, exist_ok=True)
    a = ctx.arch
    gnu, genv = ctx.linkers["gnu"]

    def write(name, text):
        with open(os.path.join(d, name), "w") as f:
            f.write(text)

    if prev is None or st["t"] != prev["t"] or st["cell"] != prev["cell"]:
        write("t.s", st["t"])
        which = getattr(ctx.mod, "assembler", lambda _: None)(st["t"])
        if which == "llvm-mc":
            rc, _, e = grid.sh(a.llvm_mc() + ["t.s", "-o", "t.o"], d)
        else:
            rc, _, e = ctx.asm("t.s", "t.o", d, which)
        if rc:
            return False, "t.s: " + grid.first_line(e)
        post = getattr(ctx.mod, "post_assemble", None)
        if post:
            post(st["cell"], os.path.join(d, "t.o"))
    if prev is None or st["other"] != prev["other"]:
        write("other.s", st["other"])
        rc, _, e = ctx.asm("other.s", "other.o", d)
        if rc:
            return False, "other.s: " + grid.first_line(e)
    if prev is None or st["lib"] != prev["lib"]:
        write("libdef.s", st["lib"])
        rc, _, e = ctx.asm("libdef.s", "libdef.o", d)
        if rc:
            return False, "libdef.s: " + grid.first_line(e)
        rc, _, e = grid.sh(gnu + ["-shared", "-soname", "libdef.so", "-o", "libdef.so",
                                  "libdef.o"], d, env=genv)
        if rc:
            return False, "libdef.so: " + grid.first_line(e)
    return True, ""


def changed_files(st, prev):
    out = []
    if st["t"] != prev["t"] or st["cell"] != prev["cell"]:
        out.append("t.o")
    if st["other"] != prev["other"]:
        out.append("other.o")
    if st["lib"] != prev["lib"]:
        out.append("libdef.so")
    return out


def elf_sections(b):
    try:
        f = grid.elfshape._Elf(b)
        secs = grid.elfshape._sections(f)
    except Exception:
        return None
    return {f"{s['name']}#{i}" if s["name"] in ("",) else s["name"]:
            (b[s["off"]:s["off"] + s["size"]] if s["type"] != 8 else b"", s["addr"], s["size"])
            for i, s in enumerate(secs)}


def elf_diff(a, b):
    """The differing parts of two ELF images: section names (contents,
    address or size), "ehdr", "phdr", or "size" when nothing else shows."""
    sa, sb = elf_sections(a), elf_sections(b)
    if sa is None or sb is None:
        return "unreadable"
    parts = []
    hdr = 64 if a[4] == 2 else 52
    if a[:hdr] != b[:hdr]:
        parts.append("ehdr")
    try:
        f = grid.elfshape._Elf(a)
        phoff, = f.u("Q" if f.is64 else "I", 0x20 if f.is64 else 0x1C)
        phentsize, phnum = f.u("HH", 0x36 if f.is64 else 0x2A)
        n = phoff + phentsize * phnum
        if a[phoff:n] != b[phoff:n]:
            parts.append("phdr")
    except Exception:
        pass
    for name in sorted(set(sa) | set(sb)):
        if sa.get(name) != sb.get(name):
            parts.append(("+" if name not in sa else "-" if name not in sb else "") + name)
    if not parts:
        parts.append("size" if len(a) != len(b) else "padding")
    return " ".join(parts)


def relink(ctx, cell, root, base_st, edit_st, edit, mode, lname, edit_dir, keep):
    """Seed, edit, warm, cold, compare and run in root/<edit>-<mode>-<lname>."""
    d = os.path.join(root, f"{edit}-{mode}-{lname}")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    cold = os.path.join(d, "cold")
    os.makedirs(cold)
    bdir = os.path.join(root, "base")
    for name in ("t.o", "other.o", "libdef.so"):
        put(os.path.join(bdir, name), os.path.join(d, name))
    for name in ("start.o", "start_static.o"):
        put(os.path.join(ctx.common, name), os.path.join(d, name))

    def files(st):
        return dict(t=os.path.join(d, "t.o"), start=os.path.join(d, "start.o"),
                    start_static=os.path.join(d, "start_static.o"),
                    other=os.path.join(d, st["other_name"]), libdef=os.path.join(d, "libdef.so"),
                    opts=st["opts"])

    flags = ["--no-fork", "--stats"] + MODES[mode]
    cmd, env, product = ctx.link_cmd(lname, cell, files(base_st), flags)
    rc, err = sh(cmd, d, True, env)
    seed = link_state(rc, err)
    for name in changed_files(edit_st, base_st):
        put(os.path.join(edit_dir, name), os.path.join(d, name))
    if edit_st["other_name"] != base_st["other_name"]:
        os.rename(os.path.join(d, base_st["other_name"]), os.path.join(d, edit_st["other_name"]))
    f = files(edit_st)
    cmd, env, product = ctx.link_cmd(lname, cell, f, flags)
    wrc, werr = sh(cmd, d, True, env)
    path, why = warmcore.fast_path(werr)
    werr = warmcore.strip_stats(werr)
    ccmd = cmd
    if SELFTEST:
        # Harness self-test: the cold link reads the unedited inputs, so every
        # edit that reaches the output must show as a divergence.
        b = os.path.join(root, "base")
        ccmd = ctx.link_cmd(lname, cell, dict(files(base_st), t=os.path.join(b, "t.o"),
                                              other=os.path.join(b, "other.o"),
                                              libdef=f["libdef"]),
                            flags)[0]
    crc, cerr = sh(ccmd, cold, False, env)
    cerr = warmcore.strip_stats(cerr)
    r = warmcore.relink_record(
        edit, mode, lname, path, why, (seed, link_state(wrc, werr), link_state(crc, cerr)),
        (err, werr, cerr), (os.path.join(d, product), os.path.join(cold, product)),
        lambda wb, cb: elf_diff(wb, cb) if wb[:4] == b"\x7fELF" else "not ELF",
        lambda: ctx.finish(lname, cell, d, wrc, werr, f)[0],
        lambda: ctx.finish(lname, cell, cold, crc, cerr, f)[0], grid.first_line)
    if not keep:
        shutil.rmtree(d, ignore_errors=True)
    return r


def initial_state(ctx, cell):
    src, _ = ctx.mod.cell_source(cell)
    return dict(t=src, other=ctx.mod.OTHER_OBJECT, lib=ctx.mod.LIBDEF, cell=cell, opts=[],
                other_name="other.o")


def do_cell(ctx, cell, edits, modes, pers, keep=False):
    root = os.path.join(ctx.work, cell["id"])
    shutil.rmtree(root, ignore_errors=True)
    rec = dict(arch=cell["arch"], id=cell["id"], out=cell["out"], fam=cell["fam"],
               type=cell.get("form", cell["rtype"]), sym=cell["sym"], relinks=[], na=[])
    base = initial_state(ctx, cell)

    def edit_state(edit):
        st, why = apply_edit(ctx, cell, base, edit)
        if st is not None and cell["out"] in ("static", "r") and \
                changed_files(st, base) == ["libdef.so"]:
            return None, "the library is not an input of this link"
        return st, why

    return warmcore.relink_edits(
        rec, root, base, edits, modes, pers, keep,
        lambda st, d, prev=None: build(ctx, st, d, prev), edit_state, changed_files,
        lambda st, edit, mode, lname, edir: relink(ctx, cell, root, base, st, edit, mode,
                                                   lname, edir, keep))


def target_class(mod, sym):
    k = defs_module(mod).kind_of(sym)
    if sym.startswith("dso_"):
        return f"dso-{k}"
    if sym in ("wu", "abs_sym", "site") or k not in ("data", "func", "ifunc", "tls"):
        return sym if k == sym else k
    where_ = "other" if re.match(r"^(go|ho|po|tf_o|if_o|tg_o|th_o)", sym) else "same"
    vis = ("local" if sym.startswith(("loc", "tl_loc", "if_l", "tf_l")) else
           "hidden" if sym.startswith(("hs", "ho", "if_h", "th")) else
           "protected" if sym.startswith(("ps", "po")) else "global")
    return f"{k}-{where_}-{vis}"


def features(mod):
    def f(c):
        t = c.get("form", c["rtype"])
        k = target_class(mod, c["sym"])
        o = c["out"]
        return [("t", t), ("k", k), ("o", o), ("tk", t, k), ("to", t, o), ("ko", k, o),
                ("s", c["sym"]), ("p", c["place"]), ("a", triage.addend_class(c["addend"]))]
    return f


def axes(mod):
    return {"type": lambda c: c.get("form", c["rtype"]),
            "target": lambda c: target_class(mod, c["sym"]), "out": lambda c: c["out"],
            "type×out": lambda c: (c.get("form", c["rtype"]), c["out"])}


def cmd_warm(args):
    os.makedirs(grid.RESULTS, exist_ok=True)
    edits = warmcore.pick(args.edits, EDITS, "edit")
    modes = warmcore.pick(args.modes, MODES, "mode")
    pers = warmcore.pick(args.personalities, PERSONALITIES, "personality")
    meta = grid.snapshot_bald()
    try:
        for arch in grid.arches(args):
            ctx = grid.Ctx(arch)
            allc = ctx.mod.enumerate_cells()
            cells = allc
            if args.filter:
                rx = re.compile(args.filter)
                cells = [c for c in cells if rx.search(c["id"])]
            warmcore.run_arch(ctx, arch, allc, cells, features(ctx.mod), axes(ctx.mod), do_cell,
                              args, meta, edits, modes, pers, grid.RESULTS)
    finally:
        grid.release_snapshot()
    cmd_warm_report(args)


def cmd_warm_report(args):
    warmcore.write_report(args, grid.arches(args), grid.RESULTS, RULES)


def cmd_warm_one(args):
    arch = max((a for a in grid.config.ARCHES if args.id.startswith(a + "-")), key=len,
               default=None)
    if arch is None:
        raise SystemExit("cell ids start with an architecture")
    ctx = grid.Ctx(arch)
    cells = {c["id"]: c for c in ctx.mod.enumerate_cells()}
    if args.id not in cells:
        raise SystemExit(f"no cell {args.id}")
    grid.snapshot_bald()
    try:
        ctx.build_common()
        rec = do_cell(ctx, cells[args.id], warmcore.pick(args.edits, EDITS, "edit"),
                      warmcore.pick(args.modes, MODES, "mode"),
                      warmcore.pick(args.personalities, PERSONALITIES, "personality"), keep=True)
    finally:
        grid.release_snapshot()
    warmcore.show_one(rec, ctx.work, args.id)


def add_parsers(sp):
    return warmcore.add_parsers(sp, (cmd_warm, cmd_warm_report, cmd_warm_one), "warm.py",
                                sample_help="at most N cells (default: budget)",
                                budget_help="seconds per arch (0: no cap)")
