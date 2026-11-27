"""The OPTIONS axis of the relocation grid (x86-64 and aarch64): link-option
profiles crossed with the cells they affect. See README.md (Options axis).

A profile is a set of linker options every linker under test gets for the
cell's link (the second step of a `-shared` cell, GNU ld's loading PIE, does
not get them). Plain cells have no `opt` key, which means profile "none":
their links, oracle and shapes are exactly the plain grid's.

Option cells carry `opt` (the profile name) and `ipos` (1 for the
interposition variant of a `-shared` cell: the loading executable also
defines the cell's target, with a different magic word, and exports it).
Their ids are the plain id plus `+<profile>` and `+ipos`.
"""

import os
import re

ARCHES = ("x86_64", "aarch64")

# Target groups (the same names on both architectures).
GLOBAL = ["gs_d", "gs_f", "go_d", "go_f", "if_s", "if_o", "tg_s", "tg_o"]
PROTECTED = ["ps_d", "ps_f", "po_d", "po_f"]
HIDDEN = ["hs_d", "ho_d", "ho_f", "if_h", "th_o"]
DSO = ["dso_d", "dso_pd", "dso_f", "dso_pf", "dso_if", "dso_tls"]
LOCAL = ["loc_d", "loc_f", "if_l", "tl_loc"]
# Definitions a shared library's options can bind locally, plus hidden
# controls the options must not change.
BIND = GLOBAL + PROTECTED + ["hs_d", "if_h"]
# Targets an interposing executable redefines (hidden ones cannot be).
IPOS = GLOBAL + PROTECTED
CALLISH = ["gs_f", "go_f", "ps_f", "if_s", "if_o", "if_h", "dso_f", "dso_pf", "dso_if", "wu"]
RELATIVE_T = ["loc_d", "loc_f", "if_l", "hs_d", "ps_d", "ps_f", "gs_d", "gs_f", "if_h"]
ADDENDS = (0, 8)

# The exported subset named by --dynamic-list and the version scripts. The
# "_s" (same object) globals are listed, the "_o" (other object) ones are not.
LISTED = ["gs_d", "gs_f", "if_s", "tg_s", "ps_d", "ps_f"]
DYNLIST = "{\n" + "".join(f"  {s};\n" for s in LISTED) + "};\n"
VSCRIPT = ("{\n  global:\n    observe;\n" + "".join(f"    {s};\n" for s in LISTED)
           + "  local: *;\n};\n")
VSCRIPT_VER = ("V1 {\n  global:\n    observe;\n" + "".join(f"    {s};\n" for s in LISTED)
               + "  local: *;\n};\n")
FILES = {"opt.dynlist": DYNLIST, "opt.vscript": VSCRIPT, "opt.vscript-ver": VSCRIPT_VER}

NOTEXT = ["-z", "notext"]


def _p(args, outs, syms, oracle="both", notext=NOTEXT, ipos=False, shape=("flags", "relr",
       "export"), forms=None, place=None, bind="default"):
    return dict(args=args, outs=outs, syms=syms, oracle=oracle, notext=notext, ipos=ipos,
                shape=set(shape), forms=forms, place=place, bind=bind)


RELAXABLE = re.compile(r"got|^(apx\d_)?(ie|gd|ld|desc)(_|$)")


def _relaxable(cell):
    """Instruction forms a linker may relax: GOT loads and TLS sequences."""
    return cell["fam"] != "field" and bool(RELAXABLE.search(cell["form"]))


def _text_or_insn(cell):
    return cell["fam"] != "field" or cell["place"] == "text"


def _hash_forms(cell):
    return cell.get("form", cell["rtype"]) in ("64", "ABS64", "PC32", "PREL32", "call_plt",
                                               "call26", "adrp_got", "mov_rex_gotpcrelx")


# oracle: "both", "gnu" or "lld" (the reference that implements the option),
# or a dict per architecture. GNU ld 2.44 rejects --pack-dyn-relocs and
# ignores -z [no]dynamic-undefined-weak on aarch64 ("warning: ... ignored").
PROFILES = {
    # -shared with the executable interposing, no options: the baseline for
    # the binding profiles' +ipos cells.
    "interpose": _p([], ["shared"], IPOS, ipos="only"),
    "Bsymbolic": _p(["-Bsymbolic"], ["shared"], BIND, ipos=True, bind="all"),
    "Bsymbolic-functions": _p(["-Bsymbolic-functions"], ["shared"], BIND, ipos=True,
                              bind="functions"),
    "dynlist": _p(["--dynamic-list", "{common}/opt.dynlist"], ["shared", "pie"],
                  BIND + DSO, ipos=True, bind="listed"),
    "vscript": _p(["--version-script", "{common}/opt.vscript"], ["shared", "pie"],
                  BIND + DSO, ipos=True, bind="listed"),
    "vscript-ver": _p(["--version-script", "{common}/opt.vscript-ver"], ["shared", "pie"],
                      BIND + DSO, ipos=True, bind="listed"),
    "znow": _p(["-z", "now"], ["pie", "shared"], CALLISH),
    "nocopyreloc": _p(["-z", "nocopyreloc"], ["nopie", "pie"], DSO + ["wu"]),
    "norelax": _p(["--no-relax"], ["nopie", "pie", "shared"],
                  LOCAL + GLOBAL + PROTECTED + HIDDEN + DSO + ["wu", "abs_sym"], forms=_relaxable),
    "export-dynamic": _p(["--export-dynamic"], ["pie"], GLOBAL + PROTECTED + ["hs_d"]),
    "ztext": _p([], ["nopie", "pie", "shared"], LOCAL + GLOBAL + PROTECTED + DSO + ["wu"],
                notext=["-z", "text"], forms=_text_or_insn),
    # No -z text/notext at all: each personality's own default (GNU: notext,
    # LLD: text).
    "zdefault": _p([], ["pie", "shared"], LOCAL + GLOBAL + DSO + ["wu"], notext=[],
                   forms=_text_or_insn),
    "relr": _p(["-z", "pack-relative-relocs"], ["pie", "shared"], RELATIVE_T),
    "pack-dyn-relr": _p(["--pack-dyn-relocs=relr"], ["shared"], RELATIVE_T, oracle="lld"),
    "hash-gnu": _p(["--hash-style=gnu"], ["pie", "shared"], BIND + DSO + ["wu"],
                   shape=("flags", "relr", "export", "hash"), forms=_hash_forms),
    "hash-sysv": _p(["--hash-style=sysv"], ["pie", "shared"], BIND + DSO + ["wu"],
                    shape=("flags", "relr", "export", "hash"), forms=_hash_forms),
    "nodynuw": _p(["-z", "nodynamic-undefined-weak"], ["nopie", "pie", "shared"], ["wu"],
                  oracle={"x86_64": "both", "aarch64": "lld"},
                  shape=("flags", "relr", "export", "undef")),
    "dynuw": _p(["-z", "dynamic-undefined-weak"], ["nopie", "pie", "shared"], ["wu"],
                oracle={"x86_64": "both", "aarch64": "lld"},
                shape=("flags", "relr", "export", "undef")),
}


def select(spec):
    """Profile names from --options: none (plain grid), all, or a comma list."""
    if not spec or spec == "none":
        return []
    names = list(PROFILES) if spec == "all" else spec.split(",")
    for n in names:
        if n not in PROFILES:
            raise SystemExit(f"unknown option profile {n}; known: none, all, "
                             + ", ".join(PROFILES))
    return names


def enumerate_cells(mod, names):
    if mod.ARCH not in ARCHES:
        return []
    base = [c for c in mod.enumerate_cells() if c["addend"] in ADDENDS]
    cells = []
    for name in names:
        p = PROFILES[name]
        for c in base:
            if c["out"] not in p["outs"] or c["sym"] not in p["syms"]:
                continue
            if p["forms"] and not p["forms"](c):
                continue
            variants = [0, 1] if (p["ipos"] and c["out"] == "shared" and c["sym"] in IPOS) \
                else [0]
            if p["ipos"] == "only":
                variants = [1] if c["sym"] in IPOS else []
            for ipos in variants:
                d = dict(c, opt=name, ipos=ipos)
                d["id"] = c["id"] + f"+{name}" + ("+ipos" if ipos else "")
                cells.append(d)
    return cells


def profile(cell):
    o = cell.get("opt")
    return None if not o or o == "none" else PROFILES[o]


def link_args(cell, common):
    """(the -z text/notext words, the profile's options) for the cell's link."""
    p = profile(cell)
    if p is None:
        return NOTEXT, []
    return p["notext"], [a.replace("{common}", common) for a in p["args"]]


def oracle(cell):
    p = profile(cell)
    if p is None:
        return "both"
    o = p["oracle"]
    return o.get(cell["arch"], "both") if isinstance(o, dict) else o


def combine(cell_how, opt_how):
    """The cell form's oracle combined with the profile's."""
    if opt_how == "both" or cell_how == "none":
        return cell_how
    if cell_how == "both" or cell_how == opt_how:
        return opt_how
    return "none"


def shape_extras(cell):
    p = profile(cell)
    return frozenset() if p is None else frozenset(p["shape"])


def preemptible(cell):
    """Whether the profile leaves the library's definition of the target
    interposable (what the +ipos cell's library should see)."""
    sym = cell["sym"]
    if sym not in GLOBAL:
        return False
    p = profile(cell)
    bind = p["bind"] if p else "default"
    if bind == "all":
        return False
    if bind == "functions":
        # STT_FUNC only; an IFUNC stays interposable as in LLD (GNU ld binds
        # it: clanker-docs/compatibility.md, Bsymbolic-functions), TLS and data too.
        return not sym.endswith("_f")
    if bind == "listed":
        return sym in LISTED
    return True


def bound(cell):
    """"local" for a global target a library's profile binds locally (the
    `bound` match key of known-differences.toml), else "-"."""
    if profile(cell) is None or cell["out"] != "shared" or cell["sym"] not in GLOBAL:
        return "-"
    return "-" if preemptible(cell) else "local"


def ipos_name(sym):
    """The executable's interposing definition is generated as this name (so
    its magic word differs) and renamed to the target."""
    return "I" + sym


# Thread-local forms that never go through the target's symbol at run time:
# local-dynamic (the module's own block plus a link-time offset) and
# local-exec (a link-time TP offset).
LOCAL_DYNAMIC_TLS = re.compile(r"^(ld|ld_\w+|DTPOFF32|DTPOFF64)$")
LOCAL_EXEC_TLS = re.compile(r"^(le_\w+|TPOFF32|TPOFF64)$")


def adjust_expected(cell, expected, mod):
    if not cell.get("ipos") or expected is None:
        return expected
    own = mod.magic(cell["sym"])
    if mod.kind_of(cell["sym"]) == "tls":
        form = cell.get("form", cell["rtype"])
        if LOCAL_DYNAMIC_TLS.match(form):
            return expected  # the library's own variable, interposed or not
        if LOCAL_EXEC_TLS.match(form):
            # A DSO's local-exec offset assumes its block is the first; the
            # interposing executable's own TLS moves it.
            return None
    if expected == own:
        return mod.magic(ipos_name(cell["sym"])) if preemptible(cell) else own
    if expected == 0:
        return 0
    return None  # a part of the magic word: not worth modelling


def ipos_source(mod, sym):
    """Assembly for the interposing executable's definition of sym."""
    k = mod.kind_of(sym)
    alt = ipos_name(sym)
    # An IFUNC is interposed by a plain function: glibc refuses an
    # executable's IFUNC that a library's relocation names ("unsatisfiable
    # circular dependency").
    gen = {"data": mod.data_def, "func": mod.func_def, "ifunc": mod.func_def,
           "tls": mod.tls_def}[k]
    text = gen(alt).replace(alt, sym)
    pb = "@progbits" if mod.ARCH == "x86_64" else "%progbits"
    return text + f'    .section .note.GNU-stack,"",{pb}\n'


def write_common(mod, common, asm):
    """Writes the option files and assembles ipos_<sym>.o. asm(src, obj)."""
    for name, text in FILES.items():
        with open(os.path.join(common, name), "w") as f:
            f.write(text)
    for sym in IPOS:
        src = os.path.join(common, f"ipos_{sym}.s")
        with open(src, "w") as f:
            f.write(ipos_source(mod, sym))
        rc, _, e = asm(f"ipos_{sym}.s", f"ipos_{sym}.o")
        if rc:
            raise SystemExit(f"ipos build failed for {sym}: {e}")
