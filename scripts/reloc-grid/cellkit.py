"""Shared pieces of the cell modules: the target catalogue, magic words,
addend selection, cell enumeration and ids, the observe() wrapper of a
cell's t.s and the definition objects. Each cells_<arch>.py supplies its
assembly (FIELD, INSN, field_cell, insn_cell, the definitions) and calls
these.
"""

import zlib

ABS_VALUE = 0x1234

IFUNC = ["if_l", "if_s", "if_h", "if_o", "dso_if"]
DATA = ["loc_d", "gs_d", "hs_d", "ps_d", "go_d", "ho_d", "po_d", "dso_d", "dso_pd"]
FUNC = ["loc_f", "gs_f", "ps_f", "go_f", "ho_f", "po_f", "dso_f", "dso_pf"] + IFUNC
MISC = ["wu", "abs_sym", "site"]
TLS = ["tl_loc", "tg_s", "tg_o", "th_o", "dso_tls"]
TLS_LOCAL = ["tl_loc", "tg_s", "tg_o", "th_o"]
DATA_S = ["loc_d", "gs_d", "hs_d", "go_d", "po_d", "dso_d", "dso_pd"]
FUNC_S = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "if_l", "if_s", "if_o", "dso_if"]
NARROW_T = ["abs_sym", "wu", "site", "loc_d", "go_d", "dso_d"]
NEAR_F = ["loc_f", "gs_f", "go_f"]
OUTPUTS = ["static", "nopie", "pie", "shared", "r"]


def magic(name, bits):
    if bits == 64:
        return (0x5A00000000000000 | (zlib.crc32(name.encode()) << 16) | 0xBEEF)
    return 0x5A0000EF | (zlib.crc32(name.encode()) & 0xFFFF) << 8


def kind_of(sym):
    if sym in IFUNC:
        return "ifunc"
    if sym in DATA:
        return "data"
    if sym in FUNC:
        return "func"
    if sym in TLS:
        return "tls"
    return sym


def is_dso(sym):
    return sym.startswith("dso_")


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


def field_addends(width, rk, sym, word, bounded=("abs", "narrow")):
    """0 and +-8, plus the exact field boundaries where they do not depend
    on layout (an absolute field of abs_sym, a PC-relative one of site, any
    field as wide as the address). `word` is the address width in bytes;
    `bounded`: the kinds whose abs_sym fields also get the unsigned and
    signed range ends."""
    bits = width * 8
    adds = [0, 8, -8]
    absk = rk in ("abs", "narrow")
    exact = width == word or (absk and sym == "abs_sym") or (rk == "pc" and sym == "site")
    if exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    if rk in bounded and sym == "abs_sym" and width < word:
        hi, lo = (1 << bits) - 1, -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk == "pc" and sym == "site" and width < word:
        adds += [1 << (bits - 1), -(1 << (bits - 1)) - 1]
    return list(dict.fromkeys(adds))


def insn_addends(form, spec, sym):
    """An instruction form's addends: its own list (spec[4]), or 0 alone
    for the undefined weak and site targets."""
    return spec[4] if sym not in ("wu", "site") else [0]


def enumerate_cells(arch, field, field_targets, addends, insn, insn_addends=insn_addends):
    """field: {type: ...}; field_targets(t) -> syms; addends(t, sym) -> list;
    insn: {form: (rtype, targets, ...)}; insn_addends(form, spec, sym) ->
    list (default: spec[4], the form's addends)."""
    cells = []
    for t in field:
        for sym in field_targets(t):
            for a in addends(t, sym):
                for place in ("text", "data"):
                    for out in OUTPUTS:
                        if out == "static" and is_dso(sym):
                            continue
                        cells.append(dict(arch=arch, fam="field", rtype=t, sym=sym, addend=a,
                                          place=place, out=out))
    for name, spec in insn.items():
        rtype, targets = spec[0], spec[1]
        for sym in targets:
            for a in insn_addends(name, spec, sym):
                for out in OUTPUTS:
                    if out == "static" and is_dso(sym):
                        continue
                    cells.append(dict(arch=arch, fam="insn", rtype=rtype, form=name, sym=sym,
                                      addend=a, place="text", out=out))
    for c in cells:
        c["id"] = cell_id(arch, c)
    return cells


def cell_id(arch, c):
    a = c["addend"]
    a = f"p{a:x}" if a >= 0 else f"m{-a:x}"
    form = c.get("form", c["rtype"]).replace("+", "_")
    return f"{arch}-{c['fam']}-{form}-{c['sym']}-{a}-{c['place']}-{c['out']}"


def reloc_pair(prefix, t, sym, a, label):
    """`.reloc`s at label for field type t: one (prefix + t, sym + a), or
    for an ADD/SUB-style pair "X+Y" X of sym + a and Y of label itself."""
    names = t.split("+")
    e = expr(sym, a)
    if len(names) == 1:
        return f"    .reloc {label}, {prefix}{names[0]}, {e}\n"
    return (f"    .reloc {label}, {prefix}{names[0]}, {e}\n"
            f"    .reloc {label}, {prefix}{names[1]}, {label}\n")


def observe_source(c, field_cell, insn_cell, prologue, epilogue, same_defs, at="@",
                   align="    .balign 4", head=None, tail=(), text_site=True):
    """(t.s, expected value) of cell c: observe() runs the cell's code
    (field_cell(type, sym, addend, place) -> (code, text site, data site,
    expected) or insn_cell(form, sym, addend) -> (code, expected)) between
    prologue and epilogue (lists of lines), then come tail's lines, the
    sites and same_defs. at: the type prefix (@ or %); align: observe()'s
    alignment line (None: none); head: a first line; text_site: whether
    the text site needs its own `.text`."""
    tsite = dsite = None
    if c["fam"] == "field":
        code, tsite, dsite, expected = field_cell(c["rtype"], c["sym"], c["addend"], c["place"])
    else:
        code, expected = insn_cell(c["form"], c["sym"], c["addend"])
    src = ([head] if head is not None else []) + [
        "    .text",
        "    .globl observe",
        f"    .type observe, {at}function",
    ] + ([align] if align else []) + ["observe:", *prologue, code.rstrip("\n"), *epilogue,
                                      "    .size observe, .-observe", *tail]
    if c["sym"] in TLS and c["sym"] not in ("tl_loc", "tg_s"):
        src.append(f"    .type {c['sym']}, {at}tls_object")
    if tsite:
        src.append(("    .text\n" if text_site else "") + tsite)
    if dsite:
        src.append("    .data\n" + dsite)
    src.append(same_defs)
    return "\n".join(src) + "\n", expected


def head(name, vis, glob):
    s = ""
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    return s


NOTE = '    .section .note.GNU-stack,"",@progbits\n'


def objects(data_def, func_def, ifunc_def, tls_def, prefix="", ifunc=True, note=NOTE,
            tls_first=False):
    """(SAME_OBJECT_DEFS, OTHER_OBJECT, LIBDEF) from the definers. Without
    IFUNC support (m68k, sh4) the IFUNC targets are plain functions.
    prefix starts the other objects; note ends each; tls_first: t.s has
    the TLS and data definitions before the functions (x86_64, i386,
    aarch64, ppc64le), else the functions first."""
    if not ifunc:
        ifunc_def = func_def
    funcs = [func_def("loc_f", glob=False), func_def("gs_f"), func_def("ps_f", "protected")]
    tls_data = [
        tls_def("tl_loc", glob=False), tls_def("tg_s"),
        data_def("loc_d", glob=False), data_def("gs_d"), data_def("hs_d", "hidden"),
        data_def("ps_d", "protected"),
    ]
    same = "".join((tls_data + funcs if tls_first else funcs + tls_data) + [
        ifunc_def("if_l", glob=False), ifunc_def("if_s"), ifunc_def("if_h", "hidden"),
        "    .weak wu\n", note,
    ])
    other = prefix + "".join([
        data_def("go_d"), data_def("ho_d", "hidden"), data_def("po_d", "protected"),
        func_def("go_f"), func_def("ho_f", "hidden"), func_def("po_f", "protected"),
        ifunc_def("if_o"), tls_def("tg_o"), tls_def("th_o", "hidden"),
        f"    .globl abs_sym\n    abs_sym = {ABS_VALUE:#x}\n", note,
    ])
    lib = prefix + "".join([
        data_def("dso_d"), data_def("dso_pd", "protected"), func_def("dso_f"),
        func_def("dso_pf", "protected"), ifunc_def("dso_if"), tls_def("dso_tls"), note,
    ])
    return same, other, lib


def retype(path, types):
    """Rewrites relocation types an assembler cannot install itself (GNU as
    2.44 fails on sparc64's PCPLT and HIPLT/LOPLT `.reloc`s): the source
    writes a placeholder type at a label `rt<n>_<NAME>`; every RELA record
    at that label's offset in its section gets types[NAME] (ELF32 or ELF64,
    either byte order)."""
    import struct
    b = bytearray(open(path, "rb").read())
    is64, e = b[4] == 2, "<" if b[5] == 1 else ">"
    if is64:
        shoff, = struct.unpack_from(e + "Q", b, 0x28)
        shentsize, shnum = struct.unpack_from(e + "HH", b, 0x3A)
        fmt, symsz, relsz = "IIQQQQIIQQ", 24, 24
    else:
        shoff, = struct.unpack_from(e + "I", b, 0x20)
        shentsize, shnum = struct.unpack_from(e + "HH", b, 0x2E)
        fmt, symsz, relsz = "IIIIIIIIII", 16, 12
    secs = [struct.unpack_from(e + fmt, b, shoff + i * shentsize) for i in range(shnum)]
    labels = []
    for s in secs:
        if s[1] != 2:  # SHT_SYMTAB
            continue
        stro = secs[s[6]][4]
        for o in range(s[4], s[4] + s[5], symsz):
            if is64:
                name, _, _, shndx, value, _ = struct.unpack_from(e + "IBBHQQ", b, o)
            else:
                name, value, _, _, _, shndx = struct.unpack_from(e + "IIIBBH", b, o)
            n = b[stro + name:b.index(b"\0", stro + name)].decode()
            if n.startswith("rt") and "_" in n and n.split("_", 1)[1] in types:
                labels.append((shndx, value, types[n.split("_", 1)[1]]))
    for s in secs:
        if s[1] != 4:  # SHT_RELA
            continue
        for o in range(s[4], s[4] + s[5], relsz):
            if is64:
                off, info = struct.unpack_from(e + "QQ", b, o)
            else:
                off, info = struct.unpack_from(e + "II", b, o)
            for shndx, value, t in labels:
                if shndx == s[7] and off == value:
                    if is64:
                        struct.pack_into(e + "Q", b, o + 8, (info & ~0xFFFFFFFF) | t)
                    else:
                        struct.pack_into(e + "I", b, o + 4, (info & ~0xFF) | t)
    open(path, "wb").write(b)
