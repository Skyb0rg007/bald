"""ppc64le (ELFv2) grid: data words and instruction forms x targets x
outputs x addends.

Same model as cells_aarch64.py; observe() returns its value in r3. It
sets r2 from r12 at its global entry (`.localentry`), saves r2 in its own
frame's TOC slot and restores it before returning, keeps the site's
address in r31 (REL16_HA/LO from a `bcl` base) and a TLS module base in
r30. Code is assembled with `-mpower10`, and the prefixed (PC-relative)
forms run under `qemu-ppc64le -cpu power10`. Forms: absolute and TOC-,
GOT- and PC-relative address materialization (16-bit halves, HIGHER and
HIGHEST, DS loads, the 34-bit prefixed forms), calls through local entry
points, PLT call stubs (TOC-saving and `@notoc`), conditional branches,
inline-PLT (`-fno-plt`) sequences, and every TLS model in its TOC and
PC-relative forms (with and without the marker relocations).
"""

import zlib

ARCH = "ppc64le"
ABS_VALUE = 0x1234
MASK64 = (1 << 64) - 1


def magic(name):
    return (0x5A00000000000000 | (zlib.crc32(name.encode()) << 16) | 0xBEEF) & MASK64


IFUNC = ["if_l", "if_s", "if_h", "if_o", "dso_if"]
DATA = ["loc_d", "gs_d", "hs_d", "ps_d", "go_d", "ho_d", "po_d", "dso_d", "dso_pd"]
FUNC = ["loc_f", "gs_f", "ps_f", "go_f", "ho_f", "po_f", "dso_f", "dso_pf"] + IFUNC
MISC = ["wu", "abs_sym", "site"]
TLS = ["tl_loc", "tg_s", "tg_o", "th_o", "dso_tls"]
TLS_LOCAL = ["tl_loc", "tg_s", "tg_o", "th_o"]
DATA_S = ["loc_d", "gs_d", "hs_d", "go_d", "po_d", "dso_d", "dso_pd"]
FUNC_S = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "if_l", "if_s", "if_o", "dso_if"]
NARROW_T = ["abs_sym", "wu", "site", "loc_d", "go_d", "dso_d"]
SIZES = {"data": 32, "func": 24, "tls": 8, "ifunc": 24}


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


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def li64(reg, value):
    value &= MASK64
    return (f"    lis {reg}, {s16(value >> 48)}\n    ori {reg}, {reg}, {(value >> 32) & 0xFFFF}\n"
            f"    sldi {reg}, {reg}, 32\n    oris {reg}, {reg}, {(value >> 16) & 0xFFFF}\n"
            f"    ori {reg}, {reg}, {value & 0xFFFF}\n")


CALL_R3 = "    mtctr 3\n    mr 12, 3\n    bctrl\n    ld 2, 24(1)\n"


def finisher(sym):
    """Turns r3 = address of sym into the observed value."""
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    ld 3, 0(3)\n", magic(sym)
    if k in ("func", "ifunc"):
        return CALL_R3, magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub 3, 3, 31\n", 0
    raise ValueError(sym)


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


def pcaddr(reg, label):
    return (f"    bcl 20, 31, 91f\n91: mflr {reg}\n    addis {reg}, {reg}, ({label}-91b)@ha\n"
            f"    addi {reg}, {reg}, ({label}-91b)@l\n")


# ---------------------------------------------------------------- data words
FIELD = {
    "ADDR64": (8, False, "abs"),
    "ADDR32": (4, False, "abs"),
    "ADDR16": (2, False, "narrow"),
    "REL64": (8, False, "pc"),
    "REL32": (4, True, "pc"),
    "REL16": (2, True, "pc"),
    "TOC": (8, False, "toc"),
    "TPREL64": (8, False, "tp"),
    "DTPREL64": (8, False, "dtp"),
    "NONE": (8, False, "none"),
}
LOAD = {(8, False): "ld 3, 0(31)", (4, False): "lwz 3, 0(31)", (4, True): "lwa 3, 0(31)",
        (2, False): "lhz 3, 0(31)", (2, True): "lha 3, 0(31)"}
DIRECTIVE = {8: ".quad", 4: ".long", 2: ".short"}


def field_targets(t):
    rk = FIELD[t][2]
    if t in ("ADDR16", "REL16"):
        return NARROW_T
    if rk in ("tp", "dtp"):
        return TLS
    if rk == "toc":
        return [".TOC."]
    if t == "NONE":
        return ["gs_d"]
    return DATA + FUNC + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE" or rk == "toc":
        return [0]
    bits = width * 8
    adds = [0, 8, -8]
    exact = bits == 64 or (rk in ("abs", "narrow") and sym == "abs_sym") or \
        (rk == "pc" and sym == "site")
    if exact and bits == 64:
        adds += [(1 << 63) - 1, -(1 << 63)]
    elif exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    if rk in ("abs", "narrow") and sym == "abs_sym" and bits < 64:
        hi, lo = (1 << bits) - 1, -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk == "pc" and sym == "site" and bits < 64:
        adds += [1 << (bits - 1), -(1 << (bits - 1)) - 1]
    return list(dict.fromkeys(adds))


IE_TL_LOC = ("    addis 30, 2, tl_loc@got@tprel@ha\n    ld 30, tl_loc@got@tprel@l(30)\n"
             "    add 30, 30, tl_loc@tls\n")


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    if rk == "dtp":
        # Module base = &tl_loc - DTPREL(tl_loc) (see cells_x86_64.py); &tl_loc
        # through initial-exec, which every output supports.
        pre = IE_TL_LOC + pcaddr("31", "dtp_ref") + "    ld 3, 0(31)\n    sub 30, 30, 3\n"
    body = [pcaddr("31", "site").rstrip("\n"), "    " + LOAD[(width, signed)]]
    body.append(li64("4", a).rstrip("\n"))
    body.append("    sub 3, 3, 4")
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append("    clrldi 3, 3, 48")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & 0xFFFF
    elif rk == "pc":
        body.append("    add 3, 3, 31")
        fin, expected = finisher(sym)
    elif rk == "toc":
        body.append("    sub 3, 3, 2")
        expected = 0
    elif rk == "tp":
        body.append("    add 3, 3, 13")
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add 3, 3, 30")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        body = [pcaddr("31", "site").rstrip("\n"), "    ld 3, 0(31)"]
        expected = 0x1122334455667788
    fill = "0x1122334455667788" if rk == "none" else "0"
    target = "0" if rk == "toc" else expr(sym, a)
    site = (f"    .balign 8\nsite:\n    .reloc site, R_PPC64_{t}, {target}\n"
            f"    {DIRECTIVE[width]} {fill}\n    .balign 8\n")
    if rk == "dtp":
        site += (f"dtp_ref:\n    .reloc dtp_ref, R_PPC64_{t}, tl_loc\n"
                 f"    {DIRECTIVE[width]} 0\n    .balign 8\n")
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
NOREL = DATA_S + FUNC_S + ["wu", "abs_sym"]
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = FUNC_S + ["wu"]
NEAR_F = ["loc_f", "gs_f", "go_f"]
TP_ADD = "    add 3, 3, 13\n"

# name -> (label, targets, template, how, addends)
INSN = {
    "abs64": ("ADDR16_HIGHEST+HIGHER+HI+LO", ADDR_T,
              "    lis 3, {E}@highest\n    ori 3, 3, {E}@higher\n    sldi 3, 3, 32\n"
              "    oris 3, 3, {E}@h\n    ori 3, 3, {E}@l\n", "fin", [0, 8]),
    "abs64_ha": ("ADDR16_HIGHESTA+HIGHERA+HA+LO", ADDR_T,
                 "    lis 3, {E}@highesta\n    addi 3, 3, {E}@highera\n    sldi 3, 3, 32\n"
                 "    addis 3, 3, {E}@ha\n    addi 3, 3, {E}@l\n", "fin", [0, 8]),
    "abs32_ha": ("ADDR16_HA+LO", ADDR_T, "    lis 3, {E}@ha\n    addi 3, 3, {E}@l\n", "fin",
                 [0, 8]),
    "abs32_high": ("ADDR16_HIGH+LO", ADDR_T, "    lis 3, {E}@high\n    ori 3, 3, {E}@l\n", "fin",
                   [0, 8]),
    "abs32_higha": ("ADDR16_HIGHA+LO", ADDR_T, "    lis 3, {E}@higha\n    addi 3, 3, {E}@l\n",
                    "fin", [0, 8]),
    "abs_ds": ("ADDR16_HA+LO_DS", DATA_S, "    lis 3, {E}@ha\n    ld 3, {E}@l(3)\n", "loaded",
               [0, 8]),
    "toc": ("TOC16_HA+LO", ADDR_T, "    addis 3, 2, {E}@toc@ha\n    addi 3, 3, {E}@toc@l\n",
            "fin", [0, 8]),
    "toc_ds": ("TOC16_HA+LO_DS", DATA_S, "    addis 3, 2, {E}@toc@ha\n    ld 3, {E}@toc@l(3)\n",
               "loaded", [0, 8]),
    "toc16": ("TOC16", DATA_S, "    addi 3, 2, {E}@toc\n", "fin", [0, 8]),
    "got": ("GOT16_HA+LO_DS", NOREL, "    addis 3, 2, {S}@got@ha\n    ld 3, {S}@got@l(3)\n",
            "fin", [0]),
    "got_ds": ("GOT16_DS", NOREL, "    ld 3, {S}@got(2)\n", "fin", [0]),
    "pcrel": ("PCREL34", ADDR_T + ["site"], "    paddi 3, 0, {E}@pcrel, 1\n", "fin", [0, 8]),
    "got_pcrel": ("GOT_PCREL34", NOREL, "    pld 3, {S}@got@pcrel(0), 1\n", "fin", [0]),
    "call": ("REL24", CALL_T, "    bl {S}\n    nop\n", "call", [0]),
    "call_notoc": ("REL24_NOTOC", CALL_T, "    bl {S}@notoc\n", "call", [0]),
    "branch14": ("REL14", NEAR_F,
                 "    bl 81f\n    b 82f\n81: cmpd 3, 3\n    beq 0, {S}\n82:\n", "call", [0]),
    "plt_seq": ("PLT16_HA+LO_DS+PLTSEQ+PLTCALL", CALL_T,
                "    .reloc ., R_PPC64_PLTSEQ, {S}\n    std 2, 24(1)\n"
                "    .reloc ., R_PPC64_PLTSEQ, {S}\n    addis 12, 2, {S}@plt@ha\n"
                "    .reloc ., R_PPC64_PLTSEQ, {S}\n    ld 12, {S}@plt@l(12)\n"
                "    .reloc ., R_PPC64_PLTSEQ, {S}\n    mtctr 12\n"
                "    .reloc ., R_PPC64_PLTCALL, {S}\n    bctrl\n    ld 2, 24(1)\n", "call", [0]),
    "plt_pcrel": ("PLT_PCREL34+PLTSEQ_NOTOC+PLTCALL_NOTOC", CALL_T,
                  "    pld 12, {S}@plt@pcrel(0), 1\n"
                  "    .reloc ., R_PPC64_PLTSEQ_NOTOC, {S}\n    mtctr 12\n"
                  "    .reloc ., R_PPC64_PLTCALL_NOTOC, {S}\n    bctrl\n", "call", [0]),
    # ---- TLS
    "le": ("TPREL16_HA+LO", TLS, "    addis 3, 13, {S}@tprel@ha\n    addi 3, 3, {S}@tprel@l\n",
           "fin", [0]),
    "le16": ("TPREL16", TLS, "    addi 3, 13, {S}@tprel\n", "fin", [0]),
    "le_ds": ("TPREL16_DS", TLS, "    ld 3, {S}@tprel(13)\n", "loaded", [0]),
    "le64": ("TPREL16_HIGHEST+HIGHER+HI+LO", TLS,
             "    lis 3, {S}@tprel@highest\n    ori 3, 3, {S}@tprel@higher\n    sldi 3, 3, 32\n"
             "    oris 3, 3, {S}@tprel@h\n    ori 3, 3, {S}@tprel@l\n" + TP_ADD, "fin", [0]),
    "le_high": ("TPREL16_HIGHA+HIGH", TLS,
                "    addis 3, 13, {S}@tprel@higha\n    addi 3, 3, {S}@tprel@l\n", "fin", [0]),
    "le34": ("TPREL34", TLS, "    paddi 3, 13, {S}@tprel, 0\n", "fin", [0]),
    "ie": ("GOT_TPREL16_HA+LO_DS+TLS", TLS,
           "    addis 3, 2, {S}@got@tprel@ha\n    ld 3, {S}@got@tprel@l(3)\n"
           "    add 3, 3, {S}@tls\n", "fin", [0]),
    "ie_ds": ("GOT_TPREL16_DS+TLS", TLS, "    ld 3, {S}@got@tprel(2)\n    add 3, 3, {S}@tls\n",
              "fin", [0]),
    "ie_pcrel": ("GOT_TPREL_PCREL34+TLS", TLS,
                 "    pld 3, {S}@got@tprel@pcrel(0), 1\n    add 3, 3, {S}@tls@pcrel\n", "fin",
                 [0]),
    "gd": ("GOT_TLSGD16_HA+LO+TLSGD", TLS,
           "    addis 3, 2, {S}@got@tlsgd@ha\n    addi 3, 3, {S}@got@tlsgd@l\n"
           "    bl __tls_get_addr({S}@tlsgd)\n    nop\n", "fin", [0]),
    "gd_nomark": ("GOT_TLSGD16_HA+LO(no marker)", TLS,
                  "    addis 3, 2, {S}@got@tlsgd@ha\n    addi 3, 3, {S}@got@tlsgd@l\n"
                  "    bl __tls_get_addr\n    nop\n", "fin", [0]),
    "gd_pcrel": ("GOT_TLSGD_PCREL34+TLSGD", TLS,
                 "    paddi 3, 0, {S}@got@tlsgd@pcrel, 1\n    bl __tls_get_addr@notoc({S}@tlsgd)\n",
                 "fin", [0]),
    "ld": ("GOT_TLSLD16_HA+LO+TLSLD+DTPREL16_HA+LO", TLS_LOCAL,
           "    addis 3, 2, {S}@got@tlsld@ha\n    addi 3, 3, {S}@got@tlsld@l\n"
           "    bl __tls_get_addr({S}@tlsld)\n    nop\n"
           "    addis 3, 3, {S}@dtprel@ha\n    addi 3, 3, {S}@dtprel@l\n", "fin", [0]),
    "ld_pcrel": ("GOT_TLSLD_PCREL34+TLSLD+DTPREL34", TLS_LOCAL,
                 "    paddi 3, 0, {S}@got@tlsld@pcrel, 1\n    bl __tls_get_addr@notoc({S}@tlsld)\n"
                 "    paddi 3, 3, {S}@dtprel, 0\n", "fin", [0]),
    "ld_got_dtprel": ("GOT_TLSLD16+TLSLD+GOT_DTPREL16_HA+LO_DS", TLS_LOCAL,
                      "    addis 3, 2, {S}@got@tlsld@ha\n    addi 3, 3, {S}@got@tlsld@l\n"
                      "    bl __tls_get_addr({S}@tlsld)\n    nop\n"
                      "    addis 4, 2, {S}@got@dtprel@ha\n    ld 4, {S}@got@dtprel@l(4)\n"
                      "    add 3, 3, 4\n", "fin", [0]),
}

# Relocations LLD 23 does not know ("unknown relocation (N)"): REL16 (249),
# TPREL64 in an input (73), ADDR16_HIGHA (111), TPREL16_HIGHA (113) and the
# inline-PLT markers PLTSEQ (119) and PLTSEQ_NOTOC (134). Judged against GNU
# ld alone.
GNU_ONLY = {"REL16", "TPREL64", "abs32_higha", "le_high", "plt_seq", "plt_pcrel"}
LLD_ONLY = set()
NO_ORACLE = set()


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "site0" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = pcaddr("31", "site0") + "site0:\n" + code
    if a and how == "fin":
        code += li64("4", a) + "    sub 3, 3, 4\n"
    fin, expected = finisher(sym)
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
    elif how == "loaded":
        fin = ""
        expected = magic(sym) if a == 0 else 0
    return code + fin, expected


OUTPUTS = ["static", "nopie", "pie", "shared", "r"]


def enumerate_cells():
    cells = []
    for t in FIELD:
        for sym in field_targets(t):
            for a in field_addends(t, sym):
                for place in ("text", "data"):
                    for out in OUTPUTS:
                        if out == "static" and is_dso(sym):
                            continue
                        cells.append(dict(arch=ARCH, fam="field", rtype=t, sym=sym, addend=a,
                                          place=place, out=out))
    for name, (rtype, targets, _, _, adds) in INSN.items():
        for sym in targets:
            for a in adds if sym not in ("wu", "site") else [0]:
                for out in OUTPUTS:
                    if out == "static" and is_dso(sym):
                        continue
                    cells.append(dict(arch=ARCH, fam="insn", rtype=rtype, form=name, sym=sym,
                                      addend=a, place="text", out=out))
    for c in cells:
        c["id"] = cell_id(c)
    return cells


def cell_id(c):
    a = c["addend"]
    a = f"p{a:x}" if a >= 0 else f"m{-a:x}"
    form = c.get("form", c["rtype"])
    return f"{ARCH}-{c['fam']}-{form}-{c['sym']}-{a}-{c['place']}-{c['out']}"


HEAD = "    .abiversion 2\n"


def cell_source(c):
    tsite = dsite = None
    if c["fam"] == "field":
        code, tsite, dsite, expected = field_cell(c["rtype"], c["sym"], c["addend"], c["place"])
    else:
        code, expected = insn_cell(c["form"], c["sym"], c["addend"])
    src = [
        HEAD.rstrip("\n"),
        "    .text",
        "    .globl observe",
        "    .type observe, @function",
        "    .balign 4",
        "observe:",
        "0:  addis 2, 12, .TOC.-0b@ha",
        "    addi 2, 2, .TOC.-0b@l",
        "    .localentry observe, .-observe",
        "    mflr 0",
        "    std 0, 16(1)",
        "    std 31, -8(1)",
        "    std 30, -16(1)",
        "    stdu 1, -112(1)",
        "    std 2, 24(1)",
        code.rstrip("\n"),
        "    ld 2, 24(1)",
        "    addi 1, 1, 112",
        "    ld 0, 16(1)",
        "    ld 31, -8(1)",
        "    ld 30, -16(1)",
        "    mtlr 0",
        "    blr",
        "    .size observe, .-observe",
    ]
    if c["sym"] in TLS and c["sym"] not in ("tl_loc", "tg_s"):
        src.append(f"    .type {c['sym']}, @tls_object")
    if tsite:
        src.append("    .text\n" + tsite)
    if dsite:
        src.append("    .data\n" + dsite)
    src.append(SAME_OBJECT_DEFS)
    return "\n".join(src) + "\n", expected


def _head(name, vis, glob):
    s = ""
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    return s


def data_def(name, vis=None, glob=True):
    return (f"    .data\n    .balign 16\n{_head(name, vis, glob)}    .type {name}, @object\n"
            f"    .size {name}, 32\n{name}:\n    .quad {magic(name):#x}\n    .zero 24\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}    .type {name}, @function\n"
            f"{name}:\n{li64('3', magic(name))}    blr\n    .size {name}, .-{name}\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, @gnu_indirect_function\n{name}:\n    mflr 0\n"
            f"    bcl 20, 31, 1f\n1:  mflr 3\n    mtlr 0\n    addi 3, 3, {name}_impl-1b\n    blr\n"
            f"    .size {name}, .-{name}\n{name}_impl:\n{li64('3', magic(name))}    blr\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 8\n{_head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .quad {magic(name):#x}\n")


NOTE = '    .section .note.GNU-stack,"",@progbits\n'
SAME_OBJECT_DEFS = "".join([
    tls_def("tl_loc", glob=False), tls_def("tg_s"),
    data_def("loc_d", glob=False), data_def("gs_d"), data_def("hs_d", "hidden"),
    data_def("ps_d", "protected"),
    func_def("loc_f", glob=False), func_def("gs_f"), func_def("ps_f", "protected"),
    ifunc_def("if_l", glob=False), ifunc_def("if_s"), ifunc_def("if_h", "hidden"),
    "    .weak wu\n", NOTE,
])
OTHER_OBJECT = HEAD + "".join([
    data_def("go_d"), data_def("ho_d", "hidden"), data_def("po_d", "protected"),
    func_def("go_f"), func_def("ho_f", "hidden"), func_def("po_f", "protected"),
    ifunc_def("if_o"), tls_def("tg_o"), tls_def("th_o", "hidden"),
    f"    .globl abs_sym\n    abs_sym = {ABS_VALUE:#x}\n", NOTE,
])
LIBDEF = HEAD + "".join([
    data_def("dso_d"), data_def("dso_pd", "protected"), func_def("dso_f"),
    func_def("dso_pf", "protected"), ifunc_def("dso_if"), tls_def("dso_tls"), NOTE,
])

DYN_TYPES = {0: "NONE", 19: "COPY", 20: "GLOB_DAT", 21: "JUMP_SLOT", 22: "RELATIVE",
             68: "DTPMOD", 73: "TPOFF", 78: "DTPOFF", 248: "IRELATIVE"}
