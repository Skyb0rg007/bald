"""s390x grid: data words and instruction forms x targets x outputs x
addends (cellkit.py holds the shared catalogue).

observe() returns its value in %r2, keeps the site in %r11, a TLS module
base in %r10 and the GOT (`larl %r12, _GLOBAL_OFFSET_TABLE_`) in %r12, as
PIC code and __tls_get_offset need. The thread pointer is a0:a1. Data
words: absolute, PC-, GOT- and PLT-relative words, GOT slot offsets,
GOTPC, TLS LE/LDO/IE/GOTIE words. Instruction forms: larl (PC32DBL and
@PLT), brasl/jg/bras/j calls, lgrl, GOTENT/GOTPLTENT, GOT12/GOT20/GOTPLT20,
the 12- and 20-bit displacement fields (`la`, `lay`), and the TLS
sequences (LE, IE through GOTENT, GOTIE and absolute slots, GD and LD with
their call markers).
"""

import cellkit as K
from cellkit import (ABS_VALUE, DATA_S, FUNC_S, MISC, NARROW_T, NEAR_F, TLS, TLS_LOCAL, expr,
                     is_dso, kind_of)

ARCH = "s390x"
MASK64 = (1 << 64) - 1


def magic(name):
    return K.magic(name, 64)


def li64(reg, value):
    value &= MASK64
    return f"    llihf {reg}, {value >> 32:#x}\n    iilf {reg}, {value & 0xFFFFFFFF:#x}\n"


TP = "    ear %r1, %a0\n    sllg %r1, %r1, 32\n    ear %r1, %a1\n"
TPADD = TP + "    agr %r2, %r1\n"


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    lg %r2, 0(%r2)\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    basr %r14, %r2\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sgr %r2, %r11\n", 0
    raise ValueError(sym)


def pool(label, directive):
    return f"    .pushsection .data\n    .balign 8\n{label}: {directive}\n    .popsection\n"


# ---------------------------------------------------------------- data words
# type -> (width, signed load, reconstruct kind)
FIELD = {
    "64": (8, False, "abs"),
    "32": (4, False, "abs"),
    "16": (2, False, "narrow"),
    "8": (1, False, "narrow"),
    "PC64": (8, False, "pc"),
    "PC32": (4, True, "pc"),
    "PC16": (2, True, "pc"),
    "GOTOFF64": (8, False, "gotoff"),
    "GOTOFF32": (4, True, "gotoff"),
    "GOTPC": (8, False, "gotpc"),
    "GOT64": (8, False, "got"),
    "GOT32": (4, False, "got"),
    "GOT16": (2, False, "got"),
    "GOTPLT64": (8, False, "got"),
    "PLT64": (8, False, "plt"),
    "PLT32": (4, True, "plt"),
    "PLTOFF64": (8, False, "pltoff"),
    "PLTOFF32": (4, True, "pltoff"),
    "PLTOFF16": (2, True, "pltoff"),
    "TLS_LE64": (8, False, "tp"),
    "TLS_LDO64": (8, False, "dtp"),
    "TLS_IE64": (8, False, "ieabs"),
    "TLS_GOTIE64": (8, False, "gotie"),
    # GNU as 2.44 has no 64-bit-target R_390_TLS_LE32/LDO32/GOTIE32.
    "NONE": (8, False, "none"),
}
LOAD = {(8, False): "lg", (4, False): "llgf", (4, True): "lgf", (2, False): "llgh",
        (2, True): "lgh", (1, False): "llgc", (1, True): "lgb"}
DIRECTIVE = {8: ".quad", 4: ".long", 2: ".short", 1: ".byte"}
GOT_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = FUNC_S + ["wu"]


def field_targets(t):
    rk = FIELD[t][2]
    if t == "NONE":
        return ["gs_d"]
    if t in ("16", "8", "PC16"):
        return NARROW_T
    if rk == "gotpc":
        return ["_GLOBAL_OFFSET_TABLE_"]
    if rk in ("tp", "dtp", "ieabs", "gotie"):
        return TLS
    if rk == "got":
        return GOT_T
    if rk in ("plt", "pltoff"):
        return CALL_T
    if rk == "gotoff":
        return DATA_S + FUNC_S + ["abs_sym"]
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, _, rk = FIELD[t]
    if t == "NONE" or rk in ("tp", "dtp", "ieabs", "gotie"):
        return [0]
    if rk in ("got", "plt", "pltoff", "gotoff"):
        return [0, 8]
    if rk == "gotpc":
        return [0, 8, -8]
    return K.field_addends(width, rk, sym, 8)


IE_TL_LOC = "    lgrl %r10, tl_loc@INDNTPOFF\n" + TP + "    agr %r10, %r1\n"


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    ld = LOAD[(width, signed)]
    if rk == "dtp":
        # Module base = &tl_loc - DTPREL(tl_loc), &tl_loc through initial-exec.
        pre = IE_TL_LOC + f"    larl %r11, dtp_ref\n    {ld} %r2, 0(%r11)\n    sgr %r10, %r2\n"
    body = ["    larl %r11, site", f"    {ld} %r2, 0(%r11)"]
    if rk != "none":
        body += [li64("%r3", a).rstrip("\n"), "    sgr %r2, %r3"]
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append(f"    llill %r3, {(1 << (8 * width)) - 1:#x}\n    ngr %r2, %r3")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & ((1 << (8 * width)) - 1)
    elif rk == "pc":
        body.append("    agr %r2, %r11")
        fin, expected = finisher(sym)
    elif rk == "gotoff":
        body.append("    agr %r2, %r12")
        fin, expected = finisher(sym)
    elif rk == "gotpc":
        body.append("    agr %r2, %r11\n    sgr %r2, %r12")
        expected = 0
    elif rk == "got":
        body.append("    lg %r2, 0(%r2,%r12)")
        fin, expected = finisher(sym)
    elif rk == "plt":
        body.append("    agr %r2, %r11")
        fin, expected = finisher(sym)
        if sym == "wu":
            fin, expected = "", None
    elif rk == "pltoff":
        body.append("    agr %r2, %r12")
        fin, expected = finisher(sym)
        if sym == "wu":
            fin, expected = "", None
    elif rk == "tp":
        body.append(TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    agr %r2, %r10")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "ieabs":
        body.append("    lg %r2, 0(%r2)\n" + TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "gotie":
        body.append("    lg %r2, 0(%r2,%r12)\n" + TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "none":
        expected = 0x1122334455667788
    fill = "0x1122334455667788" if rk == "none" else "0"
    if rk == "none":
        fill_d = ".quad"
    else:
        fill_d = DIRECTIVE[width]
    target = expr("site" if sym == "site" else sym, a)
    pad = f"    .zero {8 - width}\n" if width < 8 else ""
    site = f"    .balign 8\nsite:\n    .reloc site, R_390_{t}, {target}\n    {fill_d} {fill}\n{pad}"
    if rk == "dtp":
        site += f"dtp_ref:\n    .reloc dtp_ref, R_390_{t}, tl_loc\n    {fill_d} 0\n{pad}"
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
LA12_ADDS = [-0x1000, -ABS_VALUE, 0xFFF - ABS_VALUE, 0x1000 - ABS_VALUE, -ABS_VALUE - 1]
LAY20_ADDS = [0, 8, -0x2000, 0x7FFFF - ABS_VALUE, 0x80000 - ABS_VALUE, -0x80000 - ABS_VALUE,
              -0x80001 - ABS_VALUE]
GDCALL = "    brasl %r14, __tls_get_offset@PLT:tls_gdcall:{S}\n"

# name -> (label, targets, template, how, addends)
INSN = {
    "larl": ("PC32DBL", ADDR_T + ["site"], "    larl %r2, {E}\n", "fin", [0, 8]),
    "larl_plt": ("PLT32DBL(larl)", FUNC_S, "    larl %r2, {S}@PLT\n", "fin", [0]),
    "brasl": ("PLT32DBL", CALL_T, "    brasl %r14, {S}@PLT\n", "call", [0]),
    "brasl_pc": ("PC32DBL(brasl)", CALL_T, "    brasl %r14, {S}\n", "call", [0]),
    "jg": ("PLT32DBL(jg)", CALL_T, "    brasl %r14, 81f\n    j 82f\n81: jg {S}@PLT\n82:\n",
           "call", [0]),
    "bras": ("PC16DBL", NEAR_F, "    bras %r14, {S}\n", "call", [0]),
    "j16": ("PC16DBL(j)", NEAR_F, "    brasl %r14, 81f\n    j 82f\n81: j {S}\n82:\n", "call",
            [0]),
    "lgrl": ("PC32DBL(lgrl)", DATA_S, "    lgrl %r2, {E}\n", "loaded", [0, 8]),
    "gotent": ("GOTENT", ADDR_T, "    lgrl %r2, {S}@GOTENT\n", "fin", [0]),
    # GNU as 2.44 has no @GOTPLTENT and no 20-bit @GOTPLT: raw words.
    "gotpltent": ("GOTPLTENT", FUNC_S, "    .reloc 91f+2, R_390_GOTPLTENT, {S}+2\n"
                  "91: .byte 0xc4, 0x28, 0, 0, 0, 0\n", "fin", [0]),
    "got20": ("GOT20", ADDR_T, "    lg %r2, {S}@GOT(%r12)\n", "fin", [0]),
    "got12": ("GOT12", ADDR_T, "    la %r1, {S}@GOT(%r12)\n    lg %r2, 0(%r1)\n", "fin", [0]),
    "gotplt20": ("GOTPLT20", FUNC_S, "    .reloc 91f+2, R_390_GOTPLT20, {S}\n"
                 "91: .byte 0xe3, 0x20, 0xc0, 0, 0, 0x04\n", "fin", [0]),
    "la12": ("12", ["abs_sym"], "    la %r2, {E}\n", "fin", LA12_ADDS),
    "lay20": ("20", ["abs_sym", "wu"], "    lay %r2, {E}\n", "fin", LAY20_ADDS),
    # ---- TLS
    "le": ("TLS_LE64(pool)", TLS, "    lgrl %r2, 81f\n" + pool("81", ".quad {S}@NTPOFF") + TPADD,
           "fin", [0]),
    "ie_ent": ("TLS_IEENT", TLS, "    lgrl %r2, {S}@INDNTPOFF\n" + TPADD, "fin", [0]),
    "ie_got": ("TLS_GOTIE64+TLS_LOAD", TLS,
               "    lgrl %r1, 81f\n" + pool("81", ".quad {S}@GOTNTPOFF")
               + "    lg %r2, 0(%r1,%r12):tls_load:{S}\n" + TPADD, "fin", [0]),
    "ie_got20": ("TLS_GOTIE20", TLS, "    lg %r2, {S}@GOTNTPOFF(%r12)\n" + TPADD, "fin", [0]),
    "ie_abs": ("TLS_IE64(pool)", TLS,
               "    lgrl %r1, 81f\n" + pool("81", ".quad {S}@INDNTPOFF")
               + "    lg %r2, 0(%r1)\n" + TPADD, "fin", [0]),
    "gd": ("TLS_GD64+GDCALL", TLS, "    lgrl %r2, 81f\n" + pool("81", ".quad {S}@TLSGD") + GDCALL
           + TPADD, "fin", [0]),
    "ld": ("TLS_LDM64+LDCALL+LDO64", TLS_LOCAL,
           "    lgrl %r2, 81f\n" + pool("81", ".quad {S}@TLSLDM")
           + "    brasl %r14, __tls_get_offset@PLT:tls_ldcall:{S}\n"
           "    lgrl %r3, 83f\n" + pool("83", ".quad {S}@DTPOFF") + "    agr %r2, %r3\n" + TPADD,
           "fin", [0]),
}

GNU_ONLY = set()
LLD_ONLY = set()
NO_ORACLE = set()


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "site0" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = "    larl %r11, site0\n    .balign 2\nsite0:\n" + code
    if a and how == "fin":
        code += li64("%r3", a) + "    sgr %r2, %r3\n"
    fin, expected = finisher(sym)
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
    elif how == "loaded":
        fin = ""
        expected = magic(sym) if a == 0 else 0
    return code + fin, expected


def enumerate_cells():
    return K.enumerate_cells(ARCH, FIELD, field_targets, field_addends, INSN)


def cell_source(c):
    tsite = dsite = None
    if c["fam"] == "field":
        code, tsite, dsite, expected = field_cell(c["rtype"], c["sym"], c["addend"], c["place"])
    else:
        code, expected = insn_cell(c["form"], c["sym"], c["addend"])
    src = [
        "    .text",
        "    .globl observe",
        "    .type observe, @function",
        "    .balign 8",
        "observe:",
        "    stmg %r6, %r15, 48(%r15)",
        "    lay %r15, -160(%r15)",
        "    larl %r12, _GLOBAL_OFFSET_TABLE_",
        code.rstrip("\n"),
        "    lmg %r6, %r15, 208(%r15)",
        "    br %r14",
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


def data_def(name, vis=None, glob=True):
    return (f"    .data\n    .balign 16\n{K.head(name, vis, glob)}    .type {name}, @object\n"
            f"    .size {name}, 32\n{name}:\n    .quad {magic(name):#x}\n    .zero 24\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 8\n{K.head(name, vis, glob)}    .type {name}, @function\n"
            f"{name}:\n{li64('%r2', magic(name))}    br %r14\n    .size {name}, .-{name}\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 8\n{K.head(name, vis, glob)}"
            f"    .type {name}, @gnu_indirect_function\n{name}:\n"
            f"    larl %r2, {name}_impl\n    br %r14\n    .size {name}, .-{name}\n"
            f"    .balign 8\n{name}_impl:\n{li64('%r2', magic(name))}    br %r14\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 8\n{K.head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .quad {magic(name):#x}\n")


SAME_OBJECT_DEFS, OTHER_OBJECT, LIBDEF = K.objects(data_def, func_def, ifunc_def, tls_def)

DYN_TYPES = {0: "NONE", 9: "COPY", 10: "GLOB_DAT", 11: "JUMP_SLOT", 12: "RELATIVE",
             54: "DTPMOD", 55: "DTPOFF", 56: "TPOFF", 61: "IRELATIVE"}
