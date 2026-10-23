"""ppc32 (powerpc-linux-gnu, secure PLT) grid: data words and instruction
forms x targets x outputs x addends (cellkit.py holds the shared catalogue).

observe() returns its value in r3. As `-fpic` code does, it keeps the GOT
(`_GLOBAL_OFFSET_TABLE_`, from a `bcl` base and REL16_HA/LO) in r30, where
GNU ld's PIC PLT stubs expect it; the site in r31 and a TLS module base in
r29. The thread pointer is r2 (variant 1, block + 0x7000). Data words:
ADDR32/UADDR32, ADDR16/UADDR16, REL32, PLT32/PLTREL32, TPREL32, DTPREL32,
NONE. Instruction forms: ADDR16 HA/HI/LO and plain, REL16 HA/LO, GOT16
(plain and HA/LO), REL24/PLTREL24 calls, REL14, inline PLT (PLT16 with the
PLTSEQ/PLTCALL markers), and TLS LE (16-bit and HA/LO), IE (GOT_TPREL16 with
the TLS marker), GD and LD (with and without the TLSGD/TLSLD markers).
"""

import cellkit as K
from cellkit import (ABS_VALUE, DATA_S, FUNC_S, MISC, NARROW_T, NEAR_F, TLS, TLS_LOCAL, expr,
                     is_dso, kind_of)

ARCH = "ppc32"
MASK = (1 << 32) - 1


def magic(name):
    return K.magic(name, 32)


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def li32(reg, value):
    value &= MASK
    return f"    lis {reg}, {s16(value >> 16)}\n    ori {reg}, {reg}, {value & 0xFFFF}\n"


CALL_R3 = "    mtctr 3\n    bctrl\n"


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    lwz 3, 0(3)\n", magic(sym)
    if k in ("func", "ifunc"):
        return CALL_R3, magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    subf 3, 31, 3\n", 0
    raise ValueError(sym)


def pcaddr(reg, label):
    return (f"    bcl 20, 31, 91f\n91: mflr {reg}\n    addis {reg}, {reg}, ({label}-91b)@ha\n"
            f"    addi {reg}, {reg}, ({label}-91b)@l\n")


# ---------------------------------------------------------------- data words
FIELD = {
    "ADDR32": (4, False, "abs"),
    "UADDR32": (4, False, "abs"),
    "ADDR16": (2, False, "narrow"),
    "UADDR16": (2, False, "narrow"),
    "REL32": (4, False, "pc"),
    "PLTREL32": (4, False, "plt"),
    "TPREL32": (4, False, "tp"),
    "DTPREL32": (4, False, "dtp"),
    "NONE": (4, False, "none"),
}
LOAD = {4: "lwz 3, 0(31)", 2: "lhz 3, 0(31)"}
DIRECTIVE = {4: ".long", 2: ".short"}
CALL_T = FUNC_S + ["wu"]


def field_targets(t):
    rk = FIELD[t][2]
    if t == "NONE":
        return ["gs_d"]
    if rk == "narrow":
        return NARROW_T
    if rk in ("tp", "dtp"):
        return TLS
    if rk in ("plt", "pltslot"):
        return CALL_T
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, _, rk = FIELD[t]
    if t == "NONE" or rk in ("tp", "dtp"):
        return [0]
    if rk in ("plt", "pltslot"):
        return [0, 8]
    return K.field_addends(width, rk, sym, 4)


IE_TL_LOC = "    lwz 29, tl_loc@got@tprel(30)\n    add 29, 29, tl_loc@tls\n"


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    if rk == "dtp":
        pre = IE_TL_LOC + pcaddr("31", "dtp_ref") + "    lwz 3, 0(31)\n    subf 29, 3, 29\n"
    body = [pcaddr("31", "site").rstrip("\n"), "    " + LOAD[width]]
    if rk != "none":
        body += [li32("4", a).rstrip("\n"), "    subf 3, 4, 3"]
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "pltslot":
        # R_PPC_PLT32 is the address of the symbol's PLT slot (the word the
        # loader binds), which holds the function's address.
        body.append("    lwz 3, 0(3)")
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append("    clrlwi 3, 3, 16")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & 0xFFFF
    elif rk in ("pc", "plt"):
        body.append("    add 3, 3, 31")
        fin, expected = finisher(sym)
    elif rk == "tp":
        body.append("    add 3, 3, 2")
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add 3, 3, 29")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        expected = 0x11223344
    if rk in ("plt", "pltslot") and sym == "wu":
        fin, expected = "", None
    fill = "0x11223344" if rk == "none" else "0"
    target = expr(sym, a)
    pad = "    .zero 2\n" if width == 2 else ""
    site = f"    .balign 4\nsite:\n    .reloc site, R_PPC_{t}, {target}\n    {DIRECTIVE[width]} {fill}\n{pad}"
    if rk == "dtp":
        site += f"dtp_ref:\n    .reloc dtp_ref, R_PPC_{t}, tl_loc\n    .long 0\n"
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
LI_ADDS = [0, 8, 0x7FFF - ABS_VALUE, 0x8000 - ABS_VALUE, -0x8000 - ABS_VALUE,
           -0x8001 - ABS_VALUE]
TP_ADD = "    add 3, 3, 2\n"

# name -> (label, targets, template, how, addends)
INSN = {
    "abs_ha": ("ADDR16_HA+LO", ADDR_T, "    lis 3, {E}@ha\n    addi 3, 3, {E}@l\n", "fin",
               [0, 8]),
    "abs_hi": ("ADDR16_HI+LO", ADDR_T, "    lis 3, {E}@h\n    ori 3, 3, {E}@l\n", "fin", [0, 8]),
    "li": ("ADDR16", ["abs_sym", "wu"], "    li 3, {E}\n", "fin", LI_ADDS),
    "rel16": ("REL16_HA+LO", ADDR_T + ["site"],
              "    bcl 20, 31, 92f\n92: mflr 3\n    addis 3, 3, ({E}-92b)@ha\n"
              "    addi 3, 3, ({E}-92b)@l\n", "fin", [0, 8]),
    "got": ("GOT16", ADDR_T, "    lwz 3, {S}@got(30)\n", "fin", [0]),
    "got_ha": ("GOT16_HA+LO", ADDR_T, "    addis 3, 30, {S}@got@ha\n    lwz 3, {S}@got@l(3)\n",
               "fin", [0]),
    "call": ("REL24", CALL_T, "    bl {S}\n", "call", [0]),
    "call_plt": ("PLTREL24", CALL_T, "    bl {S}@plt\n", "call", [0]),
    "branch14": ("REL14", NEAR_F, "    bl 81f\n    b 82f\n81: cmpw 3, 3\n    beq 0, {S}\n82:\n",
                 "call", [0]),
    "plt_seq": ("PLT16_HA+LO+PLTSEQ+PLTCALL", CALL_T,
                "    .reloc ., R_PPC_PLTSEQ, {S}\n    addis 12, 30, {S}@plt@ha\n"
                "    .reloc ., R_PPC_PLTSEQ, {S}\n    lwz 12, {S}@plt@l(12)\n"
                "    .reloc ., R_PPC_PLTSEQ, {S}\n    mtctr 12\n"
                "    .reloc ., R_PPC_PLTCALL, {S}\n    bctrl\n", "call", [0]),
    # ---- TLS
    "le": ("TPREL16_HA+LO", TLS, "    addis 3, 2, {S}@tprel@ha\n    addi 3, 3, {S}@tprel@l\n",
           "fin", [0]),
    "le16": ("TPREL16", TLS, "    addi 3, 2, {S}@tprel\n", "fin", [0]),
    "ie": ("GOT_TPREL16+TLS", TLS, "    lwz 3, {S}@got@tprel(30)\n    add 3, 3, {S}@tls\n", "fin",
           [0]),
    "ie_ha": ("GOT_TPREL16_HA+LO+TLS", TLS,
              "    addis 3, 30, {S}@got@tprel@ha\n    lwz 3, {S}@got@tprel@l(3)\n"
              "    add 3, 3, {S}@tls\n", "fin", [0]),
    "gd": ("GOT_TLSGD16+TLSGD", TLS,
           "    addi 3, 30, {S}@got@tlsgd\n    bl __tls_get_addr({S}@tlsgd)@plt\n", "fin", [0]),
    "gd_ha": ("GOT_TLSGD16_HA+LO+TLSGD", TLS,
              "    addis 3, 30, {S}@got@tlsgd@ha\n    addi 3, 3, {S}@got@tlsgd@l\n"
              "    bl __tls_get_addr({S}@tlsgd)@plt\n", "fin", [0]),
    "gd_nomark": ("GOT_TLSGD16(no marker)", TLS,
                  "    addi 3, 30, {S}@got@tlsgd\n    bl __tls_get_addr@plt\n", "fin", [0]),
    "ld": ("GOT_TLSLD16+TLSLD+DTPREL16_HA+LO", TLS_LOCAL,
           "    addi 3, 30, {S}@got@tlsld\n    bl __tls_get_addr({S}@tlsld)@plt\n"
           "    addis 3, 3, {S}@dtprel@ha\n    addi 3, 3, {S}@dtprel@l\n", "fin", [0]),
    "ld16": ("GOT_TLSLD16+TLSLD+DTPREL16", TLS_LOCAL,
             "    addi 3, 30, {S}@got@tlsld\n    bl __tls_get_addr({S}@tlsld)@plt\n"
             "    addi 3, 3, {S}@dtprel\n", "fin", [0]),
}

# Relocations LLD 23 does not know ("unknown relocation"): UADDR32,
# UADDR16, ADDR16, TPREL32, GOT16_HA, PLT16_HA, GOT_TPREL16_HA and
# GOT_TLSGD16_HA. Judged against GNU ld alone.
GNU_ONLY = {"UADDR32", "UADDR16", "ADDR16", "TPREL32", "li", "got_ha", "plt_seq", "ie_ha",
            "gd_ha"}
LLD_ONLY = set()
# GNU ld 2.44 ("R_PPC_PLTREL32 unsupported") and LLD 23 refuse PLTREL32:
# judged by the expected value alone. R_PPC_PLT32 (an inline-PLT slot's
# address, r30-relative in PIC output) has no reference and no fixed
# meaning to check, so it has no cells.
NO_ORACLE = {"PLTREL32"}


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "site0" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = pcaddr("31", "site0") + "site0:\n" + code
    if a and how == "fin":
        code += li32("4", a) + "    subf 3, 4, 3\n"
    fin, expected = finisher(sym)
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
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
        "    .balign 4",
        "observe:",
        "    stwu 1, -64(1)",
        "    mflr 0",
        "    stw 0, 68(1)",
        "    stw 31, 60(1)",
        "    stw 30, 56(1)",
        "    stw 29, 52(1)",
        "    bcl 20, 31, 1f",
        "1:  mflr 30",
        "    addis 30, 30, _GLOBAL_OFFSET_TABLE_-1b@ha",
        "    addi 30, 30, _GLOBAL_OFFSET_TABLE_-1b@l",
        code.rstrip("\n"),
        "    lwz 0, 68(1)",
        "    mtlr 0",
        "    lwz 31, 60(1)",
        "    lwz 30, 56(1)",
        "    lwz 29, 52(1)",
        "    addi 1, 1, 64",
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


def data_def(name, vis=None, glob=True):
    return (f"    .data\n    .balign 16\n{K.head(name, vis, glob)}    .type {name}, @object\n"
            f"    .size {name}, 32\n{name}:\n    .long {magic(name):#x}\n    .zero 28\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{K.head(name, vis, glob)}    .type {name}, @function\n"
            f"{name}:\n{li32('3', magic(name))}    blr\n    .size {name}, .-{name}\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{K.head(name, vis, glob)}"
            f"    .type {name}, @gnu_indirect_function\n{name}:\n    mflr 0\n"
            f"    bcl 20, 31, 1f\n1:  mflr 3\n    mtlr 0\n    addi 3, 3, {name}_impl-1b\n    blr\n"
            f"    .size {name}, .-{name}\n{name}_impl:\n{li32('3', magic(name))}    blr\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 4\n{K.head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 4\n{name}:\n"
            f"    .long {magic(name):#x}\n")


SAME_OBJECT_DEFS, OTHER_OBJECT, LIBDEF = K.objects(data_def, func_def, ifunc_def, tls_def)

DYN_TYPES = {0: "NONE", 19: "COPY", 20: "GLOB_DAT", 21: "JUMP_SLOT", 22: "RELATIVE",
             68: "DTPMOD", 73: "TPOFF", 78: "DTPOFF", 248: "IRELATIVE"}
