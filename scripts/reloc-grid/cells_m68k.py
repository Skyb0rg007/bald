"""m68k grid: data words and instruction forms x targets x outputs x
addends (cellkit.py holds the shared catalogue). GNU ld is the only
reference (LLD has no m68k).

observe() returns its value in %d0, keeps the site in %a2, a TLS module
base in %a3 and the GOT in %a5 (`lea (%pc, _GLOBAL_OFFSET_TABLE_@GOTPC)`),
as PIC code does. The thread pointer comes from get_thread_area (variant 1,
block + 0x7000). There is no IFUNC: those targets are left out. Data words:
32/16/8, PC32/16/8, GOT32 (the slot, PC-relative), GOT32O, PLT32, PLT32O,
TLS LE32/LDO32/IE32 words. Instruction forms: absolute and PC-relative
(32- and 16-bit) addresses, `bsr` and `jsr` calls (PC32, PLT32, PLT16,
PC16, absolute), PLT32O calls, GOT32O/16O/8O and PC-relative GOT loads,
and the TLS LE, IE, GD and LD sequences (32- and 16-bit offsets). The 16-
and 8-bit forms are written as raw words with a `.reloc`, since GNU as
picks its own displacement sizes.
"""

import cellkit as K
from cellkit import ABS_VALUE, NARROW_T, NEAR_F, TLS, TLS_LOCAL, expr, is_dso, kind_of

ARCH = "m68k"
MASK = (1 << 32) - 1
DATA_S = K.DATA_S
FUNC_S = [s for s in K.FUNC_S if s not in K.IFUNC]
MISC = K.MISC


def magic(name):
    return K.magic(name, 32)


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    move.l %d0, %a0\n    move.l (%a0), %d0\n", magic(sym)
    if k == "func":
        return "    move.l %d0, %a0\n    jsr (%a0)\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub.l %a2, %d0\n", 0
    raise ValueError(sym)


TP = "    move.l %d0, %d5\n    move.l #333, %d0\n    trap #0\n"  # %d0 = TP
TPADD = TP + "    add.l %d5, %d0\n"


# ---------------------------------------------------------------- data words
FIELD = {
    "32": (4, False, "abs"),
    "16": (2, False, "narrow"),
    "8": (1, False, "narrow"),
    "PC32": (4, False, "pc"),
    "PC16": (2, True, "pc"),
    "PC8": (1, True, "pc"),
    "GOT32": (4, False, "gotslot"),
    "GOT32O": (4, False, "got"),
    "PLT32": (4, False, "plt"),
    "PLT32O": (4, False, "pltoff"),
    "TLS_LE32": (4, False, "tp"),
    "TLS_LDO32": (4, False, "dtp"),
    "TLS_IE32": (4, False, "gotie"),
    "NONE": (4, False, "none"),
}
LOAD = {(4, False): "    move.l (%a2), %d0", (2, False): "    moveq #0, %d0\n    move.w (%a2), %d0",
        (2, True): "    move.w (%a2), %d0\n    ext.l %d0",
        (1, False): "    moveq #0, %d0\n    move.b (%a2), %d0",
        (1, True): "    move.b (%a2), %d0\n    extb.l %d0"}
DIRECTIVE = {4: ".long", 2: ".short", 1: ".byte"}
GOT_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = FUNC_S + ["wu"]


def field_targets(t):
    rk = FIELD[t][2]
    if t == "NONE":
        return ["gs_d"]
    if t in ("16", "8", "PC16", "PC8"):
        return NARROW_T
    if rk in ("tp", "dtp", "gotie"):
        return TLS
    if rk in ("got", "gotslot"):
        return GOT_T
    if rk in ("plt", "pltoff"):
        return CALL_T
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, _, rk = FIELD[t]
    if t == "NONE" or rk in ("tp", "dtp", "gotie"):
        return [0]
    if rk in ("got", "gotslot", "plt", "pltoff"):
        return [0, 8]
    return K.field_addends(width, rk, sym, 4)


IE_TL_LOC = "    move.l (tl_loc@TLSIE,%a5), %d0\n" + TPADD + "    move.l %d0, %a3\n"


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    if rk == "dtp":
        pre = (IE_TL_LOC + "    lea (dtp_ref,%pc), %a2\n    move.l (%a2), %d0\n"
               "    sub.l %d0, %a3\n")
    body = ["    lea (site,%pc), %a2", LOAD[(width, signed)]]
    if rk != "none":
        body += [f"    sub.l #{a & MASK:#x}, %d0"]
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & ((1 << (8 * width)) - 1)
        body.append(f"    and.l #{(1 << (8 * width)) - 1:#x}, %d0")
    elif rk in ("pc", "plt"):
        body.append("    add.l %a2, %d0")
        fin, expected = finisher(sym)
    elif rk == "gotslot":
        body.append("    add.l %a2, %d0\n    move.l %d0, %a0\n    move.l (%a0), %d0")
        fin, expected = finisher(sym)
    elif rk == "got":
        body.append("    move.l (%a5,%d0.l), %d0")
        fin, expected = finisher(sym)
    elif rk == "pltoff":
        body.append("    add.l %a5, %d0")
        fin, expected = finisher(sym)
    elif rk == "tp":
        body.append(TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add.l %a3, %d0")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "gotie":
        body.append("    move.l (%a5,%d0.l), %d0\n" + TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "none":
        expected = 0x11223344
    if rk in ("plt", "pltoff") and sym == "wu":
        fin, expected = "", None
    fill = "0x11223344" if rk == "none" else "0"
    pad = f"    .zero {4 - width}\n" if width < 4 else ""
    site = (f"    .balign 4\nsite:\n    .reloc site, R_68K_{t}, {expr(sym, a)}\n"
            f"    {DIRECTIVE[width]} {fill}\n{pad}")
    if rk == "dtp":
        site += f"dtp_ref:\n    .reloc dtp_ref, R_68K_{t}, tl_loc\n    .long 0\n"
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]


def raw(reloc, at, words, target):
    """An instruction as raw 16-bit words with `.reloc` at byte offset `at`."""
    w = ", ".join(f"{x:#x}" for x in words)
    return f"    .reloc 91f+{at}, R_68K_{reloc}, {target}\n91: .short {w}\n"


GDCALL = ("    move.l %a0, -(%sp)\n    bsr.l __tls_get_addr@PLTPC\n    addq.l #4, %sp\n"
          "    move.l %a0, %d0\n")

# name -> (label, targets, template, how, addends)
INSN = {
    "abs32": ("32(move)", ADDR_T, "    move.l #{E}, %d0\n", "fin", [0, 8]),
    "lea_pc32": ("PC32(lea)", ADDR_T + ["site"], "    lea ({E},%pc), %a0\n    move.l %a0, %d0\n",
                 "fin", [0, 8]),
    "lea_pc16": ("PC16(lea)", NEAR_F + ["site"],
                 raw("PC16", 2, [0x41FA, 0], "{E}") + "    move.l %a0, %d0\n", "fin", [0, 8]),
    "bsr": ("PC32(bsr)", CALL_T, "    bsr.l {S}\n", "call", [0]),
    "bsr_plt": ("PLT32", CALL_T, "    bsr.l {S}@PLTPC\n", "call", [0]),
    "bsr_plt16": ("PLT16", CALL_T, raw("PLT16", 2, [0x6100, 0], "{S}"), "call", [0]),
    "bsr_pc16": ("PC16(bsr)", NEAR_F, raw("PC16", 2, [0x6100, 0], "{S}"), "call", [0]),
    "jsr_abs": ("32(jsr)", CALL_T, "    jsr {S}\n", "call", [0]),
    "plt32o": ("PLT32O", CALL_T, "    move.l #{S}@PLT, %d0\n    jsr (%a5,%d0.l)\n", "call", [0]),
    "got32o": ("GOT32O", ADDR_T, "    move.l ({S}@GOT,%a5), %d0\n", "fin", [0]),
    "got16o": ("GOT16O", ADDR_T, raw("GOT16O", 2, [0x202D, 0], "{S}"), "fin", [0]),
    "got8o": ("GOT8O", ADDR_T, "    moveq #0, %d7\n" + raw("GOT8O", 3, [0x2035, 0x7000], "{S}"),
              "fin", [0]),
    "got_pc": ("GOT32(lea)", ADDR_T, "    lea (%pc,{S}@GOTPC), %a0\n    move.l (%a0), %d0\n",
               "fin", [0]),
    # ---- TLS
    "le": ("TLS_LE32", TLS, "    move.l #{S}@TLSLE, %d0\n" + TPADD, "fin", [0]),
    "le16": ("TLS_LE16", TLS,
             TP + "    move.l %d0, %a0\n" + raw("TLS_LE16", 2, [0x41E8, 0], "{S}")
             + "    move.l %a0, %d0\n", "fin", [0]),
    "ie": ("TLS_IE32", TLS, "    move.l ({S}@TLSIE,%a5), %d0\n" + TPADD, "fin", [0]),
    "ie16": ("TLS_IE16", TLS, raw("TLS_IE16", 2, [0x202D, 0], "{S}") + TPADD, "fin", [0]),
    "gd": ("TLS_GD32", TLS, "    lea ({S}@TLSGD,%a5), %a0\n" + GDCALL, "fin", [0]),
    "gd16": ("TLS_GD16", TLS, raw("TLS_GD16", 2, [0x41ED, 0], "{S}") + GDCALL, "fin", [0]),
    "ld": ("TLS_LDM32+LDO32", TLS_LOCAL,
           "    lea ({S}@TLSLDM,%a5), %a0\n" + GDCALL + "    move.l #{S}@TLSLDO, %d1\n"
           "    add.l %d1, %d0\n", "fin", [0]),
    "ld16": ("TLS_LDM16+LDO16", TLS_LOCAL,
             raw("TLS_LDM16", 2, [0x41ED, 0], "{S}") + GDCALL + "    move.l %d0, %a0\n"
             + raw("TLS_LDO16", 2, [0x41E8, 0], "{S}") + "    move.l %a0, %d0\n", "fin", [0]),
}

# LLD has no m68k: GNU ld is the only reference.
GNU_ONLY = set(FIELD) | set(INSN)
LLD_ONLY = set()
SHAPE_WITHOUT_LLD = True
NO_ORACLE = set()


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "site0" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = "    lea (site0,%pc), %a2\nsite0:\n" + code
    if a and how == "fin":
        code += f"    sub.l #{a & MASK:#x}, %d0\n"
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
        "    movem.l %d2-%d7/%a2-%a5, -(%sp)",
        "    lea (%pc,_GLOBAL_OFFSET_TABLE_@GOTPC), %a5",
        code.rstrip("\n"),
        "    movem.l (%sp)+, %d2-%d7/%a2-%a5",
        "    rts",
        "    .size observe, .-observe",
        # GNU ld defines _GLOBAL_OFFSET_TABLE_ only when the link has a GOT
        # slot ("undefined reference" otherwise, from the GOTPC above): this
        # word gives every link one.
        "    .section .data.gotref,\"aw\"",
        "    .reloc ., R_68K_GOT32O, hs_d",
        "    .long 0",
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
            f"{name}:\n    move.l #{magic(name):#x}, %d0\n    rts\n    .size {name}, .-{name}\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 4\n{K.head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 4\n{name}:\n"
            f"    .long {magic(name):#x}\n")


def _objects():
    same, other, lib = K.objects(data_def, func_def, func_def, tls_def)
    return same, other, lib


SAME_OBJECT_DEFS, OTHER_OBJECT, LIBDEF = _objects()

DYN_TYPES = {0: "NONE", 19: "COPY", 20: "GLOB_DAT", 21: "JUMP_SLOT", 22: "RELATIVE",
             40: "DTPMOD", 41: "DTPOFF", 42: "TPOFF"}
