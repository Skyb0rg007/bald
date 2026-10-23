"""sparc64 (SPARC V9) grid: data words and instruction forms x targets x
outputs x addends (cellkit.py holds the shared catalogue).

observe() opens a register window and returns its value in %o0 (copied to
%i0). It keeps the site in %l0 (`rd %pc` plus a %pc22/%pc10 offset), a TLS
module base in %l1 and the GOT in %l7, as PIC code computes it. TLS is
variant 2 with the thread pointer in %g7. GNU as 2.44 cannot install the
PCPLT32/22/10 and HIPLT22/LOPLT10 `.reloc`s; the cells write a placeholder
type at a label `rt<n>_<NAME>` and post_assemble() rewrites it
(cellkit.retype). The GOT10/13/22 forms are assembled with `-K PIC`.
"""

import cellkit as K
from cellkit import (ABS_VALUE, DATA_S, FUNC_S, MISC, NARROW_T, NEAR_F, TLS, TLS_LOCAL, expr,
                     is_dso, kind_of)

ARCH = "sparc64"
MASK64 = (1 << 64) - 1
SIZES = {"data": 32, "func": 32, "tls": 8, "ifunc": 32}
RTYPES = {"HIPLT22": 25, "LOPLT10": 26, "PCPLT32": 27, "PCPLT22": 28, "PCPLT10": 29}


def magic(name):
    return K.magic(name, 64)


def li64(reg, value):
    return f"    setx {value & MASK64:#x}, %g1, {reg}\n"


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    ldx [%o0], %o0\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    call %o0\n    nop\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub %o0, %l0, %o0\n", 0
    raise ValueError(sym)


def pcaddr(reg, label):
    """reg = &label, through %pc22/%pc10 offsets from `rd %pc`."""
    return (f"90: rd %pc, %g5\n    sethi %pc22({label}+4), %g1\n"
            f"    or %g1, %pc10({label}+8), %g1\n    add %g5, %g1, {reg}\n")


# ---------------------------------------------------------------- data words
FIELD = {
    "64": (8, False, "abs"),
    "32": (4, False, "abs"),
    "16": (2, False, "narrow"),
    "8": (1, False, "narrow"),
    "UA64": (8, False, "abs"),
    "UA32": (4, False, "abs"),
    "UA16": (2, False, "narrow"),
    "DISP64": (8, False, "pc"),
    "DISP32": (4, True, "pc"),
    "DISP16": (2, True, "pc"),
    "DISP8": (1, True, "pc"),
    "PLT64": (8, False, "pltabs"),
    "PLT32": (4, False, "pltabs"),
    "PCPLT32": (4, True, "plt"),
    "SIZE64": (8, False, "size"),
    "SIZE32": (4, False, "size"),
    "TLS_DTPOFF64": (8, False, "dtp"),
    "TLS_DTPOFF32": (4, False, "dtp"),
    "NONE": (8, False, "none"),
}
LOAD = {(8, False): "ldx", (4, False): "lduw", (4, True): "ldsw", (2, False): "lduh",
        (2, True): "ldsh", (1, False): "ldub", (1, True): "ldsb"}
DIRECTIVE = {8: ".xword", 4: ".word", 2: ".half", 1: ".byte"}
CALL_T = FUNC_S + ["wu"]


def field_targets(t):
    rk = FIELD[t][2]
    if t == "NONE":
        return ["gs_d"]
    if t in ("16", "8", "UA16", "DISP16", "DISP8"):
        return NARROW_T
    if rk == "dtp":
        return TLS
    if rk in ("plt", "pltabs"):
        return CALL_T
    if rk == "size":
        return DATA_S + FUNC_S + ["wu"]
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, _, rk = FIELD[t]
    if t == "NONE" or rk == "dtp":
        return [0]
    if rk in ("plt", "pltabs", "size"):
        return [0, 8]
    return K.field_addends(width, rk, sym, 8)


IE_TL_LOC = ("    sethi %tie_hi22(tl_loc), %l1\n    add %l1, %tie_lo10(tl_loc), %l1\n"
             "    ldx [%l7 + %l1], %l1, %tie_ldx(tl_loc)\n    add %g7, %l1, %l1, %tie_add(tl_loc)\n")


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    ld = LOAD[(width, signed)]
    if rk == "dtp":
        pre = IE_TL_LOC + pcaddr("%l0", "dtp_ref") + f"    {ld} [%l0], %o0\n    sub %l1, %o0, %l1\n"
    body = [pcaddr("%l0", "site").rstrip("\n"), f"    {ld} [%l0], %o0"]
    if rk != "none":
        body += [li64("%o1", a).rstrip("\n"), "    sub %o0, %o1, %o0"]
    expected, fin = None, ""
    if rk in ("abs", "pltabs"):
        fin, expected = finisher(sym)
    elif rk == "narrow":
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & ((1 << (8 * width)) - 1)
        body.append(f"    sllx %o0, {64 - 8 * width}, %o0\n    srlx %o0, {64 - 8 * width}, %o0")
    elif rk in ("pc", "plt"):
        body.append("    add %o0, %l0, %o0")
        fin, expected = finisher(sym)
    elif rk == "size":
        expected = 0 if sym == "wu" else SIZES[kind_of(sym)]
    elif rk == "dtp":
        body.append("    add %o0, %l1, %o0")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        expected = 0x1122334455667788
    if rk in ("plt", "pltabs") and sym == "wu":
        fin, expected = "", None
    if rk == "none":
        fill = ".xword 0x1122334455667788"
    else:
        fill = f"{DIRECTIVE[width]} 0"
    target = expr("site" if sym == "site" else sym, a)
    pad = f"    .zero {8 - width}\n" if width < 8 else ""
    if t in RTYPES:
        rel = f"rt1_{t}:\n    .reloc rt1_{t}, R_SPARC_DISP32, {target}\n"
    else:
        rel = f"    .reloc site, R_SPARC_{t}, {target}\n"
    site = f"    .balign 8\nsite:\n{rel}    {fill}\n{pad}"
    if rk == "dtp":
        site += f"dtp_ref:\n    .reloc dtp_ref, R_SPARC_{t}, tl_loc\n    {fill}\n{pad}"
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
IMM13_ADDS = [-0x1000, -ABS_VALUE, 0xFFF - ABS_VALUE, 0x1000 - ABS_VALUE, -0x1000 - ABS_VALUE,
              -0x1001 - ABS_VALUE]
IMM22_ADDS = [0, 8, 0x3FFFFF - ABS_VALUE, 0x400000 - ABS_VALUE, -ABS_VALUE - 1]
KPIC = "! assemble with -K PIC\n"
TPADD = "    add %g7, %o0, %o0\n"
PC = ("90: rd %pc, %g5\n    sethi %pc22({E4}), %g1\n    or %g1, %pc10({E8}), %g1\n"
      "    add %g5, %g1, %o0\n")

# name -> (label, targets, template, how, addends)
INSN = {
    "hi_lo": ("HI22+LO10", ADDR_T, "    sethi %hi({E}), %o0\n    or %o0, %lo({E}), %o0\n", "fin",
              [0, 8]),
    "h44": ("H44+M44+L44", ADDR_T, "    sethi %h44({E}), %o0\n    or %o0, %m44({E}), %o0\n"
            "    sllx %o0, 12, %o0\n    or %o0, %l44({E}), %o0\n", "fin", [0, 8]),
    "abs64": ("HH22+HM10+LM22+LO10", ADDR_T,
              "    sethi %hh({E}), %o0\n    or %o0, %hm({E}), %o0\n    sllx %o0, 32, %o0\n"
              "    sethi %lm({E}), %g1\n    or %g1, %lo({E}), %g1\n    or %o0, %g1, %o0\n",
              "fin", [0, 8]),
    "pc": ("PC22+PC10", ADDR_T + ["site"], PC, "fin", [0, 8]),
    "pc64": ("PC_HH22+PC_HM10+PC_LM22+PC10", ADDR_T + ["site"],
             "90: rd %pc, %g5\n    .reloc ., R_SPARC_PC_HH22, {E4}\n    sethi 0, %o0\n"
             "    .reloc ., R_SPARC_PC_HM10, {E8}\n    or %o0, 0, %o0\n    sllx %o0, 32, %o0\n"
             "    sethi %pc22({E16}), %g1\n    or %g1, %pc10({E20}), %g1\n"
             "    or %o0, %g1, %o0\n    add %g5, %o0, %o0\n", "fin", [0, 8]),
    "pcplt": ("PCPLT22+PCPLT10", FUNC_S,
              "90: rd %pc, %g5\nrt1_PCPLT22:\n    .reloc rt1_PCPLT22, R_SPARC_PC22, {S}+4\n"
              "    sethi 0, %g1\nrt2_PCPLT10:\n    .reloc rt2_PCPLT10, R_SPARC_PC10, {S}+8\n"
              "    or %g1, 0, %g1\n    add %g5, %g1, %o0\n", "fin", [0]),
    "hiplt": ("HIPLT22+LOPLT10", FUNC_S,
              "rt1_HIPLT22:\n    .reloc rt1_HIPLT22, R_SPARC_HI22, {S}\n    sethi 0, %o0\n"
              "rt2_LOPLT10:\n    .reloc rt2_LOPLT10, R_SPARC_LO10, {S}\n    or %o0, 0, %o0\n",
              "fin", [0]),
    "imm13": ("13", ["abs_sym"], "    .reloc ., R_SPARC_13, {E}\n    or %g0, 0, %o0\n", "fin",
              IMM13_ADDS),
    "imm22": ("22", ["abs_sym", "wu"], "    .reloc ., R_SPARC_22, {E}\n    sethi 0, %o0\n"
              "    srlx %o0, 10, %o0\n", "fin", IMM22_ADDS),
    "got": ("GOT22+GOT10", ADDR_T, KPIC + "    sethi %hi({S}), %o0\n    or %o0, %lo({S}), %o0\n"
            "    ldx [%l7 + %o0], %o0\n", "fin", [0]),
    "got13": ("GOT13", ADDR_T, KPIC + "    ldx [%l7 + {S}], %o0\n", "fin", [0]),
    "gdop": ("GOTDATA_OP_HIX22+LOX10+OP", ADDR_T,
             "    sethi %gdop_hix22({S}), %o0\n    xor %o0, %gdop_lox10({S}), %o0\n"
             "    ldx [%l7 + %o0], %o0, %gdop({S})\n", "fin", [0]),
    "call": ("WDISP30", CALL_T, "    call {S}\n    nop\n", "call", [0]),
    "wplt30": ("WPLT30", CALL_T, "    .reloc ., R_SPARC_WPLT30, {S}\n    call .\n    nop\n",
               "call", [0]),
    "ba22": ("WDISP22", NEAR_F, "    call 81f\n    nop\n    ba 82f\n    nop\n81: ba {S}\n    nop\n82:\n",
             "call", [0]),
    "ba19": ("WDISP19", NEAR_F,
             "    call 81f\n    nop\n    ba 82f\n    nop\n81: ba %xcc, {S}\n    nop\n82:\n", "call",
             [0]),
    "brz16": ("WDISP16", NEAR_F,
              "    call 81f\n    nop\n    ba 82f\n    nop\n81: brz %g0, {S}\n    nop\n82:\n",
              "call", [0]),
    # ---- TLS
    "le": ("TLS_LE_HIX22+LOX10", TLS,
           "    sethi %tle_hix22({S}), %o0\n    xor %o0, %tle_lox10({S}), %o0\n" + TPADD, "fin",
           [0]),
    "ie": ("TLS_IE_HI22+LO10+LDX+ADD", TLS,
           "    sethi %tie_hi22({S}), %o0\n    add %o0, %tie_lo10({S}), %o0\n"
           "    ldx [%l7 + %o0], %o0, %tie_ldx({S})\n    add %g7, %o0, %o0, %tie_add({S})\n",
           "fin", [0]),
    "gd": ("TLS_GD_HI22+LO10+ADD+CALL", TLS,
           "    sethi %tgd_hi22({S}), %o0\n    add %o0, %tgd_lo10({S}), %o0\n"
           "    add %l7, %o0, %o0, %tgd_add({S})\n    call __tls_get_addr, %tgd_call({S})\n"
           "    nop\n", "fin", [0]),
    "ld": ("TLS_LDM_HI22+LO10+ADD+CALL+LDO", TLS_LOCAL,
           "    sethi %tldm_hi22({S}), %o0\n    add %o0, %tldm_lo10({S}), %o0\n"
           "    add %l7, %o0, %o0, %tldm_add({S})\n    call __tls_get_addr, %tldm_call({S})\n"
           "    nop\n    sethi %tldo_hix22({S}), %o1\n    xor %o1, %tldo_lox10({S}), %o1\n"
           "    add %o0, %o1, %o0, %tldo_add({S})\n", "fin", [0]),
}

# LLD 23's SPARC V9 port links little: no dynamic R_SPARC_64 in a PIE, no
# TLS, GOT13, PCPLT or PLT words. Every form is judged against GNU ld.
GNU_ONLY = set(FIELD) | set(INSN)
LLD_ONLY = set()
SHAPE_WITHOUT_LLD = True
NO_ORACLE = set()


def assembler(src):
    return ["-K", "PIC"] if KPIC in src else None


def post_assemble(cell, path):
    if cell.get("rtype") in RTYPES or cell.get("form") in ("pcplt", "hiplt"):
        K.retype(path, RTYPES)


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "site0" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    for k in (4, 8, 16, 20):
        code = code.replace("{E%d}" % k, expr(e, a + k))
    if sym == "site":
        code = pcaddr("%l0", "site0") + "site0:\n" + code
    if a and how == "fin":
        code += li64("%o1", a) + "    sub %o0, %o1, %o0\n"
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
        "    .balign 8",
        "observe:",
        "    save %sp, -192, %sp",
        "    sethi %pc22(_GLOBAL_OFFSET_TABLE_-4), %l7",
        "    rd %pc, %o7",
        "    or %l7, %pc10(_GLOBAL_OFFSET_TABLE_+4), %l7",
        "    add %l7, %o7, %l7",
        code.rstrip("\n"),
        "    mov %o0, %i0",
        "    ret",
        "    restore",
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
            f"    .size {name}, 32\n{name}:\n    .xword {magic(name):#x}\n    .zero 24\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 8\n{K.head(name, vis, glob)}    .type {name}, @function\n"
            f"    .size {name}, 32\n{name}:\n{li64('%o0', magic(name))}    retl\n    nop\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 8\n{K.head(name, vis, glob)}"
            f"    .type {name}, @gnu_indirect_function\n    .size {name}, 32\n{name}:\n"
            f"    rd %pc, %g5\n    sethi %pc22({name}_impl+4), %g1\n"
            f"    or %g1, %pc10({name}_impl+8), %g1\n    retl\n    add %g5, %g1, %o0\n"
            f"    .balign 8\n{name}_impl:\n{li64('%o0', magic(name))}    retl\n    nop\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 8\n{K.head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .xword {magic(name):#x}\n")


# start.o names %g7 as glibc's crt1.o does (ccgas.py): bald refuses the
# libraries' undefined STT_REGISTER __thread_self alone (Z2-sparc64-1).
SAME_OBJECT_DEFS, OTHER_OBJECT, LIBDEF = K.objects(data_def, func_def, ifunc_def, tls_def)

DYN_TYPES = {0: "NONE", 19: "COPY", 20: "GLOB_DAT", 21: "JUMP_SLOT", 22: "RELATIVE",
             74: "DTPMOD", 75: "DTPMOD", 76: "DTPOFF", 77: "DTPOFF", 78: "TPOFF", 79: "TPOFF",
             248: "IRELATIVE", 249: "IRELATIVE"}
