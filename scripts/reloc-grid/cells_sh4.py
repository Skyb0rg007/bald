"""sh4 (little-endian SH-4) grid: data words and instruction sequences x
targets x outputs x addends (cellkit.py holds the shared catalogue). GNU ld
is the only reference (LLD has no SH).

Every SH relocation bald handles is a 32-bit word, and its addend lives in
the word (r_addend is zero): the cells write the words with GNU as's own
operators (`sym+A`, `sym-.`, `@GOT`, `@GOTOFF`, `@PLT`, `@TPOFF`, ...), never
`.reloc`, which would put the addend in r_addend. observe() returns its
value in r0, keeps the site in r8, a TLS module base in r9 and the GOT in
r12 (`.long _GLOBAL_OFFSET_TABLE_`, R_SH_GOTPC, plus `mova`), as PIC code
does; the thread pointer is GBR (variant 1, 8-byte TCB). Literal pools sit
right after their loads. Sequences: PLT and absolute calls, GOT loads,
GOTOFF addresses, and GCC's TLS LE, IE, GD and LD sequences (which GNU ld
relaxes by pattern). No IFUNC: those targets are left out.
"""

import cellkit as K
from cellkit import ABS_VALUE, TLS, TLS_LOCAL, is_dso, kind_of

ARCH = "sh4"
MASK = (1 << 32) - 1
DATA_S = K.DATA_S
FUNC_S = [s for s in K.FUNC_S if s not in K.IFUNC]
MISC = K.MISC


def magic(name):
    return K.magic(name, 32)


def aexpr(base, a):
    """GNU as expression `base` plus addend a (the addend goes in the word)."""
    if a == 0:
        return base
    return f"{base}+{a}" if a > 0 else f"{base}-{-a}"


def literal(reg, value):
    """reg = a literal word (value: an expression), pool right after."""
    return f"    mov.l 91f, {reg}\n    bra 92f\n    nop\n    .align 2\n91: .long {value}\n92:\n"


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    mov.l @r0, r0\n", magic(sym)
    if k == "func":
        return "    jsr @r0\n    nop\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub r8, r0\n", 0
    raise ValueError(sym)


def pcaddr(reg, label):
    """reg = &label: a REL32 word against label, plus its own address."""
    return (f"    mova 93f, r0\n    mov.l 93f, {reg}\n    bra 94f\n    add r0, {reg}\n"
            f"    .align 2\n93: .long {label}-.\n94:\n")


TPADD = "    stc gbr, r1\n    add r1, r0\n"

# ---------------------------------------------------------------- data words
# type -> (word directive template (S: symbol, E: symbol+addend), reconstruct kind)
FIELD = {
    "DIR32": ("{E}", "abs"),
    "REL32": ("{E}-.", "pc"),
    "PLT32": ("{S}@PLT", "plt"),
    "GOT32": ("{S}@GOT", "got"),
    "GOTOFF": ("{S}@GOTOFF{A}", "gotoff"),
    "GOTPC": ("_GLOBAL_OFFSET_TABLE_{A}", "gotpc"),
    "TLS_LE_32": ("{S}@TPOFF", "tp"),
    "TLS_IE_32": ("{S}@GOTTPOFF", "gotie"),
    "TLS_LDO_32": ("{S}@DTPOFF", "dtp"),
    "NONE": (None, "none"),
}
GOT_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = FUNC_S + ["wu"]


def field_targets(t):
    rk = FIELD[t][1]
    if t == "NONE":
        return ["gs_d"]
    if rk == "gotpc":
        return ["_GLOBAL_OFFSET_TABLE_"]
    if rk in ("tp", "dtp", "gotie"):
        return TLS
    if rk == "got":
        return GOT_T
    if rk == "plt":
        return CALL_T
    if rk == "gotoff":
        return DATA_S + FUNC_S + ["abs_sym"]
    if rk == "pc":
        return DATA_S + FUNC_S + ["wu", "abs_sym"]  # `site-.` would not be relocated
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    rk = FIELD[t][1]
    if t == "NONE" or rk in ("tp", "dtp", "gotie", "got", "plt"):
        return [0]
    if rk in ("gotoff", "gotpc"):
        return [0, 8, -8]
    return K.field_addends(4, rk, sym, 4)


IE_TL_LOC = ("    mov.l 95f, r0\n    stc gbr, r9\n    mov.l @(r0,r12), r0\n    bra 96f\n"
             "    add r0, r9\n    .align 2\n95: .long tl_loc@GOTTPOFF\n96:\n")


def word(t, sym, a):
    tmpl = FIELD[t][0]
    a_s = "" if a == 0 else (f"+{a}" if a > 0 else f"-{-a}")
    return tmpl.replace("{E}", aexpr(sym, a)).replace("{S}", sym).replace("{A}", a_s)


def field_cell(t, sym, a, place):
    rk = FIELD[t][1]
    pre = ""
    if rk == "dtp":
        pre = IE_TL_LOC + pcaddr("r8", "dtp_ref") + "    mov.l @r8, r0\n    sub r0, r9\n"
    body = [pcaddr("r8", "site").rstrip("\n"), "    mov.l @r8, r0"]
    if rk not in ("none",) and a:
        body += [literal("r2", f"{a & MASK:#x}").rstrip("\n"), "    sub r2, r0"]
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk in ("pc", "plt"):
        body.append("    add r8, r0")
        fin, expected = finisher(sym)
    elif rk == "gotoff":
        body.append("    add r12, r0")
        fin, expected = finisher(sym)
    elif rk == "gotpc":
        body.append("    add r8, r0\n    sub r12, r0")
        expected = 0
    elif rk == "got":
        body.append("    mov.l @(r0,r12), r0")
        fin, expected = finisher(sym)
    elif rk == "tp":
        body.append(TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "gotie":
        body.append("    mov.l @(r0,r12), r0\n" + TPADD.rstrip("\n"))
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add r9, r0")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        expected = 0x11223344
    if rk == "plt" and sym == "wu":
        fin, expected = "", None
    if rk == "none":
        w = "    .reloc ., R_SH_NONE, gs_d\n    .long 0x11223344\n"
    else:
        w = f"    .long {word(t, sym, a)}\n"
    site = f"    .balign 4\nsite:\n{w}"
    if rk == "dtp":
        site += "dtp_ref:\n    .long tl_loc@DTPOFF\n"
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- sequences
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_PLT = ("    mova 81f, r0\n    mov.l 81f, r1\n    add r0, r1\n    jsr @r1\n    nop\n"
            "    bra 82f\n    nop\n    .align 2\n81: .long {S}@PLT\n82:\n")
GD = ("    mov.l 1f, r4\n    mova 2f, r0\n    mov.l 2f, r1\n    add r0, r1\n    jsr @r1\n"
      "    add r12, r4\n    bra 3f\n    nop\n    .align 2\n1:  .long {S}@{K}\n"
      "2:  .long __tls_get_addr@PLT\n3:\n")

# name -> (label, targets, template, how, addends)
INSN = {
    "call_plt": ("PLT32(jsr)", CALL_T, CALL_PLT, "call", [0]),
    "call_abs": ("DIR32(jsr)", CALL_T,
                 "    mov.l 81f, r1\n    jsr @r1\n    nop\n    bra 82f\n    nop\n    .align 2\n"
                 "81: .long {S}\n82:\n", "call", [0]),
    "got": ("GOT32(load)", ADDR_T,
            "    mov.l 81f, r0\n    bra 82f\n    mov.l @(r0,r12), r0\n    .align 2\n"
            "81: .long {S}@GOT\n82:\n", "fin", [0]),
    "gotoff": ("GOTOFF(add)", DATA_S + FUNC_S + ["abs_sym"],
               "    mov.l 81f, r0\n    bra 82f\n    add r12, r0\n    .align 2\n"
               "81: .long {S}@GOTOFF{A}\n82:\n", "fin", [0, 8]),
    # ---- TLS, as GCC writes them (GNU ld relaxes them by pattern)
    "le": ("TLS_LE_32(seq)", TLS,
           "    mov.l 1f, r0\n    stc gbr, r1\n    bra 2f\n    add r1, r0\n    .align 2\n"
           "1:  .long {S}@TPOFF\n2:\n", "fin", [0]),
    "ie": ("TLS_IE_32(seq)", TLS,
           "    mov.l 1f, r0\n    stc gbr, r1\n    mov.l @(r0,r12), r0\n    bra 2f\n"
           "    add r1, r0\n    .align 2\n1:  .long {S}@GOTTPOFF\n2:\n", "fin", [0]),
    "gd": ("TLS_GD_32", TLS, GD.replace("{K}", "TLSGD"), "fin", [0]),
    "ld": ("TLS_LD_32+LDO_32", TLS_LOCAL,
           GD.replace("{K}", "TLSLDM") + "    mov.l 4f, r1\n    bra 5f\n    add r1, r0\n"
           "    .align 2\n4:  .long {S}@DTPOFF\n5:\n", "fin", [0]),
}

# LLD has no SH: GNU ld is the only reference.
GNU_ONLY = set(FIELD) | set(INSN)
LLD_ONLY = set()
SHAPE_WITHOUT_LLD = True
NO_ORACLE = set()


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    a_s = "" if a == 0 else (f"+{a}" if a > 0 else f"-{-a}")
    code = tmpl.replace("{S}", sym).replace("{A}", a_s)
    if a and how == "fin":
        code += literal("r2", f"{a & MASK:#x}") + "    sub r2, r0\n"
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
        "    mov.l r8, @-r15",
        "    mov.l r9, @-r15",
        "    mov.l r12, @-r15",
        "    sts.l pr, @-r15",
        "    mova 71f, r0",
        "    mov.l 71f, r12",
        "    bra 72f",
        "    add r0, r12",
        "    .align 2",
        "71: .long _GLOBAL_OFFSET_TABLE_",
        "72:",
        code.rstrip("\n"),
        "    lds.l @r15+, pr",
        "    mov.l @r15+, r12",
        "    mov.l @r15+, r9",
        "    rts",
        "    mov.l @r15+, r8",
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
            f"{name}:\n    mov.l 1f, r0\n    rts\n    nop\n    .align 2\n1:  .long {magic(name):#x}\n"
            f"    .size {name}, .-{name}\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 4\n{K.head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 4\n{name}:\n"
            f"    .long {magic(name):#x}\n")


SAME_OBJECT_DEFS, OTHER_OBJECT, LIBDEF = K.objects(data_def, func_def, func_def, tls_def)

DYN_TYPES = {0: "NONE", 162: "COPY", 163: "GLOB_DAT", 164: "JUMP_SLOT", 165: "RELATIVE",
             149: "DTPMOD", 150: "DTPOFF", 151: "TPOFF"}
