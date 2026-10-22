"""aarch64 grid: data-word fields and instruction forms x targets x outputs.

Same model as cells_x86_64.py: every cell is one `t.s` whose `observe()`
returns a layout-independent value in x0 (the target's magic word, 0x1234
for `abs_sym`, 0 for undefined weak `wu`, the addend for `site`, st_size).
Instruction forms whose syntax GNU as lacks use `.reloc` on a zero-immediate
instruction.
"""

import zlib

ARCH = "aarch64"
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
SIZES = {"data": 32, "func": 20, "tls": 8, "ifunc": 12}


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


def mov64(reg, value):
    value &= MASK64
    s = f"    movz {reg}, #{value & 0xFFFF}\n"
    for sh in (16, 32, 48):
        s += f"    movk {reg}, #{(value >> sh) & 0xFFFF}, lsl #{sh}\n"
    return s


def finisher(sym):
    """Turns x0 = address of sym into the observed value."""
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    ldr x0, [x0]\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    blr x0\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub x0, x0, x19\n", 0
    raise ValueError(sym)


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


# ---------------------------------------------------------------- data words
FIELD = {
    "ABS64": (8, False, "abs"),
    "ABS32": (4, False, "abs"),
    "ABS16": (2, False, "narrow"),
    "PREL64": (8, False, "pc"),
    "PREL32": (4, True, "pc"),
    "PREL16": (2, True, "pc"),
    "PLT32": (4, True, "pc"),
    "GOTPCREL32": (4, True, "gotpcrel"),
    "NONE": (8, False, "none"),
}
LOAD = {
    (8, False): "ldr x0, [x19]",
    (4, False): "ldr w0, [x19]",
    (4, True): "ldrsw x0, [x19]",
    (2, False): "ldrh w0, [x19]",
    (2, True): "ldrsh x0, [x19]",
}
DIRECTIVE = {8: ".xword", 4: ".word", 2: ".hword"}
NARROW_T = ["abs_sym", "wu", "site", "loc_d", "go_d", "dso_d"]


def field_targets(t):
    if t in ("ABS16", "PREL16"):
        return NARROW_T
    if t == "NONE":
        return ["gs_d"]
    if t == "PLT32":
        return FUNC_S + ["wu", "abs_sym", "site"]
    if t == "GOTPCREL32":
        return DATA_S + FUNC_S + ["wu", "abs_sym"]
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE":
        return [0]
    bits = width * 8
    adds = [0, 8, -8]
    exact = bits == 64 or (rk in ("abs", "narrow") and sym == "abs_sym") or \
        (rk == "pc" and sym == "site")
    if exact and bits == 64:
        adds += [(1 << 63) - 1, -(1 << 63)]
    elif exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    # GNU and LLD check ABS32/16 as -2^(n-1) .. 2^n-1, PREL as signed.
    if rk in ("abs", "narrow") and sym == "abs_sym" and bits < 64:
        hi, lo = (1 << bits) - 1, -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk == "pc" and sym == "site" and bits < 64:
        adds += [(1 << (bits - 1)), -(1 << (bits - 1)) - 1]
    return list(dict.fromkeys(adds))


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    body = ["    adrp x19, site", "    add x19, x19, :lo12:site", "    " + LOAD[(width, signed)]]
    body.append(mov64("x2", a).rstrip("\n"))
    body.append("    sub x0, x0, x2")
    fin, expected = "", None
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append("    and x0, x0, #0xffff")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & 0xFFFF
    elif rk == "pc":
        body.append("    add x0, x0, x19")
        fin, expected = finisher(sym)
        if sym == "wu":
            # GNU ld and LLD resolve a relative word to an undefined weak
            # symbol to the place itself (docs/compatibility.md, AArch64)
            fin, expected = "    sub x0, x0, x19\n", 0
    elif rk == "gotpcrel":
        body.append("    add x0, x0, x19")
        body.append("    ldr x0, [x0]")
        fin, expected = finisher(sym)
    elif rk == "none":
        body = ["    adrp x19, site", "    add x19, x19, :lo12:site", "    ldr x0, [x19]"]
        expected = 0x1122334455667788
    fill = "0x1122334455667788" if rk == "none" else "0"
    site = (f"    .balign 8\nsite:\n    .reloc site, R_AARCH64_{t}, {expr(sym, a)}\n"
            f"    {DIRECTIVE[width]} {fill}\n    .balign 8\n")
    return "\n".join(body) + "\n" + fin, site if place == "text" else None, \
        site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
GOTBASE = "    adrp x2, _GLOBAL_OFFSET_TABLE_\n    add x2, x2, :lo12:_GLOBAL_OFFSET_TABLE_\n"
TP = "    mrs x1, tpidr_el0\n"
NOREL = DATA_S + FUNC_S + ["wu", "abs_sym"]
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = FUNC_S + ["wu"]
ADDENDS = [0, 8]


def movw_seq(reg, ops, e):
    """movz/movk sequence with relocation operators (as sets the shift)."""
    s = ""
    for i, (op, _) in enumerate(ops):
        s += f"    {'movz' if i == 0 else 'movk'} {reg}, #:{op}:{e}\n"
    return s


# PC-relative instructions with a zero offset, written as words so that the
# assembler adds no relocation of its own next to the .reloc.
RAW = {"adrp x0, .": ".inst 0x90000000", "adr x0, .": ".inst 0x10000000",
       "ldr x1, .": ".inst 0x58000001"}


def reloc_insn(rtype, e, insn):
    return f"    .reloc ., R_AARCH64_{rtype}, {e}\n    {RAW.get(insn, insn)}\n"


def prel_seq(e_sym, a, gs):
    """MOVW_PREL group sequence: every instruction's addend is adjusted by its
    distance from the first, so the result is S + A - P(first)."""
    s = "prel0:\n"
    for i, (g, sh) in enumerate(gs):
        insn = "movz" if i == 0 else "movk"
        hw = f", lsl #{sh}" if sh else ""  # .reloc does not set the shift
        s += reloc_insn(f"MOVW_PREL_{g}", expr(e_sym, a + 4 * i), f"{insn} x0, #0{hw}")
    s += "    adr x1, prel0\n    add x0, x0, x1\n"
    return s


# name -> (label, targets, template(e, sym), how, addends)
#   how: fin (x0 = S + A, then finisher), loaded (x0 = loaded word of the
#   target), call (x0 = what the call returned), tls (x0 = TLS address)
INSN = {
    "adrp_add": ("ADR_PREL_PG_HI21+ADD_ABS_LO12_NC", ADDR_T,
                 "    adrp x0, {E}\n    add x0, x0, :lo12:{E}\n", "fin", [0, 8, -8]),
    "adrp_nc_add": ("ADR_PREL_PG_HI21_NC", ADDR_T,
                    reloc_insn("ADR_PREL_PG_HI21_NC", "{E}", "adrp x0, .")
                    + "    add x0, x0, :lo12:{E}\n", "fin", [0]),
    "adr": ("ADR_PREL_LO21", ADDR_T, "    adr x0, {E}\n", "fin", [0, 8]),
    "ldr_lit": ("LD_PREL_LO19", DATA_S, "    ldr x0, {E}\n", "loaded", [0, 8]),
    "ldst8": ("LDST8_ABS_LO12_NC", DATA_S,
              "    adrp x0, {E}\n    ldrb w0, [x0, :lo12:{E}]\n", "loaded8", [0, 8]),
    "ldst16": ("LDST16_ABS_LO12_NC", DATA_S,
               "    adrp x0, {E}\n    ldrh w0, [x0, :lo12:{E}]\n", "loaded16", [0, 8]),
    "ldst32": ("LDST32_ABS_LO12_NC", DATA_S,
               "    adrp x0, {E}\n    ldr w0, [x0, :lo12:{E}]\n", "loaded32", [0, 8]),
    "ldst64": ("LDST64_ABS_LO12_NC", DATA_S,
               "    adrp x0, {E}\n    ldr x0, [x0, :lo12:{E}]\n", "loaded", [0, 8]),
    "ldst128": ("LDST128_ABS_LO12_NC", DATA_S,
                "    adrp x0, {E}\n    ldr q0, [x0, :lo12:{E}]\n    fmov x0, d0\n", "loaded",
                [0, 16]),
    "movw_uabs": ("MOVW_UABS_G3+G2_NC+G1_NC+G0_NC", ADDR_T,
                  movw_seq("x0", [("abs_g3", 48), ("abs_g2_nc", 32), ("abs_g1_nc", 16),
                                  ("abs_g0_nc", 0)], "{E}"), "fin", [0, 8]),
    "movw_uabs_g2": ("MOVW_UABS_G2", ADDR_T,
                     movw_seq("x0", [("abs_g2", 32), ("abs_g1_nc", 16), ("abs_g0_nc", 0)],
                              "{E}"), "fin", [0, 8]),
    "movw_uabs_g1": ("MOVW_UABS_G1", ADDR_T,
                     movw_seq("x0", [("abs_g1", 16), ("abs_g0_nc", 0)], "{E}"), "fin", [0, 8]),
    "movw_uabs_g0": ("MOVW_UABS_G0", ["abs_sym", "wu"],
                     movw_seq("x0", [("abs_g0", 0)], "{E}"), "fin", [0, 8]),
    "movw_sabs_g2": ("MOVW_SABS_G2", ADDR_T,
                     movw_seq("x0", [("abs_g2_s", 32), ("abs_g1_nc", 16), ("abs_g0_nc", 0)],
                              "{E}"), "fin", [0, 8]),
    "movw_sabs_g1": ("MOVW_SABS_G1", ADDR_T,
                     movw_seq("x0", [("abs_g1_s", 16), ("abs_g0_nc", 0)], "{E}"), "fin",
                     [0, 8]),
    "movw_sabs_g0": ("MOVW_SABS_G0", ["abs_sym", "wu"],
                     movw_seq("x0", [("abs_g0_s", 0)], "{E}"), "fin", [0, 8]),
    "movw_prel_g3": ("MOVW_PREL_G3+G2_NC+G1_NC+G0_NC", ADDR_T + ["site"],
                     ("prel", ["G3", "G2_NC", "G1_NC", "G0_NC"]), "fin", [0, 8]),
    "movw_prel_g2": ("MOVW_PREL_G2+G1_NC+G0_NC", ADDR_T + ["site"],
                     ("prel", ["G2", "G1_NC", "G0_NC"]), "fin", [0, 8]),
    "movw_prel_g1": ("MOVW_PREL_G1+G0_NC", ADDR_T + ["site"],
                     ("prel", ["G1", "G0_NC"]), "fin", [0, 8]),
    "movw_prel_g0": ("MOVW_PREL_G0", ["site"], ("prel", ["G0"]), "fin", [0, 8]),
    "adrp_got": ("ADR_GOT_PAGE+LD64_GOT_LO12_NC", NOREL,
                 "    adrp x0, :got:{S}\n    ldr x0, [x0, :got_lo12:{S}]\n", "fin", [0]),
    "adrp_got_norelax": ("ADR_GOT_PAGE+LD64_GOT_LO12_NC", NOREL,
                         "    adrp x3, :got:{S}\n    ldr x0, [x3, :got_lo12:{S}]\n", "fin", [0]),
    "got_lit": ("GOT_LD_PREL19", NOREL, "    ldr x0, :got:{S}\n", "fin", [0]),
    "gotpage_lo15": ("LD64_GOTPAGE_LO15", NOREL,
                     "    adrp x2, _GLOBAL_OFFSET_TABLE_\n"
                     + reloc_insn("LD64_GOTPAGE_LO15", "{S}", "ldr x0, [x2]"), "fin", [0]),
    "gotoff_lo15": ("LD64_GOTOFF_LO15", NOREL,
                    GOTBASE + reloc_insn("LD64_GOTOFF_LO15", "{S}", "ldr x0, [x2]"), "fin",
                    [0]),
    "movw_gotoff": ("MOVW_GOTOFF_G1+G0_NC", NOREL,
                    reloc_insn("MOVW_GOTOFF_G1", "{S}", "movz x0, #0, lsl #16")
                    + reloc_insn("MOVW_GOTOFF_G0_NC", "{S}", "movk x0, #0")
                    + GOTBASE + "    ldr x0, [x2, x0]\n", "fin", [0]),
    "call26": ("CALL26", CALL_T, "    bl {S}\n", "call", [0]),
    "jump26": ("JUMP26", CALL_T, "    adr x30, 1f\n    b {S}\n1:\n", "call", [0]),
    "condbr19": ("CONDBR19", CALL_T, "    adr x30, 1f\n    cmp x0, x0\n    b.eq {S}\n1:\n",
                 "call", [0]),
    "tstbr14": ("TSTBR14", CALL_T, "    adr x30, 1f\n    mov x2, #0\n    tbz x2, #0, {S}\n1:\n",
                "call", [0]),
    # ---- TLS
    "le_add": ("TLSLE_ADD_TPREL_HI12+LO12_NC", TLS,
               TP + "    add x0, x1, #:tprel_hi12:{S}, lsl #12\n"
               "    add x0, x0, #:tprel_lo12_nc:{S}\n", "tls", [0]),
    "le_lo12": ("TLSLE_ADD_TPREL_LO12", TLS, TP + "    add x0, x1, #:tprel_lo12:{S}\n", "tls",
                [0]),
    "le_movw_g2": ("TLSLE_MOVW_TPREL_G2+G1_NC+G0_NC", TLS,
                   movw_seq("x0", [("tprel_g2", 32), ("tprel_g1_nc", 16), ("tprel_g0_nc", 0)],
                            "{S}") + TP + "    add x0, x0, x1\n", "tls", [0]),
    "le_movw_g1": ("TLSLE_MOVW_TPREL_G1", TLS,
                   movw_seq("x0", [("tprel_g1", 16), ("tprel_g0_nc", 0)], "{S}") + TP
                   + "    add x0, x0, x1\n", "tls", [0]),
    "le_movw_g0": ("TLSLE_MOVW_TPREL_G0", TLS,
                   movw_seq("x0", [("tprel_g0", 0)], "{S}") + TP + "    add x0, x0, x1\n", "tls",
                   [0]),
    "le_ldst64": ("TLSLE_LDST64_TPREL_LO12_NC", TLS,
                  TP + "    add x2, x1, #:tprel_hi12:{S}, lsl #12\n"
                  "    ldr x0, [x2, #:tprel_lo12_nc:{S}]\n", "loaded", [0]),
    "le_ldst8": ("TLSLE_LDST8_TPREL_LO12", TLS,
                 TP + "    ldrb w0, [x1, #:tprel_lo12:{S}]\n", "loaded8", [0]),
    "le_ldst128": ("TLSLE_LDST128_TPREL_LO12_NC", TLS,
                   TP + "    add x2, x1, #:tprel_hi12:{S}, lsl #12\n"
                   + reloc_insn("TLSLE_LDST128_TPREL_LO12_NC", "{S}", "ldr q0, [x2]")
                   + "    fmov x0, d0\n", "loaded", [0]),
    "le_ldst128_chk": ("TLSLE_LDST128_TPREL_LO12", TLS,
                       TP + reloc_insn("TLSLE_LDST128_TPREL_LO12", "{S}", "ldr q0, [x1]")
                       + "    fmov x0, d0\n", "loaded", [0]),
    "ie_adrp": ("TLSIE_ADR_GOTTPREL_PAGE21+LD64_GOTTPREL_LO12_NC", TLS,
                "    adrp x0, :gottprel:{S}\n    ldr x0, [x0, #:gottprel_lo12:{S}]\n" + TP
                + "    add x0, x0, x1\n", "tls", [0]),
    "ie_lit": ("TLSIE_LD_GOTTPREL_PREL19", TLS,
               "    ldr x0, :gottprel:{S}\n" + TP + "    add x0, x0, x1\n", "tls", [0]),
    "ie_movw": ("TLSIE_MOVW_GOTTPREL_G1+G0_NC", TLS,
                movw_seq("x0", [("gottprel_g1", 16), ("gottprel_g0_nc", 0)], "{S}") + GOTBASE
                + "    ldr x0, [x2, x0]\n" + TP + "    add x0, x0, x1\n", "tls", [0]),
    "gd": ("TLSGD_ADR_PAGE21+ADD_LO12_NC", TLS,
           "    adrp x0, :tlsgd:{S}\n    add x0, x0, :tlsgd_lo12:{S}\n"
           "    bl __tls_get_addr\n    nop\n", "tls", [0]),
    "gd_adr": ("TLSGD_ADR_PREL21", TLS,
               reloc_insn("TLSGD_ADR_PREL21", "{S}", "adr x0, .")
               + "    bl __tls_get_addr\n    nop\n", "tls", [0]),
    "gd_movw": ("TLSGD_MOVW_G1+G0_NC", TLS,
                movw_seq("x0", [("tlsgd_g1", 16), ("tlsgd_g0_nc", 0)], "{S}") + GOTBASE
                + "    add x0, x2, x0\n    bl __tls_get_addr\n    nop\n", "tls", [0]),
    "ld": ("TLSLD_ADR_PAGE21+ADD_LO12_NC+ADD_DTPREL", TLS_LOCAL,
           "    adrp x0, :tlsldm:{S}\n    add x0, x0, #:tlsldm_lo12_nc:{S}\n"
           "    bl __tls_get_addr\n    nop\n"
           "    add x0, x0, #:dtprel_hi12:{S}, lsl #12\n    add x0, x0, #:dtprel_lo12_nc:{S}\n",
           "tls", [0]),
    "ld_adr": ("TLSLD_ADR_PREL21", TLS_LOCAL,
               reloc_insn("TLSLD_ADR_PREL21", "{S}", "adr x0, .")
               + "    bl __tls_get_addr\n    nop\n"
               "    add x0, x0, #:dtprel_hi12:{S}, lsl #12\n    add x0, x0, #:dtprel_lo12_nc:{S}\n",
               "tls", [0]),
    "ld_ldst64": ("TLSLD_LDST64_DTPREL_LO12_NC", TLS_LOCAL,
                  "    adrp x0, :tlsldm:{S}\n    add x0, x0, #:tlsldm_lo12_nc:{S}\n"
                  "    bl __tls_get_addr\n    nop\n    add x0, x0, #:dtprel_hi12:{S}, lsl #12\n"
                  "    ldr x0, [x0, #:dtprel_lo12_nc:{S}]\n", "loaded", [0]),
    "ld_ldst128": ("TLSLD_LDST128_DTPREL_LO12_NC", TLS_LOCAL,
                   reloc_insn("TLSLD_ADR_PAGE21", "{S}", "adrp x0, .")
                   + reloc_insn("TLSLD_ADD_LO12_NC", "{S}", "add x0, x0, #0") +
                   "    bl __tls_get_addr\n    nop\n    add x0, x0, #:dtprel_hi12:{S}, lsl #12\n"
                   + reloc_insn("TLSLD_LDST128_DTPREL_LO12_NC", "{S}", "ldr q0, [x0]")
                   + "    fmov x0, d0\n", "loaded", [0]),
    "ld_movw": ("TLSLD_MOVW_DTPREL_G2+G1_NC+G0_NC", TLS_LOCAL,
                "    adrp x0, :tlsldm:{S}\n    add x0, x0, #:tlsldm_lo12_nc:{S}\n"
                "    bl __tls_get_addr\n    nop\n"
                + movw_seq("x1", [("dtprel_g2", 32), ("dtprel_g1_nc", 16), ("dtprel_g0_nc", 0)],
                           "{S}") + "    add x0, x0, x1\n", "tls", [0]),
    "ld_movw_g1": ("TLSLD_MOVW_G1+G0_NC", TLS_LOCAL,
                   reloc_insn("TLSLD_MOVW_G1", "{S}", "movz x0, #0, lsl #16")
                   + reloc_insn("TLSLD_MOVW_G0_NC", "{S}", "movk x0, #0") + GOTBASE
                   + "    add x0, x2, x0\n    bl __tls_get_addr\n    nop\n"
                   "    add x0, x0, #:dtprel_hi12:{S}, lsl #12\n"
                   "    add x0, x0, #:dtprel_lo12_nc:{S}\n", "tls", [0]),
    "desc": ("TLSDESC_ADR_PAGE21+LD64_LO12+ADD_LO12+CALL", TLS,
             "    adrp x0, :tlsdesc:{S}\n    ldr x1, [x0, #:tlsdesc_lo12:{S}]\n"
             "    add x0, x0, #:tlsdesc_lo12:{S}\n    .tlsdesccall {S}\n    blr x1\n"
             + TP + "    add x0, x0, x1\n", "tls", [0]),
    "desc_tiny": ("TLSDESC_LD_PREL19+ADR_PREL21+CALL", TLS,
                  reloc_insn("TLSDESC_LD_PREL19", "{S}", "ldr x1, .")
                  + reloc_insn("TLSDESC_ADR_PREL21", "{S}", "adr x0, .")
                  + "    .tlsdesccall {S}\n    blr x1\n" + TP + "    add x0, x0, x1\n", "tls",
                  [0]),
    "desc_movw": ("TLSDESC_OFF_G1+G0_NC+LDR+ADD+CALL", TLS,
                  reloc_insn("TLSDESC_OFF_G1", "{S}", "movz x0, #0, lsl #16")
                  + reloc_insn("TLSDESC_OFF_G0_NC", "{S}", "movk x0, #0") + GOTBASE
                  + reloc_insn("TLSDESC_LDR", "{S}", "ldr x1, [x2, x0]")
                  + reloc_insn("TLSDESC_ADD", "{S}", "add x0, x2, x0")
                  + "    .tlsdesccall {S}\n    blr x1\n" + TP + "    add x0, x0, x1\n", "tls",
                  [0]),
}

# Relocation names GNU as (2.42 and 2.44) cannot write with .reloc: cells
# using them are assembled with llvm-mc.
LLVM_MC_RELOCS = ("R_AARCH64_PLT32", "R_AARCH64_GOTPCREL32", "LDST128_TPREL", "LDST128_DTPREL",
                  "R_AARCH64_TLSLD_MOVW_G")


def assembler(src):
    return "llvm-mc" if any(r in src for r in LLVM_MC_RELOCS) else None


# Forms LLD 23 lacks (see docs/compatibility.md, AArch64): judged against
# GNU ld alone.
GNU_ONLY = {"gd", "le_lo12", "le_ldst8", "ie_lit", "ie_movw", "gd_adr", "gd_movw", "ld",
            "ld_adr", "ld_ldst64", "ld_movw", "ld_movw_g1", "desc_tiny", "desc_movw",
            "gotoff_lo15", "movw_gotoff", "gotpage_lo15"}
# Forms GNU ld 2.44 lacks ("unrecognized relocation type"): judged against
# LLD alone.
LLD_ONLY = {"PLT32", "GOTPCREL32", "le_ldst128"}
# Forms neither reference links: judged by the expected value.
NO_ORACLE = {"le_ldst128_chk", "ld_ldst128"}


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "prel0" if sym == "site" else sym
    if isinstance(tmpl, tuple):
        code = prel_seq(e, a, [(g, 16 * (len(tmpl[1]) - 1 - i)) for i, g in enumerate(tmpl[1])])
    else:
        code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = "    adr x19, prel0\n" + code
    if a and not how.startswith("loaded"):
        code += mov64("x2", a) + "    sub x0, x0, x2\n"
    fin, expected = finisher(sym)
    if sym == "wu" and name in ("adrp_add", "adrp_nc_add", "adr"):
        # GNU ld and LLD point adrp at its own page and adr at itself for an
        # undefined weak symbol (docs/compatibility.md, AArch64)
        page = "    and x1, x1, #~0xfff\n" if name.startswith("adrp") else ""
        code = "wu0:\n" + code
        fin, expected = "    adr x1, wu0\n" + page + "    sub x0, x0, x1\n", 0
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
    elif how.startswith("loaded"):
        fin = ""
        bits = int(how[6:] or 64)
        # the word at S + A: the magic, or the zero padding after it
        expected = magic(sym) & ((1 << bits) - 1) if a == 0 else 0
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
            for a in adds if sym not in ("wu",) else [0]:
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


def cell_source(c):
    tsite = dsite = None
    if c["fam"] == "field":
        code, tsite, dsite, expected = field_cell(c["rtype"], c["sym"], c["addend"], c["place"])
    else:
        code, expected = insn_cell(c["form"], c["sym"], c["addend"])
    src = [
        "    .text",
        "    .globl observe",
        "    .type observe, %function",
        "    .balign 4",
        "observe:",
        "    stp x29, x30, [sp, #-32]!",
        "    str x19, [sp, #16]",
        "    mov x29, sp",
        code.rstrip("\n"),
        "    ldr x19, [sp, #16]",
        "    ldp x29, x30, [sp], #32",
        "    ret",
        "    .size observe, .-observe",
    ]
    if c["sym"] in TLS and c["sym"] not in ("tl_loc", "tg_s"):
        src.append(f"    .type {c['sym']}, %tls_object")
    if tsite:
        src.append(tsite)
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
    return (f"    .data\n    .balign 16\n{_head(name, vis, glob)}    .type {name}, %object\n"
            f"    .size {name}, 32\n{name}:\n    .xword {magic(name):#x}\n    .zero 24\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}    .type {name}, %function\n"
            f"{name}:\n{mov64('x0', magic(name))}    ret\n    .size {name}, .-{name}\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, %gnu_indirect_function\n{name}:\n"
            f"    adrp x0, {name}_impl\n    add x0, x0, :lo12:{name}_impl\n    ret\n"
            f"    .size {name}, 12\n{name}_impl:\n{mov64('x0', magic(name))}    ret\n")


def tls_def(name, vis=None, glob=True):
    # 16-byte aligned so that the LDST128 TP/DTP-relative forms are encodable.
    return (f"    .section .tdata,\"awT\",%progbits\n    .balign 16\n{_head(name, vis, glob)}"
            f"    .type {name}, %tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .xword {magic(name):#x}\n    .xword 0\n")


NOTE = '    .section .note.GNU-stack,"",%progbits\n'
SAME_OBJECT_DEFS = "".join([
    tls_def("tl_loc", glob=False), tls_def("tg_s"),
    data_def("loc_d", glob=False), data_def("gs_d"), data_def("hs_d", "hidden"),
    data_def("ps_d", "protected"),
    func_def("loc_f", glob=False), func_def("gs_f"), func_def("ps_f", "protected"),
    ifunc_def("if_l", glob=False), ifunc_def("if_s"), ifunc_def("if_h", "hidden"),
    "    .weak wu\n", NOTE,
])
OTHER_OBJECT = "".join([
    data_def("go_d"), data_def("ho_d", "hidden"), data_def("po_d", "protected"),
    func_def("go_f"), func_def("ho_f", "hidden"), func_def("po_f", "protected"),
    ifunc_def("if_o"), tls_def("tg_o"), tls_def("th_o", "hidden"),
    f"    .globl abs_sym\n    abs_sym = {ABS_VALUE:#x}\n", NOTE,
])
LIBDEF = "".join([
    data_def("dso_d"), data_def("dso_pd", "protected"), func_def("dso_f"),
    func_def("dso_pf", "protected"), ifunc_def("dso_if"), tls_def("dso_tls"), NOTE,
])

DYN_TYPES = {0: "NONE", 1024: "COPY", 1025: "GLOB_DAT", 1026: "JUMP_SLOT", 1027: "RELATIVE",
             1028: "DTPMOD", 1029: "DTPOFF", 1030: "TPOFF", 1031: "TLSDESC", 1032: "IRELATIVE"}
