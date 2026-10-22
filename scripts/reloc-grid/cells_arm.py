"""32-bit ARM (arm-linux-gnueabihf) grid: data words and ARM- and
Thumb-state instruction forms x targets x outputs x addends.

Same model as cells_aarch64.py, for a 32-bit REL target: observe() (ARM
state) returns its value in r0. It keeps the GOT origin in r4
(`R_ARM_BASE_PREL`) and reaches a data site through a PC-relative literal
(`R_ARM_REL32`). Thumb forms run in a Thumb helper that observe() enters
with `blx`. Targets include Thumb functions (`tf_*`), so calls and
branches cross between the two states and need interworking (BLX
conversion or veneers). `.reloc` fields are rewritten after assembly
(relfix.py); instruction forms use the assembler's own operators, which
place their addends correctly.
"""

import struct
import zlib

import relfix

ARCH = "arm"
ABS_VALUE = 0x1234
MASK = (1 << 32) - 1


def magic(name):
    return 0x5A0000EF | (zlib.crc32(name.encode()) & 0xFFFF) << 8


IFUNC = ["if_l", "if_s", "if_h", "if_o", "dso_if"]
THUMB = ["tf_l", "tf_s", "tf_o", "dso_tf"]
DATA = ["loc_d", "gs_d", "hs_d", "ps_d", "go_d", "ho_d", "po_d", "dso_d", "dso_pd"]
FUNC = ["loc_f", "gs_f", "ps_f", "go_f", "ho_f", "po_f", "dso_f", "dso_pf"] + THUMB + IFUNC
MISC = ["wu", "abs_sym", "site"]
TLS = ["tl_loc", "tg_s", "tg_o", "th_o", "dso_tls"]
TLS_LOCAL = ["tl_loc", "tg_s", "tg_o", "th_o"]
DATA_S = ["loc_d", "gs_d", "hs_d", "go_d", "po_d", "dso_d", "dso_pd"]
FUNC_S = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "tf_s", "tf_o", "dso_tf", "if_l", "if_s",
          "if_o", "dso_if"]
NARROW_T = ["abs_sym", "wu", "site", "loc_d", "go_d", "dso_d"]
SIZES = {"data": 32, "func": 12, "thumb": 10, "tls": 8, "ifunc": 8}


def kind_of(sym):
    if sym in IFUNC:
        return "ifunc"
    if sym in THUMB:
        return "thumb"
    if sym in DATA:
        return "data"
    if sym in FUNC:
        return "func"
    if sym in TLS:
        return "tls"
    return sym


def is_dso(sym):
    return sym.startswith("dso_")


def finisher(sym):
    """Turns r0 = address of sym into the observed value (ARM state)."""
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    ldr r0, [r0]\n", magic(sym)
    if k in ("func", "ifunc", "thumb"):
        return "    blx r0\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub r0, r0, r6\n", 0
    raise ValueError(sym)


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


def const(reg, value):
    value &= MASK
    return f"    movw {reg}, #{value & 0xFFFF}\n    movt {reg}, #{value >> 16}\n"


def pcaddr(reg, label):
    """reg = address of label, through a REL32 literal (ARM state)."""
    return (f"    ldr {reg}, 51f\n52: add {reg}, pc, {reg}\n    b 53f\n    .balign 4\n"
            f"51: .word {label}-(52b+8)\n53:\n")


TP = "    mrc p15, 0, r1, c13, c0, 3\n"

# ---------------------------------------------------------------- data words
# type -> (width, signed load, kind)
FIELD = {
    "ABS32": (4, False, "abs"),
    "TARGET1": (4, False, "abs"),
    "REL32": (4, False, "pc"),
    "PREL31": (4, False, "pc31"),
    "ABS16": (2, False, "narrow"),
    "ABS8": (1, False, "narrow"),
    "GOT_PREL": (4, False, "gotpcrel"),
    "TARGET2": (4, False, "gotpcrel"),
    "GOT_BREL": (4, False, "got"),
    "GOTOFF32": (4, False, "gotoff"),
    "BASE_PREL": (4, False, "gotpc"),
    "TLS_LE32": (4, False, "tp"),
    "TLS_LDO32": (4, False, "dtp"),
    "NONE": (4, False, "none"),
}
LOAD = {4: "ldr r0, [r6]", 2: "ldrh r0, [r6]", 1: "ldrb r0, [r6]"}
# GNU as knows these two by their old names.
GAS_NAME = {"GOT_BREL": "GOT32", "BASE_PREL": "GOTPC"}
DIRECTIVE = {4: ".word", 2: ".hword", 1: ".byte"}


def field_targets(t):
    rk = FIELD[t][2]
    if t in ("ABS16", "ABS8"):
        return NARROW_T
    if rk in ("tp", "dtp"):
        return TLS
    if rk == "gotpc":
        return ["_GLOBAL_OFFSET_TABLE_"]
    if t == "NONE":
        return ["gs_d"]
    if t == "PREL31":
        return FUNC_S + ["wu", "abs_sym", "site"]
    if rk in ("got", "gotpcrel", "gotoff") or t == "TARGET1":
        return DATA_S + FUNC_S + ["wu", "abs_sym"] + (["site"] if rk == "gotoff" else [])
    return DATA + FUNC + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE":
        return [0]
    adds = [0, 8, -8]
    bits = 31 if rk == "pc31" else width * 8
    exact = (rk in ("abs", "narrow") and sym == "abs_sym") or (rk in ("pc", "pc31")
                                                               and sym == "site")
    if exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    if rk in ("abs", "narrow") and sym == "abs_sym" and bits < 32:
        hi, lo = (1 << bits) - 1, -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk in ("pc", "pc31") and sym == "site" and bits < 32:
        adds += [1 << (bits - 1), -(1 << (bits - 1)) - 1]
    # A REL field holds its own addend: drop those it cannot represent.
    adds = [a for a in adds if -(1 << (bits - 1)) <= a < (1 << bits)]
    return list(dict.fromkeys(adds))


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    if rk == "dtp":
        # Module base = &tl_loc - DTPOFF(tl_loc) (see cells_x86_64.py).
        pre = ("    ldr r0, 41f\n42: add r0, pc, r0\n    bl __tls_get_addr\n    b 43f\n"
               "    .balign 4\n41: .word tl_loc(tlsgd)+(.-(42b+8))\n43: mov r7, r0\n"
               + pcaddr("r6", "dtp_ref") + "    ldr r0, [r6]\n    sub r7, r7, r0\n")
    body = [pcaddr("r6", "site").rstrip("\n"), "    " + LOAD[width]]
    if rk == "pc31":
        body += ["    lsl r0, r0, #1", "    asr r0, r0, #1"]
    body.append(const("r1", a).rstrip("\n"))
    body.append("    sub r0, r0, r1")
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append(const("r1", (1 << (width * 8)) - 1).rstrip("\n"))
        body.append("    and r0, r0, r1")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & ((1 << (width * 8)) - 1)
    elif rk in ("pc", "pc31"):
        body.append("    add r0, r0, r6")
        fin, expected = finisher(sym)
    elif rk == "gotpcrel":
        body += ["    add r0, r0, r6", "    ldr r0, [r0]"]
        fin, expected = finisher(sym)
    elif rk == "got":
        body += ["    add r0, r0, r4", "    ldr r0, [r0]"]
        fin, expected = finisher(sym)
    elif rk == "gotoff":
        body.append("    add r0, r0, r4")
        fin, expected = finisher(sym)
    elif rk == "gotpc":
        body += ["    add r0, r0, r6", "    sub r0, r0, r4"]
        expected = 0
    elif rk == "tp":
        body += [TP.rstrip("\n"), "    add r0, r0, r1"]
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add r0, r0, r7")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        body = [pcaddr("r6", "site").rstrip("\n"), "    ldr r0, [r6]"]
        expected = 0x11223344
    fill = "0x11223344" if rk == "none" else "0"
    name = GAS_NAME.get(t, t)
    site = (f"    .balign 4\nsite:\n    .reloc site, R_ARM_{name}, {expr(sym, a)}\n"
            f"    {DIRECTIVE[width]} {fill}\n    .balign 4\n")
    if rk == "dtp":
        site += (f"dtp_ref:\n    .reloc dtp_ref, R_ARM_{name}, tl_loc\n"
                 f"    {DIRECTIVE[width]} 0\n    .balign 4\n")
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
NOREL = DATA_S + FUNC_S + ["wu", "abs_sym"]
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "tf_l", "tf_s", "tf_o", "dso_tf", "if_l",
          "if_s", "if_o", "dso_if", "wu"]
NEAR_T = ["gs_f", "go_f", "tf_s", "tf_o"]


def lit(insns, word):
    """insns use literal 63f; the literal word follows, out of the path."""
    return f"{insns}    b 65f\n    .balign 4\n63: .word {word}\n65:\n"


# name -> (label, targets, template ({S} symbol, {E} symbol+addend), how,
#          addends, thumb)
#   how: fin (r0 = S + A, then finisher), loaded (r0 = the target's first
#   word), call (r0 = what the call returned), none (no expected value)
INSN = {
    "call": ("CALL", CALL_T, "    bl {S}\n", "call", [0], False),
    "jump24": ("JUMP24", CALL_T, "    adr lr, 61f\n    b {S}\n61:\n", "call", [0], False),
    "jump24_cond": ("JUMP24(cond)", CALL_T,
                    "    adr lr, 61f\n    cmp r0, r0\n    beq {S}\n61:\n", "call", [0], False),
    "movw_abs": ("MOVW_ABS_NC+MOVT_ABS", ADDR_T,
                 "    movw r0, #:lower16:{E}\n    movt r0, #:upper16:{E}\n", "fin", [0, 8], False),
    "movw_prel": ("MOVW_PREL_NC+MOVT_PREL", ADDR_T,
                  "    movw r0, #:lower16:({E}-(62f+8))\n    movt r0, #:upper16:({E}-(62f+8))\n"
                  "62: add r0, pc, r0\n", "fin", [0, 8], False),
    "alu_pc_g": ("ALU_PC_G0_NC+G1_NC+G2", DATA_S + FUNC_S,
                 "    add r0, pc, #:pc_g0_nc:({E}-8)\n    add r0, r0, #:pc_g1_nc:({E}-4)\n"
                 "    add r0, r0, #:pc_g2:({E})\n", "fin", [0, 8], False),
    # Loads of a nearby function's first word: G1's residual must fit the
    # load's offset field, which only a short distance guarantees.
    "ldr_pc_g1": ("ALU_PC_G0_NC+LDR_PC_G1", NEAR_T,
                  "    add r0, pc, #:pc_g0_nc:({E}-8)\n    ldr r0, [r0, #:pc_g1:({E}-4)]\n",
                  "none", [0, 4], False),
    "ldrs_pc_g1": ("ALU_PC_G0_NC+LDRS_PC_G1", NEAR_T,
                   "    add r0, pc, #:pc_g0_nc:({E}-8)\n    ldrh r0, [r0, #:pc_g1:({E}-4)]\n",
                   "none", [0, 4], False),
    "got_prel": ("GOT_PREL", NOREL,
                 lit("    ldr r0, 63f\n64: ldr r0, [pc, r0]\n", "{S}(GOT_PREL)+(.-(64b+8))"),
                 "fin", [0], False),
    "got_brel": ("GOT_BREL", NOREL, lit("    ldr r0, 63f\n    ldr r0, [r4, r0]\n", "{S}(GOT)"),
                 "fin", [0], False),
    "le": ("TLS_LE32", TLS, lit("    ldr r0, 63f\n" + TP + "    add r0, r0, r1\n", "{S}(tpoff)"),
           "fin", [0], False),
    "ie": ("TLS_IE32", TLS,
           lit("    ldr r0, 63f\n64: ldr r0, [pc, r0]\n" + TP + "    add r0, r0, r1\n",
               "{S}(gottpoff)+(.-(64b+8))"), "fin", [0], False),
    "gd": ("TLS_GD32", TLS,
           lit("    ldr r0, 63f\n64: add r0, pc, r0\n    bl __tls_get_addr\n",
               "{S}(tlsgd)+(.-(64b+8))"), "fin", [0], False),
    "ld": ("TLS_LDM32+LDO32", TLS_LOCAL,
           "    ldr r0, 63f\n64: add r0, pc, r0\n    bl __tls_get_addr\n    ldr r1, 66f\n"
           "    add r0, r0, r1\n    b 65f\n    .balign 4\n63: .word {S}(tlsldm)+(.-(64b+8))\n"
           "66: .word {S}(tlsldo)\n65:\n", "fin", [0], False),
    "desc": ("TLS_GOTDESC+TLS_CALL", TLS,
             lit("    ldr r0, 63f\n64: bl {S}(tlscall)\n" + TP + "    add r0, r0, r1\n",
                 "{S}(tlsdesc)+(.-64b)"), "fin", [0], False),
    # ---- Thumb state
    "thm_call": ("THM_CALL", CALL_T, "    bl {S}\n", "call", [0], True),
    "thm_jump24": ("THM_JUMP24", CALL_T, "    bl 73f\n    b 74f\n73: b.w {S}\n74:\n", "call", [0],
                   True),
    "thm_jump19": ("THM_JUMP19", CALL_T,
                   "    bl 73f\n    b 74f\n73: cmp r0, r0\n    beq.w {S}\n74:\n", "call", [0], True),
    "thm_movw_abs": ("THM_MOVW_ABS_NC+THM_MOVT_ABS", ADDR_T,
                     "    movw r0, #:lower16:{E}\n    movt r0, #:upper16:{E}\n", "fin", [0, 8], True),
    "thm_movw_prel": ("THM_MOVW_PREL_NC+THM_MOVT_PREL", ADDR_T,
                      "    movw r0, #:lower16:({E}-(75f+4))\n    movt r0, #:upper16:({E}-(75f+4))\n"
                      "75: add r0, pc\n", "fin", [0, 8], True),
    "thm_got_prel": ("GOT_PREL(thumb)", NOREL,
                     lit("    ldr r0, 63f\n64: add r0, pc\n    ldr r0, [r0]\n",
                         "{S}(GOT_PREL)+(.-(64b+4))"), "fin", [0], True),
    "thm_ie": ("TLS_IE32(thumb)", TLS,
               lit("    ldr r0, 63f\n64: add r0, pc\n    ldr r0, [r0]\n" + TP
                   + "    add r0, r0, r1\n", "{S}(gottpoff)+(.-(64b+4))"), "fin", [0], True),
    "thm_gd": ("TLS_GD32(thumb)", TLS,
               lit("    ldr r0, 63f\n64: add r0, pc\n    bl __tls_get_addr\n",
                   "{S}(tlsgd)+(.-(64b+4))"), "fin", [0], True),
    "thm_desc": ("TLS_GOTDESC+THM_TLS_CALL", TLS,
                 lit("    ldr r0, 63f\n64: blx {S}(tlscall)\n" + TP + "    add r0, r0, r1\n",
                     "{S}(tlsdesc)+(.-64b)+1"), "fin", [0], True),
    "thm_adr_w": ("THM_ALU_PREL_11_0", NEAR_T, "    adr.w r0, {S}\n", "fin", [0], True),
    "thm_ldr_w": ("THM_PC12", ["gs_f", "go_f"], "    ldr.w r0, {S}\n", "none", [0], True),
}

# Forms GNU as cannot write: llvm-mc assembles the cell.
LLVM_MC_FORMS = {"thm_adr_w", "thm_ldr_w"}
# LLD 23 has no ARM TLS descriptors ("cannot read addend for relocation
# R_ARM_TLS_CALL"): judged against GNU ld alone.
# Nor can it read the implicit addend of R_ARM_ABS16/ABS8.
GNU_ONLY = {"desc", "thm_desc", "ABS16", "ABS8"}
LLD_ONLY = set()
NO_ORACLE = set()


def assembler(src):
    return "llvm-mc" if "@ llvm-mc" in src else None


def insn_cell(name, sym, a):
    _, _, tmpl, how, _, thumb = INSN[name]
    code = tmpl.replace("{E}", expr(sym, a)).replace("{S}", sym)
    if thumb:
        code = ("    blx 71f\n    b 72f\n    .thumb\n    .thumb_func\n71: push {r4-r7, lr}\n" + code
                + "    pop {r4-r7, pc}\n    .arm\n    .balign 4\n72:\n")
    if a and how == "fin":
        code += const("r1", a) + "    sub r0, r0, r1\n"
    fin, expected = finisher(sym)
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
    elif how.startswith("loaded"):
        fin = ""
        bits = int(how[6:] or 32)
        expected = magic(sym) & ((1 << bits) - 1) if a == 0 else 0
    elif how == "none":
        fin, expected = "", None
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
    for name, (rtype, targets, _, _, adds, _) in INSN.items():
        for sym in targets:
            for a in adds if sym != "wu" else [0]:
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


HEAD = "    .syntax unified\n    .arch armv7-a\n    .eabi_attribute Tag_ABI_VFP_args, 1\n    .arm\n"


def cell_source(c):
    tsite = dsite = None
    if c["fam"] == "field":
        code, tsite, dsite, expected = field_cell(c["rtype"], c["sym"], c["addend"], c["place"])
    else:
        code, expected = insn_cell(c["form"], c["sym"], c["addend"])
    src = [
        HEAD.rstrip("\n") + ("\n    @ llvm-mc" if c.get("form") in LLVM_MC_FORMS else ""),
        "    .text",
        "    .globl observe",
        "    .type observe, %function",
        "    .balign 4",
        "observe:",
        "    push {r4-r8, lr}",
        "    ldr r4, 9f",
        "8:  add r4, pc, r4",
        "    b 7f",
        "    .balign 4",
        "9:  .word _GLOBAL_OFFSET_TABLE_-(8b+8)",
        "7:",
        code.rstrip("\n"),
        "    pop {r4-r8, pc}",
        "    .size observe, .-observe",
    ]
    if c["sym"] in TLS and c["sym"] not in ("tl_loc", "tg_s"):
        src.append(f"    .type {c['sym']}, %tls_object")
    if tsite:
        src.append("    .text\n" + tsite)
    if dsite:
        src.append("    .data\n" + dsite)
    src.append(SAME_OBJECT_DEFS)
    return "\n".join(src) + "\n", expected


def _prel31(old, value):
    w, = struct.unpack("<I", old)
    return struct.pack("<I", (w & 0x80000000) | (value & 0x7FFFFFFF))


def post_assemble(cell, path):
    """GNU as mangles REL `.reloc` addends (relfix.py): set each field."""
    if cell["fam"] != "field" or cell["rtype"] == "NONE":
        return
    width, _, rk = FIELD[cell["rtype"]]
    enc = _prel31 if rk == "pc31" else None
    sites = [("site", cell["sym"], cell["addend"], width)]
    if rk == "dtp":
        sites.append(("dtp_ref", "tl_loc", 0, width))
    relfix.patch(path, sites, enc)


def _head(name, vis, glob):
    s = ""
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    return s


def data_def(name, vis=None, glob=True):
    return (f"    .data\n    .balign 16\n{_head(name, vis, glob)}    .type {name}, %object\n"
            f"    .size {name}, 32\n{name}:\n    .word {magic(name):#x}\n    .zero 28\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .arm\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, %function\n{name}:\n{const('r0', magic(name))}    bx lr\n"
            f"    .size {name}, .-{name}\n")


def thumb_def(name, vis=None, glob=True):
    return (f"    .text\n    .thumb\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, %function\n    .thumb_func\n{name}:\n{const('r0', magic(name))}"
            f"    bx lr\n    .size {name}, .-{name}\n    .arm\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .arm\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, %gnu_indirect_function\n{name}:\n    adr r0, {name}_impl\n"
            f"    bx lr\n    .size {name}, 8\n{name}_impl:\n{const('r0', magic(name))}"
            "    bx lr\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",%progbits\n    .balign 8\n{_head(name, vis, glob)}"
            f"    .type {name}, %tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .word {magic(name):#x}\n    .word 0\n")


NOTE = '    .section .note.GNU-stack,"",%progbits\n'
SAME_OBJECT_DEFS = "".join([
    tls_def("tl_loc", glob=False), tls_def("tg_s"),
    data_def("loc_d", glob=False), data_def("gs_d"), data_def("hs_d", "hidden"),
    data_def("ps_d", "protected"),
    func_def("loc_f", glob=False), func_def("gs_f"), func_def("ps_f", "protected"),
    thumb_def("tf_l", glob=False), thumb_def("tf_s"),
    ifunc_def("if_l", glob=False), ifunc_def("if_s"), ifunc_def("if_h", "hidden"),
    "    .weak wu\n", NOTE,
])
OTHER_OBJECT = HEAD + "".join([
    data_def("go_d"), data_def("ho_d", "hidden"), data_def("po_d", "protected"),
    func_def("go_f"), func_def("ho_f", "hidden"), func_def("po_f", "protected"),
    thumb_def("tf_o"), ifunc_def("if_o"), tls_def("tg_o"), tls_def("th_o", "hidden"),
    f"    .globl abs_sym\n    abs_sym = {ABS_VALUE:#x}\n", NOTE,
])
LIBDEF = HEAD + "".join([
    data_def("dso_d"), data_def("dso_pd", "protected"), func_def("dso_f"),
    func_def("dso_pf", "protected"), thumb_def("dso_tf"), ifunc_def("dso_if"), tls_def("dso_tls"),
    NOTE,
])

DYN_TYPES = {0: "NONE", 13: "TLSDESC", 17: "DTPMOD", 18: "DTPOFF", 19: "TPOFF", 20: "COPY",
             21: "GLOB_DAT", 22: "JUMP_SLOT", 23: "RELATIVE", 160: "IRELATIVE"}
