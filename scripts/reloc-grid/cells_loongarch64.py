"""loongarch64 grid: data words and instruction forms x targets x outputs.

Same model as cells_riscv64.py; observe() returns its value in $a0 and keeps
the site in $s0 and a TLS module base in $s1. GNU as 2.44 relaxes by
default: the assembler macros (`la.pcrel`, `la.got`, `la.tls.*`, `call36`)
and the TLS LE operators carry R_LARCH_RELAX, and every relaxable form
repeats as `<form>_norelax` under `.option norelax`. Forms: absolute,
PC-relative and GOT address materialization (normal, large/64-bit and
`pcaddi` ones), CALL36, B26, B21, B16, and the TLS LE, IE (PC-relative,
large and absolute), GD, LD and descriptor sequences, including the
`pcaddi` (`*_PCREL20_S2`) forms.
"""

import zlib

ARCH = "loongarch64"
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


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    ld.d $a0, $a0, 0\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    jirl $ra, $a0, 0\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub.d $a0, $a0, $s0\n", 0
    raise ValueError(sym)


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


NOREL = "    .option push\n    .option norelax\n"
POP = "    .option pop\n"


def pcaddr(reg, label):
    return f"{NOREL}    la.pcrel {reg}, {label}\n{POP}"


# ---------------------------------------------------------------- data words
FIELD = {
    "64": (8, False, "abs"),
    "32": (4, False, "abs"),
    "64_PCREL": (8, False, "pc"),
    "32_PCREL": (4, True, "pc"),
    "ADD64+SUB64": (8, False, "pc"),
    "ADD32+SUB32": (4, True, "pc"),
    "ADD16+SUB16": (2, True, "pc"),
    "ADD8+SUB8": (1, True, "pc"),
    "ADD6+SUB6": (1, False, "six"),
    "ADD_ULEB128+SUB_ULEB128": (4, False, "uleb"),
    "TLS_DTPREL32": (4, True, "dtp"),
    "TLS_DTPREL64": (8, False, "dtp"),
    "NONE": (8, False, "none"),
}
LOAD = {(8, False): "ld.d $a0, $s0, 0", (4, False): "ld.wu $a0, $s0, 0",
        (4, True): "ld.w $a0, $s0, 0", (2, True): "ld.h $a0, $s0, 0",
        (1, True): "ld.b $a0, $s0, 0", (1, False): "ld.bu $a0, $s0, 0"}
DIRECTIVE = {8: ".dword", 4: ".word", 2: ".half", 1: ".byte"}


def field_targets(t):
    rk = FIELD[t][2]
    if t == "NONE":
        return ["gs_d"]
    if rk == "dtp":
        return TLS
    if t in ("ADD16+SUB16", "ADD8+SUB8", "ADD6+SUB6"):
        return ["site"]
    if rk == "uleb":
        return ["site", "loc_d", "loc_f", "go_f", "abs_sym"]
    if t == "32":
        return ["abs_sym", "wu"]  # images sit above 4 GiB (0x120000000)
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE":
        return [0]
    bits = width * 8
    if rk == "six":
        return [0, 8, 63, 64]
    if rk == "uleb":
        return [0, 8] if sym != "site" else [0, 8, (1 << 28) - 1, 1 << 28]
    adds = [0, 8, -8]
    exact = bits == 64 or (rk == "abs" and sym == "abs_sym") or (rk == "pc" and sym == "site")
    if exact and bits == 64:
        adds += [(1 << 63) - 1, -(1 << 63)]
    elif exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    if rk == "abs" and sym == "abs_sym" and bits < 64:
        hi, lo = (1 << bits) - 1, -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk == "pc" and sym == "site" and bits < 64:
        adds += [1 << (bits - 1), -(1 << (bits - 1)) - 1]
    return list(dict.fromkeys(adds))


def relocs(t, sym, a, label):
    names = t.split("+")
    e = expr(sym, a)
    if len(names) == 1:
        return f"    .reloc {label}, R_LARCH_{names[0]}, {e}\n"
    return (f"    .reloc {label}, R_LARCH_{names[0]}, {e}\n"
            f"    .reloc {label}, R_LARCH_{names[1]}, {label}\n")


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    if rk == "dtp":
        # Module base = &tl_loc - DTPREL(tl_loc) (see cells_x86_64.py); &tl_loc
        # through initial-exec, which every output supports.
        pre = (NOREL + "    la.tls.ie $s1, tl_loc\n" + POP + "    add.d $s1, $s1, $tp\n"
               + pcaddr("$s0", "dtp_ref") + f"    {LOAD[(width, signed)]}\n"
               "    sub.d $s1, $s1, $a0\n")
    body = [pcaddr("$s0", "site").rstrip("\n")]
    expected, fin = None, ""
    if rk == "uleb":
        body += ["    li.d $a0, 0", "    li.d $t1, 0", "    move $t2, $s0",
                 "1:  ld.bu $t0, $t2, 0", "    andi $t3, $t0, 0x7f", "    sll.d $t3, $t3, $t1",
                 "    or $a0, $a0, $t3", "    addi.d $t1, $t1, 7", "    addi.d $t2, $t2, 1",
                 "    andi $t0, $t0, 0x80", "    bnez $t0, 1b"]
    else:
        body.append("    " + LOAD[(width, signed)])
    if rk == "six":
        body.append("    andi $a0, $a0, 0x3f")
    if rk not in ("none", "six"):
        body.append(f"    li.d $a2, {a & MASK64:#x}")
        body.append("    sub.d $a0, $a0, $a2")
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk in ("pc", "uleb"):
        body.append("    add.d $a0, $a0, $s0")
        fin, expected = finisher(sym)
        if rk == "uleb" and sym == "abs_sym":
            fin, expected = "", None  # wraps: layout-dependent
    elif rk == "six":
        expected = a & 0x3F  # ADD6 of P + A, then SUB6 of P, on a zero field
    elif rk == "dtp":
        body.append("    add.d $a0, $a0, $s1")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        expected = 0x1122334455667788
    if rk == "uleb":
        fill = ".byte 0x80, 0x80, 0x80, 0x00"
    elif rk == "six":
        fill = ".byte 0"
    else:
        fill = f"{DIRECTIVE[width]} {'0x1122334455667788' if rk == 'none' else '0'}"
    target = "site" if sym == "site" else sym
    # Padded with .zero, not .balign: in relaxed text an alignment is an
    # R_LARCH_ALIGN the linker must honour in whole instructions.
    nbytes = 4 if rk == "uleb" else width
    pad = f"    .zero {8 - nbytes}\n" if nbytes < 8 else ""
    site = (f"{NOREL}    .balign 8\nsite:\n{relocs(t, target, a, 'site')}    {fill}\n{pad}")
    if rk == "dtp":
        site += f"dtp_ref:\n{relocs(t, 'tl_loc', 0, 'dtp_ref')}    {fill}\n{pad}"
    site += POP
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
NEAR_T = DATA_S + FUNC_S
CALL_T = FUNC_S + ["wu"]
NEAR_F = ["loc_f", "gs_f", "go_f"]
TPADD = "    add.d $a0, $a0, $tp\n"
TLSCALL = "    bl __tls_get_addr\n"

# name -> (label, targets, template, how, relaxable)
#   relaxable forms also appear as <name>_norelax under `.option norelax`
INSN = {
    "pcala": ("PCALA_HI20+LO12", ADDR_T + ["site"], "    la.pcrel $a0, {E}\n", "fin", True),
    "pcala_large": ("PCALA_HI20+LO12+PCALA64_LO20+HI12", ADDR_T + ["site"],
                    "    la.pcrel $a0, $t1, {E}\n", "fin", False),
    "got": ("GOT_PC_HI20+LO12", ADDR_T, "    la.got $a0, {S}\n", "fin", True),
    "got_large": ("GOT_PC_HI20+LO12+GOT64_PC_LO20+HI12", ADDR_T, "    la.got $a0, $t1, {S}\n",
                  "fin", False),
    "abs": ("ABS_HI20+LO12+ABS64_LO20+HI12", ADDR_T, "    la.abs $a0, {E}\n", "fin", False),
    "got_abs": ("GOT_HI20+LO12+GOT64_LO20+HI12", ADDR_T,
                "    lu12i.w $a0, %got_hi20({S})\n    ori $a0, $a0, %got_lo12({S})\n"
                "    lu32i.d $a0, %got64_lo20({S})\n    lu52i.d $a0, $a0, %got64_hi12({S})\n"
                "    ld.d $a0, $a0, 0\n", "fin", False),
    "pcaddi": ("PCREL20_S2", NEAR_T + ["site"], "    pcaddi $a0, %pcrel_20({E})\n", "fin", False),
    "call36": ("CALL36", CALL_T, "    call36 {S}\n", "call", True),
    "bl": ("B26", CALL_T, "    bl {S}\n", "call", False),
    "b26": ("B26(tail)", CALL_T, "    bl 81f\n    b 82f\n81: b {S}\n82:\n", "call", False),
    "beqz": ("B21", NEAR_F, "    bl 81f\n    b 82f\n81: beqz $zero, {S}\n82:\n", "call", False),
    "beq": ("B16", NEAR_F, "    bl 81f\n    b 82f\n81: beq $zero, $zero, {S}\n82:\n", "call",
            False),
    "align": ("ALIGN", ["loc_d", "gs_f"],
              "    la.pcrel $a0, {E}\n    .p2align 4\n    nop\n    .p2align 5\n", "fin", True),
    # ---- TLS
    "le_r": ("TLS_LE_HI20_R+ADD_R+LO12_R", TLS,
             "    lu12i.w $a0, %le_hi20_r({S})\n    add.d $a0, $a0, $tp, %le_add_r({S})\n"
             "    addi.d $a0, $a0, %le_lo12_r({S})\n", "fin", True),
    "le": ("TLS_LE_HI20+LO12", TLS,
           "    lu12i.w $a0, %le_hi20({S})\n    ori $a0, $a0, %le_lo12({S})\n" + TPADD, "fin",
           True),
    "le64": ("TLS_LE_HI20+LO12+LE64_LO20+HI12", TLS,
             "    lu12i.w $a0, %le_hi20({S})\n    ori $a0, $a0, %le_lo12({S})\n"
             "    lu32i.d $a0, %le64_lo20({S})\n    lu52i.d $a0, $a0, %le64_hi12({S})\n" + TPADD,
             "fin", False),
    "ie": ("TLS_IE_PC_HI20+LO12", TLS, "    la.tls.ie $a0, {S}\n" + TPADD, "fin", True),
    "ie_large": ("TLS_IE_PC_HI20+LO12+IE64_PC_LO20+HI12", TLS,
                 "    la.tls.ie $a0, $t1, {S}\n" + TPADD, "fin", False),
    "ie_abs": ("TLS_IE_HI20+LO12+IE64_LO20+HI12", TLS,
               "    lu12i.w $a0, %ie_hi20({S})\n    ori $a0, $a0, %ie_lo12({S})\n"
               "    lu32i.d $a0, %ie64_lo20({S})\n    lu52i.d $a0, $a0, %ie64_hi12({S})\n"
               "    ld.d $a0, $a0, 0\n" + TPADD, "fin", False),
    "gd": ("TLS_GD_PC_HI20+GOT_PC_LO12", TLS, "    la.tls.gd $a0, {S}\n" + TLSCALL, "fin", True),
    "gd_large": ("TLS_GD_PC_HI20+GOT_PC_LO12+GOT64_PC_LO20+HI12", TLS,
                 "    la.tls.gd $a0, $t1, {S}\n" + TLSCALL, "fin", False),
    "gd_pcrel20": ("TLS_GD_PCREL20_S2", TLS, "    pcaddi $a0, %gd_pcrel_20({S})\n" + TLSCALL,
                   "fin", False),
    "ld": ("TLS_LD_PC_HI20+GOT_PC_LO12", TLS_LOCAL, "    la.tls.ld $a0, {S}\n" + TLSCALL, "fin",
           True),
    "ld_pcrel20": ("TLS_LD_PCREL20_S2", TLS_LOCAL,
                   "    pcaddi $a0, %ld_pcrel_20({S})\n" + TLSCALL, "fin", False),
    "desc": ("TLS_DESC_PC_HI20+LO12+LD+CALL", TLS, "    la.tls.desc $a0, {S}\n" + TPADD, "fin",
             True),
    "desc_large": ("TLS_DESC_PC_HI20+LO12+DESC64_PC_LO20+HI12+LD+CALL", TLS,
                   "    la.tls.desc $a0, $t1, {S}\n" + TPADD, "fin", False),
    "desc_pcrel20": ("TLS_DESC_PCREL20_S2+LD+CALL", TLS,
                     "    pcaddi $a0, %desc_pcrel_20({S})\n    ld.d $ra, $a0, %desc_ld({S})\n"
                     "    jirl $ra, $ra, %desc_call({S})\n" + TPADD, "fin", False),
}
for _n, _v in list(INSN.items()):
    if _v[4]:
        INSN[_n + "_norelax"] = (_v[0], _v[1], NOREL + _v[2] + POP, _v[3], False)

# LLD 23 lacks the large-model IE64_PC (87) and DESC64_PC (111) halves; GNU
# ld 2.44 fails an internal assertion on the pcaddi TLS forms
# (*_PCREL20_S2). Each is judged against the other linker alone.
GNU_ONLY = {"ie_large", "desc_large"}
LLD_ONLY = {"gd_pcrel20", "ld_pcrel20", "desc_pcrel20"}
NO_ORACLE = set()


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    e = "site0" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = pcaddr("$s0", "site0") + "site0:\n" + code
    if a and how == "fin":
        code += f"    li.d $a2, {a}\n    sub.d $a0, $a0, $a2\n"
    fin, expected = finisher(sym)
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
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
    for name, (rtype, targets, tmpl, how, _) in INSN.items():
        for sym in targets:
            adds = [0, 8] if "{E}" in tmpl and how == "fin" and sym not in ("wu", "site") \
                else [0]
            for a in adds:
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
    form = c.get("form", c["rtype"]).replace("+", "_")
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
        "    .type observe, @function",
        "    .balign 4",
        "observe:",
        "    addi.d $sp, $sp, -32",
        "    st.d $ra, $sp, 24",
        "    st.d $s0, $sp, 16",
        "    st.d $s1, $sp, 8",
        code.rstrip("\n"),
        "    ld.d $s1, $sp, 8",
        "    ld.d $s0, $sp, 16",
        "    ld.d $ra, $sp, 24",
        "    addi.d $sp, $sp, 32",
        "    ret",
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
            f"    .size {name}, 32\n{name}:\n    .dword {magic(name):#x}\n    .zero 24\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}    .type {name}, @function\n"
            f"{name}:\n    li.d $a0, {magic(name):#x}\n    ret\n    .size {name}, 20\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, @gnu_indirect_function\n{name}:\n{NOREL}"
            f"    la.pcrel $a0, {name}_impl\n{POP}    ret\n    .size {name}, 12\n{name}_impl:\n"
            f"    li.d $a0, {magic(name):#x}\n    ret\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 8\n{_head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .dword {magic(name):#x}\n")


NOTE = '    .section .note.GNU-stack,"",@progbits\n'
SAME_OBJECT_DEFS = "".join([
    func_def("loc_f", glob=False), func_def("gs_f"), func_def("ps_f", "protected"),
    tls_def("tl_loc", glob=False), tls_def("tg_s"),
    data_def("loc_d", glob=False), data_def("gs_d"), data_def("hs_d", "hidden"),
    data_def("ps_d", "protected"),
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

DYN_TYPES = {0: "NONE", 3: "RELATIVE", 4: "COPY", 5: "JUMP_SLOT", 6: "DTPMOD", 7: "DTPMOD",
             8: "DTPOFF", 9: "DTPOFF", 10: "TPOFF", 11: "TPOFF", 12: "IRELATIVE",
             13: "TLSDESC", 14: "TLSDESC"}
