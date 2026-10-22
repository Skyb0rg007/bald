"""riscv64 grid: data-word fields and instruction forms x targets x outputs.

Same model as cells_x86_64.py; observe() returns its value in a0. Code is
assembled with relaxation on (GNU as's default, so R_RISCV_RELAX and
R_RISCV_ALIGN appear), and the `_norelax` forms repeat the relaxable
sequences under `.option norelax`. Cells naming relocations GNU as 2.42
cannot write (PLT32, GOT32_PCREL, TLSDESC) are assembled with llvm-mc.
"""

import zlib

ARCH = "riscv64"
ABS_VALUE = 0x1234
MASK64 = (1 << 64) - 1


def magic(name):
    return (0x5A00000000000000 | (zlib.crc32(name.encode()) << 16) | 0xBEEF) & MASK64


IFUNC = ["if_l", "if_s", "if_h", "if_o", "dso_if"]
DATA = ["loc_d", "gs_d", "hs_d", "ps_d", "go_d", "ho_d", "po_d", "dso_d", "dso_pd"]
FUNC = ["loc_f", "gs_f", "ps_f", "go_f", "ho_f", "po_f", "dso_f", "dso_pf"] + IFUNC
MISC = ["wu", "abs_sym", "site"]
TLS = ["tl_loc", "tg_s", "tg_o", "th_o", "dso_tls"]
DATA_S = ["loc_d", "gs_d", "hs_d", "go_d", "po_d", "dso_d", "dso_pd"]
FUNC_S = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "if_l", "if_s", "if_o", "dso_if"]
WRITABLE = ["loc_d", "gs_d", "go_d", "dso_d"]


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
        return "    ld a0, 0(a0)\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    jalr a0\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub a0, a0, s1\n", 0
    raise ValueError(sym)


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


# ---------------------------------------------------------------- data words
# type -> (width, signed load, kind). "diff" types are ADD/SUB pairs against
# the field's own label: S + A - P.
FIELD = {
    "64": (8, False, "abs"),
    "32": (4, False, "abs"),
    "32_PCREL": (4, True, "pc"),
    "PLT32": (4, True, "pc"),
    "GOT32_PCREL": (4, True, "gotpcrel"),
    "ADD64+SUB64": (8, False, "pc"),
    "ADD32+SUB32": (4, True, "pc"),
    "ADD16+SUB16": (2, True, "pc"),
    "ADD8+SUB8": (1, True, "pc"),
    "SET6+SUB6": (1, False, "six"),
    "SET8": (1, False, "narrow"),
    "SET16": (2, False, "narrow"),
    "SET32": (4, False, "narrow"),
    "SET_ULEB128+SUB_ULEB128": (4, False, "uleb"),
    "TLS_DTPREL32": (4, True, "dtp"),
    "TLS_DTPREL64": (8, False, "dtp"),
    "NONE": (8, False, "none"),
}
LOAD = {
    (8, False): "ld a0, 0(s1)",
    (4, False): "lwu a0, 0(s1)",
    (4, True): "lw a0, 0(s1)",
    (2, False): "lhu a0, 0(s1)",
    (2, True): "lh a0, 0(s1)",
    (1, False): "lbu a0, 0(s1)",
    (1, True): "lb a0, 0(s1)",
}
DIRECTIVE = {8: ".dword", 4: ".word", 2: ".half", 1: ".byte"}


def field_targets(t):
    rk = FIELD[t][2]
    if t == "NONE":
        return ["gs_d"]
    if rk == "dtp":
        return TLS
    if t in ("ADD16+SUB16", "ADD8+SUB8", "SET6+SUB6"):
        return ["site"]
    if rk == "narrow":
        return ["abs_sym", "wu"]  # SET of an address truncates: layout-dependent
    if rk == "uleb":
        return ["site", "loc_d", "loc_f", "go_f", "abs_sym"]
    if t == "PLT32":
        return FUNC_S + ["wu", "abs_sym", "site"]
    if t == "GOT32_PCREL":
        return DATA_S + FUNC_S + ["wu", "abs_sym"]
    return DATA_S + FUNC_S + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE":
        return [0]
    bits = width * 8
    adds = [0, 8, -8]
    if rk == "six":
        return [0, 8, 63, 64]
    if rk == "uleb":
        return [0, 8] if sym != "site" else [0, 8, (1 << 28) - 1, 1 << 28]
    exact = bits == 64 or (rk in ("abs", "narrow") and sym == "abs_sym") or \
        (rk == "pc" and sym == "site")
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
        return f"    .reloc {label}, R_RISCV_{names[0]}, {e}\n"
    return (f"    .reloc {label}, R_RISCV_{names[0]}, {e}\n"
            f"    .reloc {label}, R_RISCV_{names[1]}, {label}\n")


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    target = "site" if sym == "site" else sym
    pre = ""
    if rk == "dtp":
        # Module base = &tl_loc - DTPREL(tl_loc); the reference word shares the
        # field's section and type. &tl_loc comes from initial-exec, which
        # every output (static ones too) supports.
        pre = ("    la.tls.ie a0, tl_loc\n    add s2, a0, tp\n    lla s1, dtp_ref\n"
               f"    {LOAD[(width, signed)]}\n    sub s2, s2, a0\n")
    body = ["    lla s1, site"]
    expected, fin = None, ""
    if rk == "uleb":
        # decode the (padded) ULEB128 at s1
        body += ["    li a0, 0", "    li t1, 0", "    mv t2, s1",
                 "1:  lbu t0, 0(t2)", "    andi t3, t0, 0x7f", "    sll t3, t3, t1",
                 "    or a0, a0, t3", "    addi t1, t1, 7", "    addi t2, t2, 1",
                 "    andi t0, t0, 0x80", "    bnez t0, 1b"]
    else:
        body.append("    " + LOAD[(width, signed)])
    if rk == "six":
        body.append("    andi a0, a0, 0x3f")
    if rk not in ("none", "six"):
        body.append(f"    li a2, {a & MASK64:#x}")
        body.append("    sub a0, a0, a2")
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append(f"    li a2, {(1 << (width * 8)) - 1:#x}")
        body.append("    and a0, a0, a2")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & ((1 << (width * 8)) - 1)
    elif rk in ("pc", "uleb"):
        body.append("    add a0, a0, s1")
        fin, expected = finisher(sym)
        if rk == "uleb" and sym == "abs_sym":
            fin, expected = "", None  # wraps: layout-dependent
    elif rk == "six":
        expected = a & 0x3F  # SET6 of P + A, then SUB6 of P
    elif rk == "gotpcrel":
        body.append("    add a0, a0, s1")
        body.append("    ld a0, 0(a0)")
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add a0, a0, s2")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        expected = 0x1122334455667788
    if rk == "uleb":
        fill = ".byte 0x80, 0x80, 0x80, 0x00"
    elif rk == "six":
        fill = ".byte 0x3f"
    else:
        fill = f"{DIRECTIVE[width]} {'0x1122334455667788' if rk == 'none' else '0'}"
    if rk == "six":
        rel = (f"    .reloc site, R_RISCV_SET6, {expr(target, a)}\n"
               "    .reloc site, R_RISCV_SUB6, site\n")
    else:
        rel = relocs(t, target, a, "site")
    site = f"    .balign 8\nsite:\n{rel}    {fill}\n    .balign 8\n"
    if rk == "dtp":
        site += f"dtp_ref:\n{relocs(t, 'tl_loc', 0, 'dtp_ref')}    {fill}\n    .balign 8\n"
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
NOREL = ".option push\n    .option norelax\n"
POP = ".option pop\n"
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
CALL_T = FUNC_S + ["wu"]
READBACK = "    lla a1, {S}\n    ld a0, 0(a1)\n"  # after storing 0x77 through the form

INSN = {
    "hi_lo": ("HI20+LO12_I", ADDR_T, "    lui a0, %hi({E})\n    addi a0, a0, %lo({E})\n", "fin"),
    "hi_lo_norelax": ("HI20+LO12_I", ADDR_T,
                      NOREL + "    lui a0, %hi({E})\n    addi a0, a0, %lo({E})\n" + POP, "fin"),
    "hi_ld": ("HI20+LO12_I(load)", DATA_S, "    lui a0, %hi({E})\n    ld a0, %lo({E})(a0)\n",
              "loaded"),
    "hi_sd": ("HI20+LO12_S", WRITABLE,
              "    li a2, 0x77\n    lui a1, %hi({E})\n    sd a2, %lo({E})(a1)\n" + READBACK,
              "stored"),
    "pcrel": ("PCREL_HI20+PCREL_LO12_I", ADDR_T + ["site"],
              "1:  auipc a0, %pcrel_hi({E})\n    addi a0, a0, %pcrel_lo(1b)\n", "fin"),
    "pcrel_norelax": ("PCREL_HI20+PCREL_LO12_I", ADDR_T,
                      NOREL + "1:  auipc a0, %pcrel_hi({E})\n    addi a0, a0, %pcrel_lo(1b)\n"
                      + POP, "fin"),
    "pcrel_sd": ("PCREL_HI20+PCREL_LO12_S", WRITABLE,
                 "    li a2, 0x77\n1:  auipc a1, %pcrel_hi({E})\n    sd a2, %pcrel_lo(1b)(a1)\n"
                 + READBACK, "stored"),
    "got": ("GOT_HI20+PCREL_LO12_I", ADDR_T,
            "1:  auipc a0, %got_pcrel_hi({S})\n    ld a0, %pcrel_lo(1b)(a0)\n", "fin"),
    "call": ("CALL_PLT", CALL_T, "    call {S}\n", "call"),
    "call_norelax": ("CALL_PLT", CALL_T, NOREL + "    call {S}\n" + POP, "call"),
    "call_old": ("CALL", CALL_T, "    .reloc ., R_RISCV_CALL, {S}\n    .reloc ., R_RISCV_RELAX, 0\n"
                 "    auipc ra, 0\n    jalr ra, 0(ra)\n", "call"),
    "tail": ("CALL_PLT(tail)", CALL_T, "    lla ra, 2f\n    tail {S}\n2:\n", "call"),
    "jal": ("JAL", ["loc_f", "gs_f", "go_f", "dso_f", "if_s", "wu"], "    jal ra, {S}\n", "call"),
    "branch": ("BRANCH", ["loc_f", "gs_f"], "    lla ra, 2f\n    beq zero, zero, {S}\n2:\n",
               "call"),
    "rvc_branch": ("RVC_BRANCH", ["loc_f"],
                   "    .option push\n    .option rvc\n    lla ra, 2f\n    li s0, 0\n"
                   "    c.beqz s0, {S}\n2:\n    .option pop\n", "call"),
    "rvc_jump": ("RVC_JUMP", ["loc_f", "gs_f"],
                 "    .option push\n    .option rvc\n    lla ra, 2f\n    c.j {S}\n2:\n"
                 "    .option pop\n", "call"),
    "rvc_lui": ("RVC_LUI", ["abs_sym"],
                "    .reloc ., R_RISCV_RVC_LUI, {E}\n    .half 0x6505\n"  # c.lui a0, 1
                "    addi a0, a0, %lo({E})\n", "fin"),
    # ---- TLS
    "le": ("TPREL_HI20+TPREL_ADD+TPREL_LO12_I", TLS,
           "    lui a0, %tprel_hi({S})\n    add a0, a0, tp, %tprel_add({S})\n"
           "    addi a0, a0, %tprel_lo({S})\n", "tls"),
    "le_norelax": ("TPREL_HI20+TPREL_ADD+TPREL_LO12_I", TLS,
                   NOREL + "    lui a0, %tprel_hi({S})\n    add a0, a0, tp, %tprel_add({S})\n"
                   "    addi a0, a0, %tprel_lo({S})\n" + POP, "tls"),
    "le_sd": ("TPREL_LO12_S", ["tl_loc", "tg_s", "tg_o", "th_o"],
              "    li a2, 0x77\n    lui a1, %tprel_hi({S})\n    add a1, a1, tp, %tprel_add({S})\n"
              "    sd a2, %tprel_lo({S})(a1)\n    la.tls.ie a1, {S}\n    add a1, a1, tp\n"
              "    ld a0, 0(a1)\n", "stored"),
    "ie": ("TLS_GOT_HI20+PCREL_LO12_I", TLS, "    la.tls.ie a0, {S}\n    add a0, a0, tp\n", "tls"),
    "gd": ("TLS_GD_HI20+PCREL_LO12_I", TLS,
           "    la.tls.gd a0, {S}\n    call __tls_get_addr@plt\n", "tls"),
    "desc": ("TLSDESC_HI20+LOAD_LO12+ADD_LO12+CALL", TLS,
             "1:  auipc a0, %tlsdesc_hi({S})\n    ld a1, %tlsdesc_load_lo(1b)(a0)\n"
             "    addi a0, a0, %tlsdesc_add_lo(1b)\n    jalr t0, 0(a1), %tlsdesc_call(1b)\n"
             "    add a0, a0, tp\n", "tls"),
    "desc_norelax": ("TLSDESC_HI20+LOAD_LO12+ADD_LO12+CALL", TLS,
                     NOREL + "1:  auipc a0, %tlsdesc_hi({S})\n    ld a1, %tlsdesc_load_lo(1b)(a0)\n"
                     "    addi a0, a0, %tlsdesc_add_lo(1b)\n    jalr t0, 0(a1), %tlsdesc_call(1b)\n"
                     + POP + "    add a0, a0, tp\n", "tls"),
}

# GNU ld 2.44 ("internal error: unsupported relocation") and LLD 23 lack
# R_RISCV_RVC_LUI against a symbol: judged by the expected value.
NO_ORACLE = {"rvc_lui"}
GNU_ONLY = set()
LLVM_MC_RELOCS = ("R_RISCV_PLT32", "R_RISCV_GOT32_PCREL", "%tlsdesc", "R_RISCV_RVC_LUI")


def assembler(src):
    return "llvm-mc" if any(r in src for r in LLVM_MC_RELOCS) else None


def insn_cell(name, sym, a):
    _, _, tmpl, how = INSN[name]
    e = "site" if sym == "site" else sym
    code = tmpl.replace("{E}", expr(e, a)).replace("{S}", sym)
    if sym == "site":
        code = "    lla s1, site\nsite:\n" + code
    fin, expected = finisher(sym)
    if a and how == "fin":
        code += f"    li a2, {a}\n    sub a0, a0, a2\n"
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
    elif how == "loaded":
        fin = ""
        expected = magic(sym)
    elif how == "stored":
        fin, expected = "", 0x77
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
    for name, (rtype, targets, tmpl, how) in INSN.items():
        for sym in targets:
            exprs = "{E}" in tmpl
            adds = [0, 8] if exprs and how == "fin" and sym not in ("wu", "site") else [0]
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
        "    addi sp, sp, -32",
        "    sd ra, 24(sp)",
        "    sd s1, 16(sp)",
        "    sd s2, 8(sp)",
        "    sd s0, 0(sp)",
        code.rstrip("\n"),
        "    ld s0, 0(sp)",
        "    ld s2, 8(sp)",
        "    ld s1, 16(sp)",
        "    ld ra, 24(sp)",
        "    addi sp, sp, 32",
        "    ret",
        "    .size observe, .-observe",
    ]
    if c["sym"] in TLS and c["sym"] not in ("tl_loc", "tg_s"):
        src.append(f"    .type {c['sym']}, @tls_object")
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
    return (f"    .data\n    .balign 16\n{_head(name, vis, glob)}    .type {name}, @object\n"
            f"    .size {name}, 32\n{name}:\n    .dword {magic(name):#x}\n    .zero 24\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}    .type {name}, @function\n"
            f"{name}:\n    li a0, {magic(name):#x}\n    ret\n    .size {name}, .-{name}\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n    .balign 4\n{_head(name, vis, glob)}"
            f"    .type {name}, @gnu_indirect_function\n{name}:\n    lla a0, {name}_impl\n"
            f"    ret\n    .size {name}, .-{name}\n{name}_impl:\n    li a0, {magic(name):#x}\n"
            "    ret\n")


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
             8: "DTPOFF", 9: "DTPOFF", 10: "TPOFF", 11: "TPOFF", 12: "TLSDESC",
             58: "IRELATIVE"}
