"""i386 grid: data words and instruction forms x targets x outputs x addends.

Same model as cells_x86_64.py, for a 32-bit REL target: observe() returns
its value in %eax, and every relocation's addend is the field's initial
contents (GNU as writes a `.reloc` addend there). observe() sets %ebx to
the GOT first (`R_386_GOTPC`), as PIC code must before a PLT call, and
reaches a data site through a call/pop PC-relative `lea`.
"""

import zlib

import relfix

ARCH = "i386"
ABS_VALUE = 0x1234
MASK = (1 << 32) - 1


def magic(name):
    return 0x5A0000EF | (zlib.crc32(name.encode()) & 0xFFFF) << 8


IFUNC = ["if_l", "if_s", "if_h", "if_o", "dso_if"]
DATA = ["loc_d", "gs_d", "hs_d", "ps_d", "go_d", "ho_d", "po_d", "dso_d", "dso_pd"]
FUNC = ["loc_f", "gs_f", "ps_f", "go_f", "ho_f", "po_f", "dso_f", "dso_pf"] + IFUNC
MISC = ["wu", "abs_sym", "site"]
TLS = ["tl_loc", "tg_s", "tg_o", "th_o", "dso_tls"]
TLS_LOCAL = ["tl_loc", "tg_s", "tg_o", "th_o"]
DATA_S = ["loc_d", "gs_d", "hs_d", "go_d", "po_d", "dso_d", "dso_pd"]
FUNC_S = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "if_l", "if_s", "if_o", "dso_if"]
NARROW_T = ["abs_sym", "wu", "site", "loc_d", "go_d", "dso_d"]
SIZES = {"data": 32, "func": 6, "tls": 8, "ifunc": 12}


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
        return "    mov (%eax), %eax\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    call *%eax\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub %esi, %eax\n", 0
    raise ValueError(sym)


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


# ---------------------------------------------------------------- data words
# type -> (width, signed load, reconstruct kind)
FIELD = {
    "32": (4, False, "abs"),
    "PC32": (4, False, "pc"),
    "16": (2, False, "narrow"),
    "8": (1, False, "narrow"),
    "PC16": (2, True, "pc"),
    "PC8": (1, True, "pc"),
    "PLT32": (4, False, "pc"),
    "GOTOFF": (4, False, "gotoff"),
    "GOT32": (4, False, "got"),
    "GOTPC": (4, False, "gotpc"),
    "SIZE32": (4, False, "size"),
    "TLS_LE": (4, False, "tp"),
    "TLS_LE_32": (4, False, "tpneg"),
    "TLS_LDO_32": (4, False, "dtp"),
    "NONE": (4, False, "none"),
}
LOAD = {
    (4, False): "mov (%esi), %eax",
    (2, False): "movzwl (%esi), %eax",
    (2, True): "movswl (%esi), %eax",
    (1, False): "movzbl (%esi), %eax",
    (1, True): "movsbl (%esi), %eax",
}
DIRECTIVE = {4: ".long", 2: ".word", 1: ".byte"}


def field_targets(t):
    rk = FIELD[t][2]
    if t in ("16", "8", "PC16", "PC8"):
        return NARROW_T
    if rk in ("tp", "tpneg", "dtp"):
        return TLS
    if rk == "gotpc":
        return ["_GLOBAL_OFFSET_TABLE_"]
    if t == "NONE":
        return ["gs_d"]
    if t == "PLT32":
        return FUNC + MISC
    if rk in ("got", "gotoff", "size"):
        return DATA_S + FUNC_S + MISC
    return DATA + FUNC + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE":
        return [0]
    adds = [0, 8, -8]
    bits = width * 8
    # Extremes and exact boundaries only where S + A (or S + A - P) does not
    # depend on layout, as on x86-64.
    exact = (rk == "size" or (rk in ("abs", "narrow") and sym == "abs_sym")
             or (rk == "pc" and sym == "site"))
    if exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    if rk in ("abs", "narrow") and sym == "abs_sym" and bits < 32:
        hi, lo = (1 << bits) - 1, -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk == "pc" and sym == "site" and bits < 32:
        adds += [1 << (bits - 1), -(1 << (bits - 1)) - 1]
    # A REL field holds its own addend: drop those it cannot represent.
    adds = [a for a in adds if -(1 << (bits - 1)) <= a < (1 << (bits - (rk == "pc")))]
    return list(dict.fromkeys(adds))


SITE_ADDR = "    call 8f\n8:  pop %esi\n    lea site-8b(%esi), %esi\n"


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    pre = ""
    if rk == "dtp":
        # Module base = &tl_loc - DTPOFF(tl_loc), with the reference word in
        # the same section and of the same type as the field (see x86-64).
        pre = ("    leal tl_loc@tlsgd(,%ebx,1), %eax\n    call ___tls_get_addr@PLT\n"
               "    mov %eax, %edi\n    call 8f\n8:  pop %esi\n    lea dtp_ref-8b(%esi), %esi\n"
               "    mov (%esi), %eax\n    sub %eax, %edi\n")
    body = [SITE_ADDR.rstrip("\n"), "    " + LOAD[(width, signed)]]
    body.append(f"    sub ${a & MASK:#x}, %eax")
    expected, fin = None, ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        body.append("    movzwl %ax, %eax" if width == 2 else "    movzbl %al, %eax")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & ((1 << (width * 8)) - 1)
    elif rk == "pc":
        body.append("    add %esi, %eax")
        fin, expected = finisher(sym)
    elif rk == "size":
        expected = SIZES.get(kind_of(sym), 0)
    elif rk == "got":
        body += ["    add %ebx, %eax", "    mov (%eax), %eax"]
        fin, expected = finisher(sym)
    elif rk == "gotoff":
        body.append("    add %ebx, %eax")
        fin, expected = finisher(sym)
    elif rk == "gotpc":
        body += ["    add %esi, %eax", "    sub %ebx, %eax"]
        expected = 0
    elif rk == "tp":
        body.append("    add %gs:0, %eax")
        fin, expected = finisher(sym)
    elif rk == "tpneg":
        body += ["    neg %eax", "    add %gs:0, %eax"]
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add %edi, %eax")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None
    elif rk == "none":
        body = [SITE_ADDR.rstrip("\n"), "    mov (%esi), %eax"]
        expected = 0x11223344
    fill = "0x11223344" if rk == "none" else "0"
    site = (f"    .balign 4\nsite:\n    .reloc site, R_386_{t}, {expr(sym, a)}\n"
            f"    {DIRECTIVE[width]} {fill}\n    .balign 4\n")
    if rk == "dtp":
        site += (f"dtp_ref:\n    .reloc dtp_ref, R_386_{t}, tl_loc\n"
                 f"    {DIRECTIVE[width]} 0\n    .balign 4\n")
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
ADDR_T = DATA_S + FUNC_S + ["wu", "abs_sym"]
TP = "    movl %gs:0, %eax\n"
# name -> (reloc label, targets, template ({S} symbol, {E} symbol+addend), how, addends)
#   how: fin (eax = address, then finisher), call (eax = what the call
#   returned), loaded (eax = the target's first word)
INSN = {
    "call_plt": ("PLT32", FUNC + ["wu"], "    call {S}@PLT\n", "call", [0]),
    "call_pc32": ("PC32(call)", FUNC + ["wu"], "    call {S}\n", "call", [0]),
    "call_got": ("GOT32X(call)", FUNC, "    call *{S}@GOT(%ebx)\n", "call", [0]),
    "jmp_got": ("GOT32X(jmp)", FUNC,
                "    call 1f\n    jmp 2f\n1:  jmp *{S}@GOT(%ebx)\n2:\n", "call", [0]),
    "mov_got": ("GOT32X", DATA + FUNC + ["wu", "abs_sym"], "    movl {S}@GOT(%ebx), %eax\n",
                "fin", [0]),
    "mov_got_nobase": ("GOT32X(nobase)", DATA_S + ["wu", "abs_sym"], "    movl {S}@GOT, %eax\n",
                       "fin", [0]),
    "add_got": ("GOT32X(add)", DATA_S + FUNC_S + ["wu", "abs_sym"],
                "    xor %ecx, %ecx\n    addl {S}@GOT(%ebx), %ecx\n    mov %ecx, %eax\n", "fin",
                [0]),
    "mov_got32": ("GOT32", DATA_S + FUNC_S + ["wu", "abs_sym"],
                  "    .byte 0x8b, 0x83\ngsite:\n    .reloc gsite, R_386_GOT32, {S}\n    .long 0\n",
                  "fin", [0]),
    "lea_gotoff": ("GOTOFF(lea)", ADDR_T, "    leal {E}@GOTOFF(%ebx), %eax\n", "fin", [0, 8]),
    "mov_abs": ("32(mov)", ADDR_T, "    movl ${E}, %eax\n", "fin", [0, 8]),
    # ---- TLS
    "le_ntpoff": ("TLS_LE", TLS, TP + "    leal {S}@ntpoff(%eax), %eax\n", "fin", [0]),
    "le_ntpoff_gs": ("TLS_LE(gs)", TLS, "    movl %gs:{S}@ntpoff, %eax\n", "loaded", [0]),
    "le_tpoff": ("TLS_LE_32", TLS, TP + "    subl ${S}@tpoff, %eax\n", "fin", [0]),
    "ie_abs": ("TLS_IE", TLS, TP + "    addl {S}@indntpoff, %eax\n", "fin", [0]),
    "ie_abs_mov": ("TLS_IE(mov)", TLS,
                   "    movl {S}@indntpoff, %ecx\n" + TP + "    addl %ecx, %eax\n", "fin", [0]),
    "ie_gotntpoff": ("TLS_GOTIE", TLS, TP + "    addl {S}@gotntpoff(%ebx), %eax\n", "fin", [0]),
    "ie_gotntpoff_mov": ("TLS_GOTIE(mov)", TLS,
                         "    movl {S}@gotntpoff(%ebx), %ecx\n" + TP + "    addl %ecx, %eax\n",
                         "fin", [0]),
    "ie_gottpoff": ("TLS_IE_32", TLS, TP + "    subl {S}@gottpoff(%ebx), %eax\n", "fin", [0]),
    "gd": ("TLS_GD", TLS, "    leal {S}@tlsgd(,%ebx,1), %eax\n    call ___tls_get_addr@PLT\n",
           "fin", [0]),
    "gd_noplt": ("TLS_GD(noplt)", TLS,
                 "    leal {S}@tlsgd(%ebx), %eax\n    call *___tls_get_addr@GOT(%ebx)\n", "fin",
                 [0]),
    "ld": ("TLS_LDM+LDO_32", TLS_LOCAL,
           "    leal {S}@tlsldm(%ebx), %eax\n    call ___tls_get_addr@PLT\n"
           "    leal {S}@dtpoff(%eax), %eax\n", "fin", [0]),
    "ld_noplt": ("TLS_LDM(noplt)+LDO_32", TLS_LOCAL,
                 "    leal {S}@tlsldm(%ebx), %eax\n    call *___tls_get_addr@GOT(%ebx)\n"
                 "    leal {S}@dtpoff(%eax), %eax\n", "fin", [0]),
    "desc": ("TLS_GOTDESC+DESC_CALL", TLS,
             "    leal {S}@tlsdesc(%ebx), %eax\n    call *{S}@tlscall(%eax)\n"
             "    addl %gs:0, %eax\n", "fin", [0]),
}

def post_assemble(cell, path):
    """GNU as mangles REL `.reloc` addends (relfix.py): set each field."""
    sites = []
    if cell["fam"] == "field" and cell["rtype"] != "NONE":
        width = FIELD[cell["rtype"]][0]
        sites.append(("site", cell["sym"], cell["addend"], width))
        if FIELD[cell["rtype"]][2] == "dtp":
            sites.append(("dtp_ref", "tl_loc", 0, width))
    elif cell.get("form") == "mov_got32":
        sites.append(("gsite", cell["sym"], 0, 4))
    if sites:
        relfix.patch(path, sites)


# LLD 23 has no R_386_SIZE32 ("cannot read addend for relocation Unknown
# (38)"; docs/compatibility.md, 32-bit x86) and no R_386_TLS_IE_32
# (`@gottpoff`, "unknown relocation (33)"): judged against GNU ld alone.
GNU_ONLY = {"SIZE32", "ie_gottpoff"}
LLD_ONLY = set()
NO_ORACLE = set()


def insn_cell(name, sym, a):
    _, _, tmpl, how, _ = INSN[name]
    code = tmpl.replace("{E}", expr(sym, a)).replace("{S}", sym)
    if a:
        code += f"    sub ${a & MASK:#x}, %eax\n"
    fin, expected = finisher(sym)
    if how == "call":
        fin = ""
        if sym == "wu":
            expected = None
    elif how == "loaded":
        fin = ""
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
        "observe:",
        "    push %ebp",
        "    push %ebx",
        "    push %esi",
        "    push %edi",
        "    call 9f",
        "9:  pop %ebx",
        "    addl $_GLOBAL_OFFSET_TABLE_+(.-9b), %ebx",
        code.rstrip("\n"),
        "    pop %edi",
        "    pop %esi",
        "    pop %ebx",
        "    pop %ebp",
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
            f"    .size {name}, 32\n{name}:\n    .long {magic(name):#x}\n    .zero 28\n")


def func_def(name, vis=None, glob=True):
    return (f"    .text\n{_head(name, vis, glob)}    .type {name}, @function\n"
            f"{name}:\n    movl ${magic(name):#x}, %eax\n    ret\n    .size {name}, .-{name}\n")


def ifunc_def(name, vis=None, glob=True):
    return (f"    .text\n{_head(name, vis, glob)}    .type {name}, @gnu_indirect_function\n"
            f"{name}:\n    call 7f\n7:  pop %eax\n    lea {name}_impl-7b(%eax), %eax\n    ret\n"
            f"    .size {name}, 12\n{name}_impl:\n    movl ${magic(name):#x}, %eax\n    ret\n")


def tls_def(name, vis=None, glob=True):
    return (f"    .section .tdata,\"awT\",@progbits\n    .balign 8\n{_head(name, vis, glob)}"
            f"    .type {name}, @tls_object\n    .size {name}, 8\n{name}:\n"
            f"    .long {magic(name):#x}\n    .long 0\n")


NOTE = '    .section .note.GNU-stack,"",@progbits\n'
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

# R_386_TLS_TPOFF (negated offset) and R_386_TLS_TPOFF32 (positive) differ.
DYN_TYPES = {0: "NONE", 5: "COPY", 6: "GLOB_DAT", 7: "JUMP_SLOT", 8: "RELATIVE", 14: "TPOFF",
             35: "DTPMOD", 36: "DTPOFF", 37: "TPOFF32", 38: "SIZE", 41: "TLSDESC",
             42: "IRELATIVE"}
