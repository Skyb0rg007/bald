"""x86-64 grid: relocation templates x targets x outputs x addends x placement.

Every cell becomes one assembly file `t.s` defining `observe()`, which
computes a layout-independent value from the relocated field(s): the
target's magic word (deref a data/TLS address, call a function address),
0x1234 for the absolute symbol, 0 for an undefined weak one, the distance
from the site for the site-relative target, or st_size for SIZE types.
"""

import struct
import zlib

ARCH = "x86_64"

ABS_VALUE = 0x1234
MASK64 = (1 << 64) - 1


def magic(name):
    return (0x5A00000000000000 | (zlib.crc32(name.encode()) << 16) | 0xBEEF) & MASK64


# name -> (kind, where, visibility)
DATA = ["loc_d", "gs_d", "hs_d", "ps_d", "go_d", "ho_d", "po_d", "dso_d", "dso_pd"]
IFUNC = ["if_l", "if_s", "if_h", "if_o", "dso_if"]
FUNC = ["loc_f", "gs_f", "ps_f", "go_f", "ho_f", "po_f", "dso_f", "dso_pf"] + IFUNC
MISC = ["wu", "abs_sym", "site"]
TLS = ["tl_loc", "tg_s", "tg_o", "th_o", "dso_tls"]
# Representative subsets for the costlier families.
DATA_S = ["loc_d", "gs_d", "hs_d", "go_d", "po_d", "dso_d", "dso_pd"]
FUNC_S = ["loc_f", "gs_f", "go_f", "dso_f", "dso_pf", "if_l", "if_s", "if_o", "dso_if"]
NARROW_T = ["abs_sym", "wu", "site", "loc_d", "go_d", "dso_d"]

SIZES = {"data": 32, "func": 11, "tls": 8, "ifunc": 8}


def kind_of(sym):
    if sym in DATA:
        return "data"
    if sym in IFUNC:
        return "ifunc"
    if sym in FUNC:
        return "func"
    if sym in TLS:
        return "tls"
    return sym  # wu / abs_sym / site / GOT


def is_dso(sym):
    return sym.startswith("dso_")


def finisher(sym):
    k = kind_of(sym)
    if k in ("data", "tls"):
        return "    mov (%rax), %rax\n", magic(sym)
    if k in ("func", "ifunc"):
        return "    call *%rax\n", magic(sym)
    if k == "abs_sym":
        return "", ABS_VALUE
    if k == "wu":
        return "", 0
    if k == "site":
        return "    sub %rsi, %rax\n", 0
    raise ValueError(sym)


# ---------------------------------------------------------------- fields
# type -> (width, signed load, reconstruct kind)
FIELD = {
    "64": (8, False, "abs"),
    "32": (4, False, "abs"),
    "32S": (4, True, "abs"),
    "16": (2, False, "narrow"),
    "8": (1, False, "narrow"),
    "PC64": (8, False, "pc"),
    "PC32": (4, True, "pc"),
    "PC16": (2, True, "pc"),
    "PC8": (1, True, "pc"),
    "PLT32": (4, True, "pc"),
    "SIZE32": (4, False, "size"),
    "SIZE64": (8, False, "size"),
    "GOTPCREL": (4, True, "gotpcrel"),
    "GOTPCREL64": (8, False, "gotpcrel"),
    "GOT32": (4, True, "got"),
    "GOT64": (8, False, "got"),
    "GOTPLT64": (8, False, "got"),
    "GOTOFF64": (8, False, "gotoff"),
    "PLTOFF64": (8, False, "gotoff"),
    "GOTPC32": (4, True, "gotpc"),
    "GOTPC64": (8, False, "gotpc"),
    "TPOFF32": (4, True, "tp"),
    "TPOFF64": (8, False, "tp"),
    "DTPOFF32": (4, True, "dtp"),
    "DTPOFF64": (8, False, "dtp"),
    "NONE": (8, False, "none"),
}

LOAD = {
    (8, False): "mov (%rsi), %rax",
    (8, True): "mov (%rsi), %rax",
    (4, False): "mov (%rsi), %eax",
    (4, True): "movslq (%rsi), %rax",
    (2, False): "movzwl (%rsi), %eax",
    (2, True): "movswq (%rsi), %rax",
    (1, False): "movzbl (%rsi), %eax",
    (1, True): "movsbq (%rsi), %rax",
}
DIRECTIVE = {8: ".quad", 4: ".long", 2: ".word", 1: ".byte"}


def field_targets(t):
    rk = FIELD[t][2]
    if t in ("16", "8", "PC16", "PC8"):
        return NARROW_T
    if rk in ("tp", "dtp"):
        return TLS
    if rk == "gotpc":
        return ["_GLOBAL_OFFSET_TABLE_"]
    if t == "NONE":
        return ["gs_d"]
    if t in ("PLT32", "PLTOFF64"):
        return FUNC + MISC
    if rk in ("got", "gotpcrel", "gotoff", "size"):
        return DATA_S + FUNC_S + MISC
    return DATA + FUNC + MISC


def field_addends(t, sym):
    width, signed, rk = FIELD[t]
    if t == "NONE":
        return [0]
    adds = [0, 8, -8]
    bits = width * 8
    # Field extremes and exact boundaries only where S + A (or S + A - P) does
    # not depend on layout: 64-bit fields (which wrap), absolute and
    # site-relative targets, and SIZE (st_size is fixed). Elsewhere whether an
    # extreme addend overflows depends on where each linker puts things.
    exact = (bits == 64 or rk == "size" or (rk in ("abs", "narrow") and sym == "abs_sym")
             or (rk == "pc" and sym == "site"))
    if exact and bits == 64:
        adds += [(1 << 63) - 1, -(1 << 63)]
    elif exact:
        adds += [(1 << (bits - 1)) - 1, -(1 << (bits - 1))]
    # Boundaries where S + A (absolute) or S + A - P (site-relative) hits the
    # edge of the field.
    if rk in ("abs", "narrow") and sym == "abs_sym" and bits < 64:
        hi = (1 << bits) - 1 if not signed else (1 << (bits - 1)) - 1
        lo = -(1 << (bits - 1))
        adds += [hi - ABS_VALUE, hi + 1 - ABS_VALUE, lo - ABS_VALUE, lo - 1 - ABS_VALUE]
    if rk == "pc" and sym == "site" and bits < 64:
        hi, lo = (1 << (bits - 1)) - 1, -(1 << (bits - 1))
        adds += [hi + 1, lo - 1]
    if rk == "size" and bits < 64 and kind_of(sym) == "data":
        adds += [(1 << 32) - 1 - 32]
    out = []
    for a in adds:
        if a not in out:
            out.append(a)
    return out


def expr(sym, a):
    if a == 0:
        return sym
    return f"{sym}+{a}" if a > 0 else f"{sym}-{-a}"


def field_cell(t, sym, a, place):
    width, signed, rk = FIELD[t]
    load = LOAD[(width, signed)]
    body = []
    pre = ""
    if rk == "dtp":
        # Module base = &tl_loc - DTPOFF(tl_loc), with the reference word in the
        # same section and of the same type as the field, so that a linker
        # that turns DTPOFF into a TP offset in executables (LLD everywhere,
        # GNU ld in code) stays self-consistent.
        pre = (
            "    .byte 0x66\n    lea tl_loc@tlsgd(%rip), %rdi\n    .word 0x6666\n    rex64\n"
            "    call __tls_get_addr@PLT\n"
            "    mov %rax, %rbx\n"
            "    lea dtp_ref(%rip), %rsi\n"
            f"    {load}\n"
            "    sub %rax, %rbx\n"
        )
    body.append("    lea site(%rip), %rsi")
    body.append("    " + load)
    body.append(f"    movabs ${a & MASK64:#x}, %rdx")
    body.append("    sub %rdx, %rax")
    expected = None
    fin = ""
    if rk == "abs":
        fin, expected = finisher(sym)
    elif rk == "narrow":
        mask = (1 << (width * 8)) - 1
        body.append("    movzwl %ax, %eax" if width == 2 else "    movzbl %al, %eax")
        if sym in ("abs_sym", "wu"):
            expected = (ABS_VALUE if sym == "abs_sym" else 0) & mask
        elif sym == "site":
            expected = None
    elif rk == "pc":
        body.append("    add %rsi, %rax")
        fin, expected = finisher(sym)
    elif rk == "size":
        k = kind_of(sym)
        expected = SIZES.get(k, 0)
        if width == 4:
            body.append("    mov %eax, %eax")  # S + A - A modulo 2^32
    elif rk == "gotpcrel":
        body.append("    add %rsi, %rax")
        body.append("    mov (%rax), %rax")
        fin, expected = finisher(sym)
    elif rk == "got":
        body.append("    lea _GLOBAL_OFFSET_TABLE_(%rip), %rcx")
        body.append("    add %rcx, %rax")
        body.append("    mov (%rax), %rax")
        fin, expected = finisher(sym)
    elif rk == "gotoff":
        body.append("    lea _GLOBAL_OFFSET_TABLE_(%rip), %rcx")
        body.append("    add %rcx, %rax")
        fin, expected = finisher(sym)
    elif rk == "gotpc":
        body.append("    add %rsi, %rax")
        body.append("    lea _GLOBAL_OFFSET_TABLE_(%rip), %rcx")
        body.append("    sub %rcx, %rax")
        expected = 0
    elif rk == "tp":
        body.append("    add %fs:0, %rax")
        fin, expected = finisher(sym)
    elif rk == "dtp":
        body.append("    add %rbx, %rax")
        fin, expected = finisher(sym)
        if is_dso(sym):
            expected = None  # another module's offset: no meaningful address
    elif rk == "none":
        body = ["    lea site(%rip), %rsi", "    mov (%rsi), %rax"]
        expected = 0x1122334455667788
    target = "site" if sym == "site" else sym
    fill = "0x1122334455667788" if rk == "none" else "0"
    site = (
        f"    .balign 8\nsite:\n    .reloc site, R_X86_64_{t}, {expr(target, a)}\n"
        f"    {DIRECTIVE[width]} {fill}\n    .balign 8\n"
    )
    if rk == "dtp":
        site += (f"dtp_ref:\n    .reloc dtp_ref, R_X86_64_{t}, tl_loc\n"
                 f"    {DIRECTIVE[width]} 0\n    .balign 8\n")
    code = pre + "\n".join(body) + "\n" + fin
    return code, site if place == "text" else None, site if place == "data" else None, expected


# ---------------------------------------------------------------- instructions
# name -> (reloc label for reports, targets, body template, finish by target?)
INSN = {
    "call_plt": ("PLT32", FUNC + ["wu"], "    call {S}@PLT\n", "raw_magic"),
    "call_gotpcrelx": ("GOTPCRELX", FUNC, "    call *{S}@GOTPCREL(%rip)\n", "raw_magic"),
    "jmp_gotpcrelx": (
        "GOTPCRELX",
        FUNC,
        "    call 1f\n    jmp 2f\n1:  jmp *{S}@GOTPCREL(%rip)\n2:\n",
        "raw_magic",
    ),
    "mov_rex_gotpcrelx": (
        "REX_GOTPCRELX",
        DATA + FUNC + ["wu", "abs_sym"],
        "    mov {S}@GOTPCREL(%rip), %rax\n",
        "fin",
    ),
    "movl_gotpcrelx": (
        "GOTPCRELX",
        DATA_S + ["wu", "abs_sym"],
        "    movl {S}@GOTPCREL(%rip), %eax\n",
        "fin32",
    ),
    "add_rex_gotpcrelx": (
        "REX_GOTPCRELX",
        DATA_S + FUNC_S + ["wu", "abs_sym"],
        "    xor %ecx, %ecx\n    add {S}@GOTPCREL(%rip), %rcx\n    mov %rcx, %rax\n",
        "fin",
    ),
    "mov_gotpcrel": (
        "GOTPCREL",
        DATA_S + FUNC_S + ["wu", "abs_sym"],
        "    .byte 0x48, 0x8b, 0x05\n    .reloc ., R_X86_64_GOTPCREL, {S}-4\n    .long 0\n",
        "fin",
    ),
    "ie_mov": ("GOTTPOFF", TLS, "    mov {S}@gottpoff(%rip), %rax\n    add %fs:0, %rax\n", "fin"),
    "ie_add": ("GOTTPOFF", TLS, "    mov %fs:0, %rax\n    add {S}@gottpoff(%rip), %rax\n", "fin"),
    "ie_add_r12": (
        "GOTTPOFF",
        TLS,
        "    push %r12\n    mov %fs:0, %r12\n    add {S}@gottpoff(%rip), %r12\n"
        "    mov %r12, %rax\n    pop %r12\n",
        "fin",
    ),
    "gd": (
        "TLSGD",
        TLS,
        "    .byte 0x66\n    lea {S}@tlsgd(%rip), %rdi\n    .word 0x6666\n    rex64\n"
        "    call __tls_get_addr@PLT\n",
        "fin",
    ),
    "gd_noplt": (
        "TLSGD",
        TLS,
        "    .byte 0x66\n    lea {S}@tlsgd(%rip), %rdi\n    .byte 0x66\n    rex64\n"
        "    call *__tls_get_addr@GOTPCREL(%rip)\n",
        "fin",
    ),
    "gd_large": (
        "TLSGD",
        TLS,
        "    lea _GLOBAL_OFFSET_TABLE_(%rip), %rbx\n"
        "    lea {S}@tlsgd(%rip), %rdi\n    movabs $__tls_get_addr@pltoff, %rax\n"
        "    add %rbx, %rax\n    call *%rax\n",
        "fin",
    ),
    "ld": (
        "TLSLD",
        TLS,
        "    lea {S}@tlsld(%rip), %rdi\n    call __tls_get_addr@PLT\n"
        "    lea {S}@dtpoff(%rax), %rax\n",
        "fin",
    ),
    "ld_noplt": (
        "TLSLD",
        TLS,
        "    lea {S}@tlsld(%rip), %rdi\n    call *__tls_get_addr@GOTPCREL(%rip)\n"
        "    lea {S}@dtpoff(%rax), %rax\n",
        "fin",
    ),
    "ld_large": (
        "TLSLD",
        TLS,
        "    lea _GLOBAL_OFFSET_TABLE_(%rip), %rbx\n"
        "    lea {S}@tlsld(%rip), %rdi\n    movabs $__tls_get_addr@pltoff, %rax\n"
        "    add %rbx, %rax\n    call *%rax\n"
        "    movabs ${S}@dtpoff, %rdx\n    add %rdx, %rax\n",
        "fin",
    ),
    "ld_dtpoff64": (
        "TLSLD+DTPOFF64",
        TLS,
        "    lea {S}@tlsld(%rip), %rdi\n    call __tls_get_addr@PLT\n"
        "    movabs ${S}@dtpoff, %rdx\n    add %rdx, %rax\n",
        "fin",
    ),
    "desc": (
        "GOTPC32_TLSDESC+TLSDESC_CALL",
        TLS,
        "    lea {S}@tlsdesc(%rip), %rax\n    call *{S}@tlscall(%rax)\n    add %fs:0, %rax\n",
        "fin",
    ),
}

# APX: the instruction is never executed (no APX CPU); apx_emul decodes what
# the linker left and performs it. (bytes, prefix length to the field, mode)
APX = {
    "apx4_mov_gotpcrelx": (
        "CODE_4_GOTPCRELX",
        DATA_S + FUNC_S + ["wu", "abs_sym"],
        "    movq {S}@GOTPCREL(%rip), %r16\n",
        4,
        0,
    ),
    "apx4_ie_mov": ("CODE_4_GOTTPOFF", TLS, "    movq {S}@gottpoff(%rip), %r16\n", 4, 1),
    "apx4_ie_add": ("CODE_4_GOTTPOFF", TLS, "    addq {S}@gottpoff(%rip), %r16\n", 4, 1),
    "apx4_desc": (
        "CODE_4_GOTPC32_TLSDESC",
        TLS,
        "    leaq {S}@tlsdesc(%rip), %r16\n    call *{S}@tlscall(%rax)\n",
        4,
        2,
    ),
    "apx5_mov_gotpcrelx": (
        "CODE_5_GOTPCRELX",
        DATA_S + ["wu", "abs_sym"],
        "    .byte 0x66, 0xd5, 0x48, 0x8b, 0x05\n"
        "    .reloc ., R_X86_64_CODE_5_GOTPCRELX, {S}-4\n    .long 0\n",
        5,
        0,
    ),
    "apx5_ie_mov": (
        "CODE_5_GOTTPOFF",
        TLS,
        "    .byte 0x66, 0xd5, 0x48, 0x8b, 0x05\n"
        "    .reloc ., R_X86_64_CODE_5_GOTTPOFF, {S}-4\n    .long 0\n",
        5,
        1,
    ),
    "apx5_desc": (
        "CODE_5_GOTPC32_TLSDESC",
        TLS,
        "    .byte 0x66, 0xd5, 0x48, 0x8d, 0x05\n"
        "    .reloc ., R_X86_64_CODE_5_GOTPC32_TLSDESC, {S}-4\n    .long 0\n"
        "    .byte 0xd5, 0x10, 0xff, 0x10\n",
        5,
        2,
    ),
    "apx6_ie_add_ndd": (
        "CODE_6_GOTTPOFF",
        TLS,
        "    addq {S}@gottpoff(%rip), %r8, %r16\n",
        6,
        1,
    ),
    "apx6_add_gotpcrelx_ndd": (
        "CODE_6_GOTPCRELX",
        DATA_S + ["wu", "abs_sym"],
        "    .byte 0x62, 0x74, 0xfc, 0x10, 0x03, 0x05\n"
        "    .reloc ., R_X86_64_CODE_6_GOTPCRELX, {S}-4\n    .long 0\n",
        6,
        0,
    ),
    "apx6_desc": (
        "CODE_6_GOTPC32_TLSDESC",
        TLS,
        "    .byte 0x62, 0x74, 0xfc, 0x10, 0x03, 0x05\n"
        "    .reloc ., R_X86_64_CODE_6_GOTPC32_TLSDESC, {S}-4\n    .long 0\n",
        6,
        None,  # acceptance only
    ),
}


def insn_cell(name, sym, output):
    rtype, _, tmpl, how = INSN[name]
    code = tmpl.replace("{S}", sym)
    fin, expected = finisher(sym)
    if how == "raw_magic":
        fin = ""
        if sym == "wu":
            expected = None
    if how == "fin32" and is_dso(sym):
        expected = None
    if how == "fin32" and output in ("pie", "shared"):
        expected = None
    return code + fin, None, None, expected


def apx_cell(name, sym):
    rtype, _, tmpl, pfx, mode = APX[name]
    site = "apx_site:\n" + tmpl.replace("{S}", sym)
    if mode is None:
        return "    xor %eax, %eax\n", site, None, 0
    code = (
        f"    lea apx_site(%rip), %rdi\n    mov ${pfx}, %esi\n    mov ${mode}, %edx\n"
        "    call apx_emul@PLT\n"
    )
    fin, expected = finisher(sym)
    return code + fin, site, None, expected


# Forms with no usable reference: LLD 23 lacks CODE_5_* and CODE_6_GOTPCRELX /
# CODE_6_GOTPC32_TLSDESC, and GNU ld 2.42 numbers CODE_5_* differently from
# the psABI (bald, binutils 2.44). Judged by the expected value only.
NO_ORACLE = {"apx5_mov_gotpcrelx", "apx5_ie_mov", "apx5_desc", "apx6_add_gotpcrelx_ndd",
             "apx6_desc"}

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
                        cells.append(
                            dict(arch=ARCH, fam="field", rtype=t, sym=sym, addend=a,
                                 place=place, out=out)
                        )
    for name, (rtype, targets, _, _) in INSN.items():
        for sym in targets:
            for out in OUTPUTS:
                if out == "static" and is_dso(sym):
                    continue
                cells.append(dict(arch=ARCH, fam="insn", rtype=rtype, form=name, sym=sym, addend=0,
                                  place="text", out=out))
    for name, (rtype, targets, _, _, _) in APX.items():
        for sym in targets:
            for out in OUTPUTS:
                if out == "static" and is_dso(sym):
                    continue
                cells.append(dict(arch=ARCH, fam="apx", rtype=rtype, form=name, sym=sym, addend=0,
                                  place="text", out=out))
    for i, c in enumerate(cells):
        c["id"] = cell_id(c)
    return cells


def cell_id(c):
    a = c["addend"]
    a = f"p{a:x}" if a >= 0 else f"m{-a:x}"
    form = c.get("form", c["rtype"])
    return f"{ARCH}-{c['fam']}-{form}-{c['sym']}-{a}-{c['place']}-{c['out']}"


def cell_source(c):
    if c["fam"] == "field":
        code, tsite, dsite, expected = field_cell(c["rtype"], c["sym"], c["addend"], c["place"])
    elif c["fam"] == "insn":
        code, tsite, dsite, expected = insn_cell(c["form"], c["sym"], c["out"])
    else:
        code, tsite, dsite, expected = apx_cell(c["form"], c["sym"])
    src = [
        "    .text",
        "    .globl observe",
        "    .type observe, @function",
        "observe:",
        "    push %rbx",
        code.rstrip("\n"),
        "    pop %rbx",
        "    ret",
        "    .size observe, .-observe",
    ]
    if c["sym"] in TLS and c["sym"] not in ("tl_loc", "tg_s"):
        # .reloc-only references would leave the undefined symbol untyped.
        src.append(f"    .type {c['sym']}, @tls_object")
    if tsite:
        src.append(tsite)
    if dsite:
        src.append("    .data\n" + dsite)
    src.append(SAME_OBJECT_DEFS)
    return "\n".join(src) + "\n", expected


def ifunc_def(name, vis=None, glob=True):
    s = "    .text\n"
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    s += (f"    .type {name}, @gnu_indirect_function\n{name}:\n    lea {name}_impl(%rip), %rax\n"
          f"    ret\n    .size {name}, 8\n{name}_impl:\n    movabs ${magic(name):#x}, %rax\n"
          "    ret\n")
    return s


def data_def(name, vis=None, glob=True, section=".data"):
    s = f"    .section {section},\"aw\"\n    .balign 8\n"
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    s += f"    .type {name}, @object\n    .size {name}, 32\n{name}:\n    .quad {magic(name):#x}\n    .zero 24\n"
    return s


def func_def(name, vis=None, glob=True):
    s = "    .text\n"
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    s += f"    .type {name}, @function\n{name}:\n    movabs ${magic(name):#x}, %rax\n    ret\n    .size {name}, .-{name}\n"
    return s


def tls_def(name, vis=None, glob=True):
    s = "    .section .tdata,\"awT\",@progbits\n    .balign 8\n"
    if glob:
        s += f"    .globl {name}\n"
    if vis:
        s += f"    .{vis} {name}\n"
    s += f"    .type {name}, @tls_object\n    .size {name}, 8\n{name}:\n    .quad {magic(name):#x}\n"
    return s


SAME_OBJECT_DEFS = "".join(
    [
        tls_def("tl_loc", glob=False),
        tls_def("tg_s"),
        data_def("loc_d", glob=False),
        data_def("gs_d"),
        data_def("hs_d", "hidden"),
        data_def("ps_d", "protected"),
        func_def("loc_f", glob=False),
        func_def("gs_f"),
        func_def("ps_f", "protected"),
        ifunc_def("if_l", glob=False),
        ifunc_def("if_s"),
        ifunc_def("if_h", "hidden"),
        "    .weak wu\n",
        '    .section .note.GNU-stack,"",@progbits\n',
    ]
)

OTHER_OBJECT = "".join(
    [
        data_def("go_d"),
        data_def("ho_d", "hidden"),
        data_def("po_d", "protected"),
        func_def("go_f"),
        func_def("ho_f", "hidden"),
        func_def("po_f", "protected"),
        ifunc_def("if_o"),
        tls_def("tg_o"),
        tls_def("th_o", "hidden"),
        f"    .globl abs_sym\n    abs_sym = {ABS_VALUE:#x}\n",
        '    .section .note.GNU-stack,"",@progbits\n',
    ]
)

LIBDEF = "".join(
    [
        data_def("dso_d"),
        data_def("dso_pd", "protected"),
        func_def("dso_f"),
        func_def("dso_pf", "protected"),
        ifunc_def("dso_if"),
        tls_def("dso_tls"),
        '    .section .note.GNU-stack,"",@progbits\n',
    ]
)


def post_assemble(cell, path):
    if cell.get("form", "").startswith("apx5"):
        psabi_code5(path)


def psabi_code5(path):
    """GNU as 2.42 writes CODE_5_GOTTPOFF as 48 and CODE_5_GOTPC32_TLSDESC as
    47; the psABI (binutils 2.44, bald) has 47 and 48. Swap them."""
    b = bytearray(open(path, "rb").read())
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", b, 0x3A)
    for i in range(shnum):
        off = shoff + i * shentsize
        sh_type, = struct.unpack_from("<I", b, off + 4)
        if sh_type != 4:
            continue
        so, size = struct.unpack_from("<QQ", b, off + 0x18)
        for r in range(so, so + size, 24):
            info, = struct.unpack_from("<Q", b, r + 8)
            t = info & 0xFFFFFFFF
            if t in (47, 48):
                struct.pack_into("<Q", b, r + 8, (info & ~0xFFFFFFFF) | (95 - t))
    open(path, "wb").write(b)


# Dynamic relocation types -> shape class (elfshape.py). Others are "SYM".
DYN_TYPES = {0: "NONE", 5: "COPY", 6: "GLOB_DAT", 7: "JUMP_SLOT", 8: "RELATIVE", 16: "DTPMOD",
             17: "DTPOFF", 18: "TPOFF", 32: "SIZE", 33: "SIZE", 36: "TLSDESC", 37: "IRELATIVE"}
