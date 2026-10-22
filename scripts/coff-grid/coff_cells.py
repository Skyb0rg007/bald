"""PE/COFF grid cells for AMD64 and i386: relocation type (or instruction
form) x target x output x addend x placement.

Every cell becomes one assembly file `t.s` (llvm-mc, MSVC triple) defining
`observe()`, which reads the relocated field (or runs the relocated
instruction) and computes a value that does not depend on layout: the
target's magic word (data: loaded through the address; functions: called
through it; DLL data: loaded through the IAT slot), 0x1234 for the absolute
symbol, 0 for an undefined weak one, 0 for the field's own label (`site`),
or the addend for IMAGE_REL_*_ABSOLUTE. `cell_expected()` returns the value a
correct link gives; start.c prints `V <hex>` and exits 0 when they agree.
Relocation types the assemblers cannot write are set afterwards by
coffpatch.py (see `patches`).
"""

import zlib

ABS_VALUE = 0x1234

# Relocation type codes.
AMD64 = dict(ABSOLUTE=0, ADDR64=1, ADDR32=2, ADDR32NB=3, REL32=4, REL32_1=5, REL32_2=6,
             REL32_3=7, REL32_4=8, REL32_5=9, SECTION=10, SECREL=11, SECREL7=12, TOKEN=13,
             SREL32=14, PAIR=15, SSPAN32=16)
I386 = dict(ABSOLUTE=0, DIR16=1, REL16=2, DIR32=6, DIR32NB=7, SEG12=9, SECTION=10, SECREL=11,
            TOKEN=12, SECREL7=13, REL32=20)

DATA = ["loc_d", "gs_d", "go_d", "wd", "wo", "sec_d", "cd_d"]
FUNC = ["loc_f", "gs_f", "go_f", "dso_f", "cd_f"]
IMP = ["imp_d", "imp_f"]
TLS = ["tl_loc", "tl_o"]
MISC = ["wu", "abs_sym"]
ALL = DATA + FUNC + IMP + MISC
NARROW = ["loc_d", "go_d", "imp_d", "dso_f", "wu", "abs_sym", "sec_d", "site"]

OUTS = {
    "amd64": ["exe", "exe_fixed", "exe_low", "exe_reloc", "dll", "dll_reloc"],
    "i386": ["exe", "exe_fixed", "exe_reloc", "dll", "dll_reloc"],
}



def mask(m):
    return (1 << (64 if m == "amd64" else 32)) - 1


def magic(name, m):
    c = zlib.crc32(name.encode())
    if m == "amd64":
        return 0x5A00000000000000 | (c << 16) | 0xBEEF
    return (c & 0x7FFFFFF0) | 0x0B


def kind_of(sym):
    if sym in DATA or sym in TLS:
        return "data"
    if sym in FUNC:
        return "func"
    return sym


def magic_of(sym, m):
    return magic({"imp_f": "dso_f"}.get(sym, sym), m)


# ---------------------------------------------------------------- types
# name -> (width, how the field is read back)
FIELD = {
    "amd64": {
        "ADDR64": (8, "abs"), "ADDR32": (4, "abs32"), "ADDR32NB": (4, "rva"),
        "REL32": (4, "rel"), "REL32_1": (4, "rel"), "REL32_2": (4, "rel"),
        "REL32_3": (4, "rel"), "REL32_4": (4, "rel"), "REL32_5": (4, "rel"),
        "SECREL": (4, "secrel"), "SECTION": (2, "section"), "ABSOLUTE": (4, "raw"),
        "SECREL7": (4, "unsup"), "SREL32": (4, "unsup"), "TOKEN": (4, "unsup"),
    },
    "i386": {
        "DIR32": (4, "abs"), "DIR32NB": (4, "rva"), "REL32": (4, "rel"),
        "SECREL": (4, "secrel"), "SECTION": (2, "section"), "ABSOLUTE": (4, "raw"),
        "SECREL7": (4, "unsup"), "TOKEN": (4, "unsup"),
    },
}
# Instruction forms (executed). name -> (relocation type, targets)
INSN = {
    "amd64": {
        "lea": ("REL32", ALL + TLS),
        "call": ("REL32", FUNC),
        "jmp": ("REL32", FUNC),
        "load": ("REL32", DATA + IMP),
        "movabs": ("ADDR64", ALL),
        "mov_imm32": ("ADDR32", ALL),
    },
    "i386": {
        "mov_imm": ("DIR32", ALL),
        "call": ("REL32", FUNC),
        "jmp": ("REL32", FUNC),
        "load": ("DIR32", DATA + IMP),
    },
}


def rel_extra(t):
    return int(t.split("_")[1]) if t.startswith("REL32_") else 0


def field_targets(m, t):
    width, how = FIELD[m][t]
    if how == "rel":
        return (ALL + ["site"]) if t == "REL32" and m != "arm64" else NARROW
    if how in ("abs", "abs32", "rva"):
        return ALL
    if how == "secrel":
        return ["loc_d", "go_d", "sec_d", "cd_d", "wd", "abs_sym"] + TLS
    if how == "section":
        return ["loc_d", "go_d", "loc_f", "sec_d", "cd_d", "abs_sym"] + TLS
    if how == "raw":
        return ["go_d", "abs_sym", "wu"]
    return ["go_d"]


def field_addends(m, t, sym):
    width, how = FIELD[m][t]
    if how in ("section", "unsup"):
        return [0]
    if how == "raw":
        return [0, 8]
    adds = [0, 8, -8]
    if sym == "abs_sym" and how == "abs" and width == 8:
        adds += [(1 << 63) - 1, -(1 << 63)]
    if sym == "abs_sym" and how in ("abs", "abs32") and width == 4:
        adds += [0x7FFFFFFF, -0x80000000, 0xFFFFFFFF - ABS_VALUE, -0x2000]
    if sym == "abs_sym" and how == "rva":
        adds += [0x7FFFFFFF, -0x80000000]
    if sym == "site":
        adds += [0x7FFFFFFF, -0x80000000]
    return adds


def field_places(m, t):
    width, how = FIELD[m][t]
    if m == "arm64" and how not in ("raw", "unsup", "section", "secrel"):
        return ["text", "data"]
    if how in ("raw", "unsup"):
        return ["data"]
    if how in ("section", "secrel"):
        return ["data", "rdata"]
    if how == "rel" and t != "REL32":
        return ["text", "data"]
    return ["text", "data", "rdata"]


def field_outs(m, t):
    width, how = FIELD[m][t]
    if m == "arm64":
        return ["exe", "dll"] if how in ("raw", "unsup", "section", "secrel") else OUTS[m]
    if how in ("raw", "unsup"):
        return ["exe", "dll"]
    if how in ("section", "secrel"):
        # Debug-style fields: a base relocation against them shows when the
        # loader moves the image.
        return ["exe", "exe_reloc", "dll", "dll_reloc"]
    if how == "rel" and t != "REL32":
        return [o for o in OUTS[m] if o in ("exe", "exe_low", "exe_reloc", "dll")]
    return OUTS[m]


def outside_image(m, how, form, sym, out):
    """A PC-relative or image-relative field naming an address outside the
    image (the undefined weak's 0, the absolute symbol): once the loader
    moves the image no linker's value is layout-independent, so such cells
    keep to the outputs that load at their preferred base."""
    rel = how in ("rel", "rva") or form in ("lea", "call", "jmp")
    return (m != "arm64" and rel and sym in ("wu", "abs_sym")
            and out in ("dll", "dll_reloc", "exe_reloc"))


def enumerate_cells(m):
    cells = []
    for t in FIELD[m]:
        for sym in field_targets(m, t):
            for a in field_addends(m, t, sym):
                for place in field_places(m, t):
                    for out in field_outs(m, t):
                        if outside_image(m, FIELD[m][t][1], "data", sym, out):
                            continue
                        cells.append(dict(arch=m, fam="field", rtype=t, form="data", sym=sym,
                                          addend=a, place=place, out=out))
    for form, (t, syms) in INSN[m].items():
        for sym in syms:
            adds = [0, 8, -8] if form in ("lea", "movabs", "mov_imm32", "mov_imm") else [0]
            if m == "arm64":
                adds = arm64_addends(form)
            elif sym in TLS and form != "lea":
                continue
            for a in adds:
                for out in OUTS[m]:
                    if outside_image(m, None, form, sym, out):
                        continue
                    cells.append(dict(arch=m, fam="insn", rtype=t, form=form, sym=sym,
                                      addend=a, place="text", out=out))
    for c in cells:
        c["id"] = cell_id(c)
    return cells


def cell_id(c):
    a = c["addend"]
    at = f"p{a}" if a >= 0 else f"m{-a}"
    return f"{c['arch']}-{c['fam']}-{c['rtype']}-{c['form']}-{c['sym']}-{at}-{c['place']}-{c['out']}"


# ---------------------------------------------------------------- sources
def sym_name(sym, m):
    u = "_" if m == "i386" else ""
    return {
        "imp_d": f"__imp_{u}dso_d", "imp_f": f"__imp_{u}dso_f", "site": "site",
        "loc_d": "loc_d", "loc_f": "loc_f", "sec_d": "sec_d", "tl_loc": "tl_loc",
    }.get(sym, u + sym)


def expr(name, a):
    if a == 0:
        return name
    return f"{name}+{a}" if a > 0 else f"{name}-{-a}"


SECTION_DIRECTIVE = {"text": ".text", "data": ".data", "rdata": '.section .rdata,"dr"'}


def definitions(m):
    """Targets t.o defines itself, and the TLS/COMDAT ones."""
    u = "_" if m == "i386" else ""
    w = ".quad" if m == "amd64" else ".long"
    ret = "ret"
    mov = (lambda v: f"    movabs ${v:#x}, %rax") if m == "amd64" else \
        (lambda v: f"    movl ${v:#x}, %eax")
    d = []
    d.append(".data")
    d.append("    .p2align 4")
    d.append(f"loc_d: {w} {magic('loc_d', m):#x}\n    .zero 24")
    d.append(f"sec_d: {w} {magic('sec_d', m):#x}\n    .zero 24")
    d.append(f".globl {u}gs_d\n{u}gs_d: {w} {magic('gs_d', m):#x}\n    .zero 24")
    d.append(f".weak {u}wd\n{u}wd: {w} {magic('wd', m):#x}\n    .zero 24")
    d.append(f".weak {u}wo\n{u}wo: {w} {magic('wo_weak', m):#x}\n    .zero 24")
    d.append(f".weak {u}wu")
    d.append(f'.section .data$cd,"dw",discard,{u}cd_d\n.globl {u}cd_d\n'
             f"{u}cd_d: {w} {magic('cd_d', m):#x}\n    .zero 24")
    d.append(f'.section .text$cd,"xr",discard,{u}cd_f\n.globl {u}cd_f\n'
             f"{u}cd_f:\n{mov(magic('cd_f', m))}\n    {ret}")
    d.append(f'.section .tls$B,"dw"\n    .p2align 4\n    .zero 16\n'
             f"tl_loc: {w} {magic('tl_loc', m):#x}\n    .zero 24")
    d.append(".text")
    d.append(f"loc_f:\n{mov(magic('loc_f', m))}\n    {ret}")
    d.append(f".globl {u}gs_f\n{u}gs_f:\n{mov(magic('gs_f', m))}\n    {ret}")
    return "\n".join(d) + "\n"


def other_object(m):
    u = "_" if m == "i386" else ""
    w = ".quad" if m == "amd64" else ".long"
    mov = (lambda v: f"    movabs ${v:#x}, %rax") if m == "amd64" else \
        (lambda v: f"    movl ${v:#x}, %eax")
    return f"""\
.data
    .p2align 4
.globl {u}go_d
{u}go_d: {w} {magic('go_d', m):#x}
    .zero 24
.globl {u}wo
{u}wo: {w} {magic('wo', m):#x}
    .zero 24
.globl {u}abs_sym
.set {u}abs_sym, {ABS_VALUE:#x}
.section .data$cd,"dw",discard,{u}cd_d
.globl {u}cd_d
{u}cd_d: {w} {magic('cd_d', m):#x}
    .zero 24
.section .text$cd,"xr",discard,{u}cd_f
.globl {u}cd_f
{u}cd_f:
{mov(magic('cd_f', m))}
    ret
.section .tls$B,"dw"
    .p2align 4
.globl {u}tl_o
{u}tl_o: {w} {magic('tl_o', m):#x}
    .zero 24
.text
.globl {u}go_f
{u}go_f:
{mov(magic('go_f', m))}
    ret
"""


def libdef(m):
    u = "_" if m == "i386" else ""
    w = ".quad" if m == "amd64" else ".long"
    mov = (lambda v: f"    movabs ${v:#x}, %rax") if m == "amd64" else \
        (lambda v: f"    movl ${v:#x}, %eax")
    return f"""\
.data
.globl {u}dso_d
{u}dso_d: {w} {magic('imp_d', m):#x}
    .zero 24
.text
.globl {u}dso_f
{u}dso_f:
{mov(magic('dso_f', m))}
    ret
"""


LIBDEF_DEF = "LIBRARY libdef.dll\nEXPORTS\n  dso_d DATA\n  dso_f\n"


def tlssup(m):
    """_tls_used, _tls_index, the TLS template bounds and cg_tlsblock()."""
    if m == "amd64":
        return """\
.data
.globl _tls_index
_tls_index: .long 0
.section .tls,"dw"
.globl _tls_start
_tls_start: .byte 0
.section .tls$ZZZ,"dw"
.globl _tls_end
_tls_end: .byte 0
.section .rdata$T,"dr"
    .p2align 3
.globl _tls_used
_tls_used:
    .quad _tls_start, _tls_end, _tls_index, _tls_callbacks
    .long 0, 0
_tls_callbacks: .quad 0
.text
.globl cg_tlsblock
cg_tlsblock:
    mov %gs:0x58, %rax
    mov _tls_index(%rip), %ecx
    mov (%rax,%rcx,8), %rax
    ret
"""
    return """\
.data
.globl __tls_index
__tls_index: .long 0
.section .tls,"dw"
.globl __tls_start
__tls_start: .byte 0
.section .tls$ZZZ,"dw"
.globl __tls_end
__tls_end: .byte 0
.section .rdata$T,"dr"
    .p2align 2
.globl __tls_used
__tls_used:
    .long __tls_start, __tls_end, __tls_index, __tls_callbacks
    .long 0, 0
__tls_callbacks: .long 0
.text
.globl _cg_tlsblock
_cg_tlsblock:
    mov %fs:0x2c, %eax
    mov __tls_index, %ecx
    mov (%eax,%ecx,4), %eax
    ret
"""


def expected_value(c):
    m, t, sym, a = c["arch"], c["rtype"], c["sym"], c["addend"]
    mk = mask(m)
    fam = c["fam"]
    how = FIELD[m][t][1] if fam == "field" else None
    if how == "unsup":
        return None
    if how == "raw":
        return a & 0xFFFFFFFF
    if sym in ("wu", "abs_sym") and m == "amd64" and (how == "rva" or (
            (how == "rel" or c["form"] == "lea") and c["out"] != "exe_low")):
        # A displacement or RVA to an address outside the image: only a
        # 2 GiB reach from a low image holds it; elsewhere the value wraps
        # (or the link fails), so there is no layout-independent value.
        return None
    if sym in ("abs_sym", "wu"):
        v = ABS_VALUE if sym == "abs_sym" else 0
        if how in ("secrel", "section"):
            return None
        if how == "abs32" or (how == "abs" and m == "i386") or c["form"] in ("mov_imm32",):
            # The 32-bit field holds (S + A) mod 2^32; observe() subtracts A.
            return (((v + a) & 0xFFFFFFFF) - a) & mk
        if how == "rva" and m == "amd64":
            return None
        return v
    if sym == "site":
        return 0
    return magic_of(sym, m)


def secrel_directive(name, a, patches):
    """llvm-mc takes `.secrel32 sym+8` but not `sym-8`: a negative addend
    is added to the field after assembly."""
    if a < 0:
        patches.append(("addend", _fix_label(0), a))
        return f".secrel32 {name}", a
    return f".secrel32 {expr(name, a)}", a


def _fix_label(n):
    return f"__fix{n}"


def cell_source(c):
    """(t.s text, expected value or None, coffpatch patches)."""
    m = c["arch"]
    if m == "arm64":
        return arm64_cell_source(c)
    if m == "amd64":
        body, patches = _body_amd64(c)
    else:
        body, patches = _body_i386(c)
    exp = expected_value(c)
    u = "_" if m == "i386" else ""
    if m == "amd64":
        pro = ("    push %rbx\n    push %rsi\n    push %rdi\n    sub $32, %rsp\n")
        epi = ("    add $32, %rsp\n    pop %rdi\n    pop %rsi\n    pop %rbx\n    ret\n")
        ret_e = f"    movabs ${(exp or 0) & mask(m):#x}, %rax\n    ret\n"
    else:
        pro = "    push %ebx\n    push %esi\n    push %edi\n"
        epi = "    pop %edi\n    pop %esi\n    pop %ebx\n    ret\n"
        ret_e = f"    movl ${(exp or 0) & mask(m):#x}, %eax\n    ret\n"
    src = (definitions(m) + "\n.text\n"
           f".globl {u}observe\n{u}observe:\n{pro}{body['code']}{epi}"
           f".globl {u}cell_expected\n{u}cell_expected:\n{ret_e}"
           + body.get("tail", ""))
    return src, exp, patches


# ---- AMD64
def _fin_amd64(sym):
    k = kind_of(sym)
    if k == "data":
        return "    mov (%rax), %rax\n"
    if k == "func":
        return "    call *%rax\n"
    if sym == "imp_d":
        return "    mov (%rax), %rax\n    mov (%rax), %rax\n"
    if sym == "imp_f":
        return "    mov (%rax), %rax\n    call *%rax\n"
    if sym == "site":
        return "    sub %rsi, %rax\n"
    return ""


CONTEXT_AMD64 = {
    # opcode bytes before / immediate bytes after a rip-relative disp32
    "REL32": (".byte 0x48, 0x8d, 0x05", ""),  # lea rax, [rip+d]
    "REL32_1": (".byte 0x80, 0x3d", ".byte 0x5a"),  # cmp byte [rip+d], imm8
    "REL32_2": (".byte 0x66, 0x81, 0x3d", ".word 0x5a5a"),  # cmp word [rip+d], imm16
    "REL32_3": (".byte 0x80, 0x3d", ".byte 0x5a, 0x90, 0x90"),
    "REL32_4": (".byte 0xc7, 0x05", ".long 0x5a5a5a5a"),  # mov dword [rip+d], imm32
    "REL32_5": (".byte 0xc7, 0x05", ".long 0x5a5a5a5a\n    .byte 0x90"),
}


def _field_amd64(c, name, a, patches):
    """The field's directive (at label `site`) for a data-word cell."""
    t = c["rtype"]
    width, how = FIELD["amd64"][t]
    e = expr(name, a)
    pre = post = ""
    if how == "abs":
        d = f".quad {e}"
    elif how == "abs32":
        d = f".long {e}"
    elif how == "rva":
        d = f".rva {e}"
    elif how == "secrel":
        d, a2 = secrel_directive(name, a, patches)
    elif how == "section":
        d = f".secidx {name}"
    elif how == "rel":
        d = f".long {e}"
        patches.append(("type", _fix_label(0), AMD64[t]))
        if c["place"] == "text":
            pre, post = CONTEXT_AMD64[t]
    else:
        d = f".long {e}"
        patches.append(("type", _fix_label(0), AMD64[t]))
    if c["sym"] == "sec_d":
        patches.append(("secsym", _fix_label(0), how != "section"))
    lines = []
    if pre:
        lines.append("    " + pre)
    lines.append(f"site:\n{_fix_label(0)}:\n    {d}")
    if post:
        lines.append("    " + post)
    return "\n".join(lines) + "\n"


def _body_amd64(c):
    sym, a, t = c["sym"], c["addend"], c["rtype"]
    name = sym_name(sym, "amd64")
    patches = []
    fin = _fin_amd64(sym)
    sub_a = f"    movabs ${a & mask('amd64'):#x}, %rdx\n    sub %rdx, %rax\n" if a else ""
    if c["fam"] == "insn":
        f = c["form"]
        code = "    lea site(%rip), %rsi\n"
        if f == "lea":
            code += f"    lea {expr(name, a)}(%rip), %rax\n" + sub_a
            if sym in TLS:  # the template, which still holds the magic word
                pass
            code += fin
        elif f == "call":
            code += f"    call {name}\n"
        elif f == "jmp":
            code += "    call 1f\n    jmp 2f\n1:\n" + f"    jmp {name}\n2:\n"
        elif f == "load":
            if sym == "imp_f":
                code += f"    call *{name}(%rip)\n"
            elif sym == "imp_d":
                code += f"    mov {name}(%rip), %rax\n    mov (%rax), %rax\n"
            else:
                code += f"    mov {name}(%rip), %rax\n"
        elif f == "movabs":
            code += f"    movabs ${expr(name, a)}, %rax\n" + sub_a + fin
        elif f == "mov_imm32":
            code += f"    movl ${expr(name, a)}, %eax\n" + sub_a + fin
        return {"code": code, "tail": "site: .byte 0\n"}, patches
    width, how = FIELD["amd64"][t]
    code = "    lea site(%rip), %rsi\n"
    if how == "abs":
        code += "    mov (%rsi), %rax\n" + sub_a + fin
    elif how == "abs32":
        code += "    mov (%rsi), %eax\n" + sub_a + fin
    elif how == "rva":
        code += "    mov (%rsi), %eax\n" + sub_a + "    mov %rax, %rbx\n    call cg_base\n" \
            "    add %rbx, %rax\n" + fin
    elif how == "rel":
        k = rel_extra(t)
        code += f"    movslq (%rsi), %rax\n    lea {4 + k}(%rsi,%rax), %rax\n" + sub_a + fin
    elif how == "secrel":
        if sym == "abs_sym":
            code += "    mov (%rsi), %eax\n"
        elif sym in TLS:
            code += "    movslq (%rsi), %rbx\n    call cg_tlsblock\n    add %rbx, %rax\n" + sub_a + fin
        else:
            # (sign-extended: S + A may lie before its section's start)
            code += (f"    movslq (%rsi), %rbx\n    lea {name}(%rip), %rcx\n    call cg_secbase\n"
                     "    add %rbx, %rax\n" + sub_a + fin)
    elif how == "section":
        if sym == "abs_sym":
            code += "    movzwl (%rsi), %eax\n"
        else:
            code += (f"    movzwl (%rsi), %ebx\n    lea {name}(%rip), %rcx\n    call cg_secidx\n"
                     "    cmp %rax, %rbx\n    jne 1f\n"
                     f"    lea {name}(%rip), %rax\n" + fin +
                     "    jmp 2f\n1:\n    mov $0xbad00000, %eax\n    or %rbx, %rax\n2:\n")
    else:  # raw / unsup
        code += "    mov (%rsi), %eax\n"
    sec = SECTION_DIRECTIVE[c["place"]]
    tail = f"{sec}\n    .p2align 3\n" + _field_amd64(c, name, a, patches)
    return {"code": code, "tail": tail}, patches


# ---- i386
def _fin_i386(sym):
    k = kind_of(sym)
    if k == "data":
        return "    mov (%eax), %eax\n"
    if k == "func":
        return "    call *%eax\n"
    if sym == "imp_d":
        return "    mov (%eax), %eax\n    mov (%eax), %eax\n"
    if sym == "imp_f":
        return "    mov (%eax), %eax\n    call *%eax\n"
    if sym == "site":
        return "    sub %esi, %eax\n"
    return ""


def _body_i386(c):
    sym, a, t = c["sym"], c["addend"], c["rtype"]
    name = sym_name(sym, "i386")
    patches = []
    fin = _fin_i386(sym)
    sub_a = f"    sub ${a & 0xFFFFFFFF:#x}, %eax\n" if a else ""
    if c["fam"] == "insn":
        f = c["form"]
        code = "    mov $site, %esi\n"
        if f == "mov_imm":
            code += f"    movl ${expr(name, a)}, %eax\n" + sub_a + fin
        elif f == "call":
            code += f"    call {name}\n"
        elif f == "jmp":
            code += "    call 1f\n    jmp 2f\n1:\n" + f"    jmp {name}\n2:\n"
        elif f == "load":
            if sym == "imp_f":
                code += f"    call *{name}\n"
            elif sym == "imp_d":
                code += f"    mov {name}, %eax\n    mov (%eax), %eax\n"
            else:
                code += f"    mov {name}, %eax\n"
        return {"code": code, "tail": "site: .byte 0\n"}, patches
    width, how = FIELD["i386"][t]
    code = "    mov $site, %esi\n"
    call = lambda f, arg: f"    push {arg}\n    call _{f}\n    add $4, %esp\n"  # noqa: E731
    if how == "abs":
        code += "    mov (%esi), %eax\n" + sub_a + fin
    elif how == "rva":
        code += "    mov (%esi), %ebx\n" + call("cg_base", "%ebx") + "    add %ebx, %eax\n" \
            + sub_a + fin
    elif how == "rel":
        code += "    mov (%esi), %eax\n    lea 4(%esi,%eax), %eax\n" + sub_a + fin
    elif how == "secrel":
        if sym == "abs_sym":
            code += "    mov (%esi), %eax\n"
        elif sym in TLS:
            code += "    mov (%esi), %ebx\n    call _cg_tlsblock\n    add %ebx, %eax\n" + sub_a + fin
        else:
            code += (f"    mov (%esi), %ebx\n" + call("cg_secbase", f"${name}") +
                     "    add %ebx, %eax\n" + sub_a + fin)
    elif how == "section":
        if sym == "abs_sym":
            code += "    movzwl (%esi), %eax\n"
        else:
            code += ("    movzwl (%esi), %ebx\n" + call("cg_secidx", f"${name}") +
                     "    cmp %eax, %ebx\n    jne 1f\n"
                     f"    mov ${name}, %eax\n" + fin +
                     "    jmp 2f\n1:\n    mov $0xbad00000, %eax\n    or %ebx, %eax\n2:\n")
    else:
        code += "    mov (%esi), %eax\n" if width == 4 else "    movzwl (%esi), %eax\n"
    sec = SECTION_DIRECTIVE[c["place"]]
    e = expr(name, a)
    if how == "abs":
        d = f".long {e}"
    elif how == "rva":
        d = f".rva {e}"
    elif how == "secrel":
        d, _ = secrel_directive(name, a, patches)
    elif how == "section":
        d = f".secidx {name}"
    elif how == "rel":
        d = f".long {e}"
        patches.append(("type", _fix_label(0), I386[t]))
    else:
        d = f".long {e}" if width == 4 else f".word {e}"
        patches.append(("type", _fix_label(0), I386[t]))
    if sym == "sec_d":
        patches.append(("secsym", _fix_label(0), how != "section"))
    pre = ""
    if how == "rel" and c["place"] == "text":
        pre = "    .byte 0xe8\n"  # call rel32
    tail = f"{sec}\n    .p2align 2\n{pre}site:\n{_fix_label(0)}:\n    {d}\n"
    return {"code": code, "tail": tail}, patches


# ---------------------------------------------------------------- ARM64
# Structural only: nothing runs. Each cell puts a signature, an ADDR64 word
# naming the target (`ref`) and the field after it; arm64eval.py finds them
# in the linked image and decodes the field against `ref` (0 when right).
SIGNATURE = 0x5157AB1EC0FFEE01
ARM64 = dict(ABSOLUTE=0, ADDR32=1, ADDR32NB=2, BRANCH26=3, PAGEBASE_REL21=4, REL21=5,
             PAGEOFFSET_12A=6, PAGEOFFSET_12L=7, SECREL=8, SECREL_LOW12A=9, SECREL_HIGH12A=10,
             SECREL_LOW12L=11, TOKEN=12, SECTION=13, ADDR64=14, BRANCH19=15, BRANCH14=16,
             REL32=17)
FIELD["arm64"] = {
    "ADDR64": (8, "abs"), "ADDR32": (4, "abs32"), "ADDR32NB": (4, "rva"), "REL32": (4, "rel"),
    "SECREL": (4, "secrel"), "SECTION": (2, "section"), "ABSOLUTE": (4, "raw"),
    "TOKEN": (4, "unsup"),
}
INSN["arm64"] = {
    # (sec_d: the addend of an instruction field lives in its immediate,
    # which coffpatch does not rewrite)
    "adrp": ("PAGEBASE_REL21", [s for s in ALL + TLS if s != "sec_d"]),
    "adr": ("REL21", [s for s in ALL + TLS if s != "sec_d"]),
    "add_lo12": ("PAGEOFFSET_12A", [s for s in ALL + TLS if s != "sec_d"]),
    "ldr_lo12": ("PAGEOFFSET_12L", [s for s in DATA + IMP + TLS if s != "sec_d"]),
    "bl": ("BRANCH26", FUNC),
    "b": ("BRANCH26", FUNC),
    "bcond": ("BRANCH19", FUNC),
    "cbz": ("BRANCH19", FUNC),
    "tbz": ("BRANCH14", FUNC),
    "secrel_lo12a": ("SECREL_LOW12A", ["loc_d", "go_d", "cd_d"] + TLS),
    "secrel_hi12a": ("SECREL_HIGH12A", ["loc_d", "go_d", "cd_d"] + TLS),
    "secrel_lo12l": ("SECREL_LOW12L", ["loc_d", "go_d", "cd_d"] + TLS),
}
OUTS["arm64"] = ["exe", "exe_low", "dll"]
ARM64_INSN = {
    "adrp": "adrp x0, {e}", "adr": "adr x0, {e}", "add_lo12": "add x0, x0, :lo12:{e}",
    "ldr_lo12": "ldr x0, [x0, :lo12:{e}]", "bl": "bl {e}", "b": "b {e}", "bcond": "b.eq {e}",
    "cbz": "cbz x0, {e}", "tbz": "tbz x0, #3, {e}", "secrel_lo12a": "add x0, x0, :secrel_lo12:{e}",
    "secrel_hi12a": "add x0, x0, :secrel_hi12:{e}",
    "secrel_lo12l": "ldr x0, [x0, :secrel_lo12:{e}]",
}


def arm64_addends(form):
    if form in ("bl", "b", "bcond", "cbz", "tbz"):
        return [0]
    if form == "secrel_hi12a":
        return [0, 8]  # the imm12 addend is unsigned: no negative addends
    return [0, 8, -8]


def arm64_definitions():
    w = ".quad"
    d = [".data", "    .p2align 4"]
    for n in ("loc_d", "sec_d"):
        d.append(f"{n}: {w} {magic(n, 'amd64'):#x}\n    .zero 24")
    d.append(f".globl gs_d\ngs_d: {w} 1\n    .zero 24")
    d.append(f".weak wd\nwd: {w} 2\n    .zero 24")
    d.append(f".weak wo\nwo: {w} 3\n    .zero 24")
    d.append(".weak wu")
    d.append('.section .data$cd,"dw",discard,cd_d\n.globl cd_d\ncd_d: .quad 4\n    .zero 24')
    d.append('.section .text$cd,"xr",discard,cd_f\n.globl cd_f\ncd_f: ret')
    d.append('.section .tls$B,"dw"\n    .p2align 4\n    .zero 16\ntl_loc: .quad 5\n    .zero 24')
    d.append(".text\nloc_f: ret\n.globl gs_f\ngs_f: ret")
    d.append(".globl observe\nobserve: ret\n.globl cell_expected\ncell_expected: ret")
    return "\n".join(d) + "\n"


ARM64_OTHER = """\
.data
    .p2align 4
.globl go_d
go_d: .quad 6
    .zero 24
.globl wo
wo: .quad 7
    .zero 24
.globl abs_sym
.set abs_sym, 0x1234
.section .data$cd,"dw",discard,cd_d
.globl cd_d
cd_d: .quad 4
    .zero 24
.section .text$cd,"xr",discard,cd_f
.globl cd_f
cd_f: ret
.section .tls$B,"dw"
    .p2align 4
.globl tl_o
tl_o: .quad 8
    .zero 24
.text
.globl go_f
go_f: ret
"""
ARM64_LIBDEF = ".data\n.globl dso_d\ndso_d: .quad 9\n.text\n.globl dso_f\ndso_f: ret\n"
ARM64_TLSSUP = """\
.data
.globl _tls_index
_tls_index: .long 0
.section .tls,"dw"
.globl _tls_start
_tls_start: .byte 0
.section .tls$ZZZ,"dw"
.globl _tls_end
_tls_end: .byte 0
.section .rdata$T,"dr"
    .p2align 3
.globl _tls_used
_tls_used:
    .quad _tls_start, _tls_end, _tls_index, _tls_callbacks
    .long 0, 0
_tls_callbacks: .quad 0
"""


def arm64_cell_source(c):
    sym, a, t = c["sym"], c["addend"], c["rtype"]
    name = sym_name(sym, "arm64")
    e = expr(name, a)
    patches = []
    if c["fam"] == "insn":
        sec = ".text"
        field = ARM64_INSN[c["form"]].format(e=e)
    else:
        sec = SECTION_DIRECTIVE[c["place"]]
        how = FIELD["arm64"][t][1]
        field = {"abs": f".quad {e}", "abs32": f".long {e}", "rva": f".rva {e}",
                 "section": f".secidx {name}"}.get(how, f".long {e}")
        if how == "secrel":
            field, _ = secrel_directive(name, a, patches)
        if how in ("rel", "raw", "unsup"):
            patches.append(("type", "__fix0", ARM64[t]))
        if sym == "sec_d":
            patches.append(("secsym", "__fix0", how != "section"))
    ref = "site" if sym == "site" else name
    src = (arm64_definitions() + f"{sec}\n    .p2align 3\n    .quad {SIGNATURE:#x}\n"
           f"    .quad {ref}\nsite:\n__fix0:\n    {field}\n")
    width, how = (FIELD["arm64"].get(t, (4, "insn")) if c["fam"] == "field" else (4, "insn"))
    exp = None if how == "unsup" else (a & 0xFFFFFFFF if how == "raw" else 0)
    if sym == "abs_sym" and how in ("secrel", "section"):
        exp = None
    if sym in ("wu", "abs_sym") and how in ("rva", "rel"):
        exp = None  # outside the image: as on AMD64, no layout-independent value
    return src, exp, patches
