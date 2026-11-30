"""Dynamic shape of a linked ELF output (32- or 64-bit, either byte order,
REL or RELA records).

The shape is the set of kinds of dynamic records and synthetic sections a
link produced, independent of addresses and counts:

  KIND[:SYM]@WHERE   one per distinct dynamic relocation kind
      KIND   RELATIVE, IRELATIVE, COPY, GLOB_DAT, JUMP_SLOT, TPOFF, DTPMOD,
             DTPOFF, TLSDESC, SIZE, or SYM (any other symbolic type)
      SYM    S for the cell's target, the name for other symbols, absent for
             symbol-less records
      WHERE  got (a section named *got*: .got, .got.plt, .igot, or a
             writable .plt/.iplt as on PowerPC64), text (a
             read-only section: a text relocation) or data (other writable)
  CANON_PLT:S        the target is undefined in .dynsym with a non-zero value

With extras (the options axis, options.py) more tokens are added:

  FLAG:<SYMBOLIC|BIND_NOW|STATIC_TLS>, FLAG1:NOW   (flags)
      DT_FLAGS bits (or the DT_SYMBOLIC/DT_BIND_NOW tags), DF_1_NOW
  RELR                (relr)   a SHT_RELR section exists
  EXPORT:S[@@V|@V]    (export) the target is defined in .dynsym, with its
                      verdef version when not the base one
  HASH:<sysv|gnu>     (hash)   SHT_HASH / SHT_GNU_HASH present
  UNDEF:S             (undef)  the target is undefined in .dynsym

PLT and GOT use show up as JUMP_SLOT/GLOB_DAT/RELATIVE@got/IRELATIVE@got
records. Records against __tls_get_addr are left out: GNU ld keeps its PLT
entry after relaxing every call to it, which says nothing about the cell.
"""

IGNORED_SYMBOLS = {"__tls_get_addr", "___tls_get_addr"}

import struct

SHT_RELA, SHT_REL, SHT_DYNSYM, SHT_RELR = 4, 9, 11, 19
SHT_HASH, SHT_DYNAMIC, SHT_GNU_HASH = 5, 6, 0x6FFFFFF6
SHT_GNU_VERDEF, SHT_GNU_VERSYM = 0x6FFFFFFD, 0x6FFFFFFF
SHF_WRITE, SHF_ALLOC = 1, 2


class _Elf:
    def __init__(self, b):
        self.b = b
        self.is64 = b[4] == 2
        self.e = "<" if b[5] == 1 else ">"
        self.word = 8 if self.is64 else 4

    def u(self, fmt, off):
        return struct.unpack_from(self.e + fmt, self.b, off)


def _sections(f):
    b = f.b
    if f.is64:
        shoff, = f.u("Q", 0x28)
        shentsize, shnum, shstrndx = f.u("HHH", 0x3A)
        fmt = "IIQQQQIIQQ"
    else:
        shoff, = f.u("I", 0x20)
        shentsize, shnum, shstrndx = f.u("HHH", 0x2E)
        fmt = "IIIIIIIIII"
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, _, entsize = f.u(fmt, shoff + i * shentsize)
        secs.append(dict(name=name, type=typ, flags=flags, addr=addr, off=off, size=size,
                         link=link, entsize=entsize))
    if shnum:
        so = secs[shstrndx]["off"]
        for s in secs:
            end = b.index(b"\0", so + s["name"])
            s["name"] = b[so + s["name"]:end].decode("latin-1")
    return secs


def _strz(b, off):
    return b[off:b.index(b"\0", off)].decode("latin-1")


def _symbols(f, secs, idx):
    s = secs[idx]
    strtab = secs[s["link"]]["off"]
    out = []
    step = 24 if f.is64 else 16
    for o in range(s["off"], s["off"] + s["size"], step):
        if f.is64:
            name, info, other, shndx, value, size = f.u("IBBHQQ", o)
        else:
            name, value, size, info, other, shndx = f.u("IIIBBH", o)
        out.append((_strz(f.b, strtab + name), shndx, value))
    return out


def symbol_address(path, name):
    """Look up a defined symbol in the linked ELF's full symbol table."""
    with open(path, "rb") as stream:
        elf = _Elf(stream.read())
    sections = _sections(elf)
    for index, section in enumerate(sections):
        if section["type"] == 2:  # SHT_SYMTAB
            for symbol, shndx, value in _symbols(elf, sections, index):
                if symbol == name and shndx != 0:
                    return value
    return None


def _where(secs, addr):
    for s in secs:
        if s["flags"] & SHF_ALLOC and s["addr"] <= addr < s["addr"] + max(s["size"], 1) \
                and s["type"] != 8:
            if "got" in s["name"] or (s["name"] in (".plt", ".iplt") and s["flags"] & SHF_WRITE):
                return "got"
            return "data" if s["flags"] & SHF_WRITE else "text"
    for s in secs:  # NOBITS (.bss COPY targets, PowerPC64's .plt)
        if s["flags"] & SHF_ALLOC and s["addr"] <= addr < s["addr"] + max(s["size"], 1):
            if s["name"] in (".plt", ".iplt") and s["flags"] & SHF_WRITE:
                return "got"
            return "data" if s["flags"] & SHF_WRITE else "text"
    return "?"


def _verdefs(f, secs):
    """{version index: name} from .gnu.version_d."""
    out = {}
    for s in secs:
        if s["type"] != SHT_GNU_VERDEF:
            continue
        strtab = secs[s["link"]]["off"]
        o = s["off"]
        while True:
            _, _, ndx, cnt, _, aux, nxt = f.u("HHHHIII", o)
            if cnt:
                name, = f.u("I", o + aux)
                out[ndx] = _strz(f.b, strtab + name)
            if not nxt:
                break
            o += nxt
    return out


def _extras(f, secs, syms, target, extra):
    tokens = set()
    if "relr" in extra and any(s["type"] == SHT_RELR for s in secs):
        tokens.add("RELR")
    if "hash" in extra:
        for s in secs:
            if s["type"] == SHT_HASH:
                tokens.add("HASH:sysv")
            elif s["type"] == SHT_GNU_HASH:
                tokens.add("HASH:gnu")
    if "flags" in extra:
        w = f.word
        for s in secs:
            if s["type"] != SHT_DYNAMIC:
                continue
            for o in range(s["off"], s["off"] + s["size"], 2 * w):
                tag, val = f.u("qQ" if f.is64 else "iI", o)
                if tag == 0:
                    break
                if tag == 30:  # DT_FLAGS
                    # DF_TEXTREL is left out: LLD sets it for any -z notext
                    # link; text relocations show as @text tokens.
                    for bit, n in ((2, "SYMBOLIC"), (8, "BIND_NOW"), (16, "STATIC_TLS")):
                        if val & bit:
                            tokens.add("FLAG:" + n)
                elif tag in (16, 24):
                    tokens.add("FLAG:" + {16: "SYMBOLIC", 24: "BIND_NOW"}[tag])
                elif tag == 0x6FFFFFFB and val & 1:  # DT_FLAGS_1, DF_1_NOW
                    tokens.add("FLAG1:NOW")
    if "export" in extra or "undef" in extra:
        versym = next((s for s in secs if s["type"] == SHT_GNU_VERSYM), None)
        names = _verdefs(f, secs) if versym else {}
        for idx, table in syms.items():
            for i, (name, shndx, value) in enumerate(table):
                if name != target:
                    continue
                if shndx == 0:
                    if "undef" in extra:
                        tokens.add("UNDEF:S")
                    continue
                if "export" not in extra:
                    continue
                tag = ""
                if versym and versym["link"] == idx:
                    v, = f.u("H", versym["off"] + 2 * i)
                    if (v & 0x7FFF) in names and (v & 0x7FFF) > 1:
                        tag = ("@" if v & 0x8000 else "@@") + names[v & 0x7FFF]
                tokens.add("EXPORT:S" + tag)
    return tokens


def shape(path, target, dyn_types, extra=frozenset()):
    try:
        b = open(path, "rb").read()
    except OSError:
        return None
    if b[:4] != b"\x7fELF" or b[4] not in (1, 2) or b[5] not in (1, 2):
        return None
    f = _Elf(b)
    secs = _sections(f)
    syms = {}
    tokens = set()
    for i, s in enumerate(secs):
        if s["type"] == SHT_DYNSYM:
            syms[i] = _symbols(f, secs, i)
            for name, shndx, value in syms[i]:
                if name == target and shndx == 0 and value:
                    tokens.add("CANON_PLT:S")
    w = f.word
    for s in secs:
        if s["type"] in (SHT_RELA, SHT_REL) and s["flags"] & SHF_ALLOC:
            table = syms.get(s["link"], [])
            step = (3 if s["type"] == SHT_RELA else 2) * w
            for o in range(s["off"], s["off"] + s["size"], step):
                off, info = f.u("QQ" if f.is64 else "II", o)
                if f.is64:
                    typ, si = info & 0xFFFFFFFF, info >> 32
                else:
                    typ, si = info & 0xFF, info >> 8
                kind = dyn_types.get(typ, "SYM")
                if kind == "NONE":
                    continue
                name = table[si][0] if 0 < si < len(table) else ""
                if name in IGNORED_SYMBOLS:
                    continue
                tag = "" if not name else ":S" if name == target else ":" + name
                tokens.add(f"{kind}{tag}@{_where(secs, off)}")
        elif s["type"] == SHT_RELR:
            base = 0
            bits = 8 * w
            for o in range(s["off"], s["off"] + s["size"], w):
                v, = f.u("Q" if f.is64 else "I", o)
                if v & 1 == 0:
                    tokens.add(f"RELATIVE@{_where(secs, v)}")
                    base = v + w
                else:
                    for bit in range(1, bits):
                        if v >> bit & 1:
                            tokens.add(f"RELATIVE@{_where(secs, base + (bit - 1) * w)}")
                    base += (bits - 1) * w
    if extra:
        tokens |= _extras(f, secs, syms, target, extra)
    return ",".join(sorted(tokens))


def diff(ref, got):
    """'+X -Y' tokens bald has extra (+) or lacks (-) against the reference."""
    a = set(ref.split(",")) - {""}
    b = set(got.split(",")) - {""}
    return " ".join(["+" + t for t in sorted(b - a)] + ["-" + t for t in sorted(a - b)])
