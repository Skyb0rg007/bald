"""Dynamic shape of a linked ELF64 little-endian output.

The shape is the set of kinds of dynamic records and synthetic sections a
link produced, independent of addresses and counts:

  KIND[:SYM]@WHERE   one per distinct dynamic relocation kind
      KIND   RELATIVE, IRELATIVE, COPY, GLOB_DAT, JUMP_SLOT, TPOFF, DTPMOD,
             DTPOFF, TLSDESC, SIZE, or SYM (any other symbolic type)
      SYM    S for the cell's target, the name for other symbols, absent for
             symbol-less records
      WHERE  got (a section named *got*: .got, .got.plt, .igot), text (a
             read-only section: a text relocation) or data (other writable)
  CANON_PLT:S        the target is undefined in .dynsym with a non-zero value

PLT and GOT use show up as JUMP_SLOT/GLOB_DAT/RELATIVE@got/IRELATIVE@got
records. Records against __tls_get_addr are left out: GNU ld keeps its PLT
entry after relaxing every call to it, which says nothing about the cell.
"""

IGNORED_SYMBOLS = {"__tls_get_addr"}

import struct

SHT_RELA, SHT_DYNSYM, SHT_RELR = 4, 11, 19
SHF_WRITE, SHF_ALLOC = 1, 2


def _sections(b):
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, _, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", b, shoff + i * shentsize)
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


def _symbols(b, secs, idx):
    s = secs[idx]
    strtab = secs[s["link"]]["off"]
    out = []
    for o in range(s["off"], s["off"] + s["size"], 24):
        name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, o)
        out.append((_strz(b, strtab + name), shndx, value))
    return out


def _where(secs, addr):
    for s in secs:
        if s["flags"] & SHF_ALLOC and s["addr"] <= addr < s["addr"] + max(s["size"], 1) \
                and s["type"] != 8:
            if "got" in s["name"]:
                return "got"
            return "data" if s["flags"] & SHF_WRITE else "text"
    for s in secs:  # NOBITS (.bss COPY targets)
        if s["flags"] & SHF_ALLOC and s["addr"] <= addr < s["addr"] + max(s["size"], 1):
            return "data" if s["flags"] & SHF_WRITE else "text"
    return "?"


def shape(path, target, dyn_types):
    try:
        b = open(path, "rb").read()
    except OSError:
        return None
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        return None
    secs = _sections(b)
    syms = {}
    tokens = set()
    for i, s in enumerate(secs):
        if s["type"] == SHT_DYNSYM:
            syms[i] = _symbols(b, secs, i)
            for name, shndx, value in syms[i]:
                if name == target and shndx == 0 and value:
                    tokens.add("CANON_PLT:S")
    for s in secs:
        if s["type"] == SHT_RELA and s["flags"] & SHF_ALLOC:
            table = syms.get(s["link"], [])
            for o in range(s["off"], s["off"] + s["size"], 24):
                off, info, _ = struct.unpack_from("<QQq", b, o)
                typ, si = info & 0xFFFFFFFF, info >> 32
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
            for o in range(s["off"], s["off"] + s["size"], 8):
                w, = struct.unpack_from("<Q", b, o)
                if w & 1 == 0:
                    tokens.add(f"RELATIVE@{_where(secs, w)}")
                    base = w + 8
                else:
                    for bit in range(1, 64):
                        if w >> bit & 1:
                            tokens.add(f"RELATIVE@{_where(secs, base + (bit - 1) * 8)}")
                    base += 63 * 8
    return ",".join(sorted(tokens))


def diff(ref, got):
    """'+X -Y' tokens bald has extra (+) or lacks (-) against the reference."""
    a = set(ref.split(",")) - {""}
    b = set(got.split(",")) - {""}
    return " ".join(["+" + t for t in sorted(b - a)] + ["-" + t for t in sorted(a - b)])
