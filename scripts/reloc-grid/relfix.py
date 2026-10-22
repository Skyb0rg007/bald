"""Implicit addends for `.reloc` on REL targets (i386, 32-bit ARM).

GNU as writes a `.reloc` field inconsistently on REL targets: against a
symbol defined in the same object it stores S + A (or S + A - P), against
an undefined one A, and against a local label it switches to the section
symbol (whose field must then hold the label's offset plus A). llvm-mc 18
drops the addend altogether. The cells therefore label each `.reloc` site
and `patch()` rewrites its field after assembly: the intended addend, plus
the label's offset when the record names a section symbol.
"""

import struct

SHT_SYMTAB, SHT_REL = 2, 9
STT_SECTION = 3


def _read(b):
    e = "<" if b[5] == 1 else ">"
    shoff, = struct.unpack_from(e + "I", b, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", b, 0x2E)
    secs = []
    for i in range(shnum):
        f = struct.unpack_from(e + "IIIIIIIIII", b, shoff + i * shentsize)
        secs.append(dict(name=f[0], type=f[1], off=f[4], size=f[5], link=f[6], info=f[7]))
    syms = []
    for s in secs:
        if s["type"] == SHT_SYMTAB:
            stro = secs[s["link"]]["off"]
            for o in range(s["off"], s["off"] + s["size"], 16):
                name, value, size, info, other, shndx = struct.unpack_from(e + "IIIBBH", b, o)
                end = b.index(b"\0", stro + name)
                syms.append(dict(name=b[stro + name:end].decode(), value=value, shndx=shndx,
                                 type=info & 15))
    return e, secs, syms


def patch(path, sites, encode=None):
    """sites: [(label, target, addend, width)]. Rewrites the field of the
    record at each label. `encode(old_bytes, value)` places the addend in an
    instruction field instead (default: a little/big-endian data word)."""
    b = bytearray(open(path, "rb").read())
    e, secs, syms = _read(b)
    by_name = {s["name"]: s for s in syms if s["name"]}
    for label, target, addend, width in sites:
        lab = by_name.get(label)
        if lab is None:
            continue
        for s in secs:
            if s["type"] != SHT_REL or s["info"] != lab["shndx"]:
                continue
            data = secs[s["info"]]["off"]
            for o in range(s["off"], s["off"] + s["size"], 8):
                off, info = struct.unpack_from(e + "II", b, o)
                if off != lab["value"]:
                    continue
                sym = syms[info >> 8] if info >> 8 < len(syms) else None
                value = addend
                if sym and sym["type"] == STT_SECTION:
                    t = by_name.get(target)
                    value += t["value"] if t else 0
                at = data + off
                if encode:
                    old = bytes(b[at:at + width])
                    b[at:at + width] = encode(old, value)
                else:
                    fmt = {1: "b", 2: "h", 4: "i"}[width]
                    lo, hi = -(1 << (8 * width - 1)), 1 << (8 * width)
                    v = value if lo <= value < hi else value & ((1 << 8 * width) - 1)
                    if v >= 1 << (8 * width - 1):
                        v -= 1 << (8 * width)
                    struct.pack_into(e + fmt, b, at, v)
                break
    open(path, "wb").write(b)
