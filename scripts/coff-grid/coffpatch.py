"""Post-assembly edits of a COFF object's relocations.

Neither llvm-mc nor GNU as writes every relocation type by name (no
IMAGE_REL_AMD64_REL32_1..5, ABSOLUTE or the unsupported types), and llvm-mc
names a local label rather than its section symbol. A cell marks a field
with a label `__fix<N>` (a static symbol at the field) and asks for:

  ("type", label, code)    set the relocation's type to `code`
  ("addend", label, n)     add n to the implicit addend in a 4-byte field
                           (llvm-mc rejects `.secrel32 sym-8`)
  ("secsym", label, add)   point the relocation at the section symbol of the
                           section that defines its current symbol; with
                           add=True the symbol's offset is added to the
                           implicit addend in the field (a 4- or 8-byte field)
"""

import struct

SYMBOL_SIZE = 18
RELOC_SIZE = 10


def _name(b, off, strtab):
    raw = b[off:off + 8]
    if raw[:4] == b"\0\0\0\0":
        so, = struct.unpack_from("<I", raw, 4)
        end = b.index(b"\0", strtab + so)
        return b[strtab + so:end].decode("latin-1")
    return raw.rstrip(b"\0").decode("latin-1")


def _symbols(b):
    symoff, nsyms = struct.unpack_from("<II", b, 8)
    strtab = symoff + nsyms * SYMBOL_SIZE
    syms = []
    i = 0
    while i < nsyms:
        o = symoff + i * SYMBOL_SIZE
        value, secnum, typ, cls, naux = struct.unpack_from("<IhHBB", b, o + 8)
        syms.append(dict(index=i, name=_name(b, o, strtab), value=value, sec=secnum, cls=cls,
                         off=o))
        i += 1 + naux
    return syms


def _sections(b):
    nsec, = struct.unpack_from("<H", b, 2)
    opt, = struct.unpack_from("<H", b, 16)
    base = 20 + opt
    out = []
    for i in range(nsec):
        o = base + i * 40
        _, _, _, rawsize, rawptr, relptr, _, nrel, _, chars = struct.unpack_from(
            "<8sIIIIIIHHI", b, o)
        out.append(dict(rawptr=rawptr, relptr=relptr, nrel=nrel, chars=chars))
    return out


def patch(path, patches):
    b = bytearray(open(path, "rb").read())
    syms = _symbols(b)
    secs = _sections(b)
    by_name = {s["name"]: s for s in syms}
    for op, label, arg in patches:
        lab = by_name.get(label)
        if lab is None:
            raise ValueError(f"no label {label}")
        sec = secs[lab["sec"] - 1]
        rel = None
        for r in range(sec["nrel"]):
            ro = sec["relptr"] + r * RELOC_SIZE
            va, = struct.unpack_from("<I", b, ro)
            if va == lab["value"]:
                rel = ro
                break
        if rel is None:
            raise ValueError(f"no relocation at {label}")
        if op == "type":
            struct.pack_into("<H", b, rel + 8, arg)
        elif op == "addend":
            fo = sec["rawptr"] + lab["value"]
            old, = struct.unpack_from("<i", b, fo)
            struct.pack_into("<i", b, fo, (old + arg + (1 << 31)) % (1 << 32) - (1 << 31))
        elif op == "secsym":
            si, = struct.unpack_from("<I", b, rel + 4)
            target = next(s for s in syms if s["index"] == si)
            if target["sec"] <= 0:
                raise ValueError(f"{label}: target {target['name']} has no section")
            secsym = next(s for s in syms if s["sec"] == target["sec"] and s["cls"] == 3
                          and s["value"] == 0 and s["name"].startswith("."))
            struct.pack_into("<I", b, rel + 4, secsym["index"])
            if arg:
                rtype, = struct.unpack_from("<H", b, rel + 8)
                fo = sec["rawptr"] + lab["value"]
                width = 8 if (rtype, _machine(b)) in ((1, 0x8664), (14, 0xAA64)) else 4
                fmt = "<q" if width == 8 else "<i"
                old, = struct.unpack_from(fmt, b, fo)
                new = old + target["value"]
                if width == 4:
                    new = (new + (1 << 31)) % (1 << 32) - (1 << 31)
                struct.pack_into(fmt, b, fo, new)
        else:
            raise ValueError(op)
    open(path, "wb").write(bytes(b))


def _machine(b):
    m, = struct.unpack_from("<H", b, 0)
    return m
