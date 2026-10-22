"""Structural shape of a linked PE image (PE32 or PE32+), the PE analogue
of reloc-grid's elfshape.py.

The shape is a set of tokens, independent of addresses and counts:

  BASE:<KIND>@<WHERE>  one per kind of base relocation (HIGHLOW, DIR64,
                       HIGH, LOW, ...) and the kind of section of its site:
                       text (executable), rdata (read-only), data (writable)
  IMP:<dll>!<name>     an imported name (dll lower-cased; #<n> for ordinals)
  EXP:<name>           an exported name (ordinal-only exports as #<n>)
  TLS                  a TLS directory
  RELSTRIP             IMAGE_FILE_RELOCS_STRIPPED
  DYNBASE              IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE

Imports of kernel32.dll, and the cell DLL's own exports (observe,
cell_expected), are the harness's and are left out.
"""

import struct

BASE_KINDS = {1: "HIGH", 2: "LOW", 3: "HIGHLOW", 4: "HIGHADJ", 10: "DIR64"}
HARNESS_EXPORTS = {"observe", "cell_expected"}


def _strz(b, off):
    end = b.index(b"\0", off)
    return b[off:end].decode("latin-1")


class _Pe:
    def __init__(self, b):
        self.b = b
        pe = struct.unpack_from("<I", b, 0x3C)[0]
        if b[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not PE")
        self.machine, nsec, _, _, _, optsize, self.chars = struct.unpack_from("<HHIIIHH", b, pe + 4)
        opt = pe + 24
        magic, = struct.unpack_from("<H", b, opt)
        self.pe32plus = magic == 0x20B
        self.dllchars, = struct.unpack_from("<H", b, opt + 70)
        ddoff = opt + (112 if self.pe32plus else 96)
        ndd, = struct.unpack_from("<I", b, ddoff - 4)
        self.dirs = [struct.unpack_from("<II", b, ddoff + 8 * i) for i in range(min(ndd, 16))]
        self.secs = []
        so = opt + optsize
        for i in range(nsec):
            name, vsize, va, rawsize, rawptr = struct.unpack_from("<8sIIII", b, so + 40 * i)
            chars, = struct.unpack_from("<I", b, so + 40 * i + 36)
            self.secs.append(dict(name=name.rstrip(b"\0").decode("latin-1"), vsize=vsize, va=va,
                                  rawsize=rawsize, rawptr=rawptr, chars=chars))

    def sec_of(self, rva):
        for s in self.secs:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
                return s
        return None

    def off(self, rva):
        s = self.sec_of(rva)
        if s is None or rva - s["va"] >= s["rawsize"]:
            return None
        return s["rawptr"] + rva - s["va"]

    def where(self, rva):
        s = self.sec_of(rva)
        if s is None:
            return "?"
        if s["chars"] & 0x20000000:
            return "text"
        if s["chars"] & 0x80000000:
            return "data"
        return "rdata"

    def directory(self, i):
        return self.dirs[i] if i < len(self.dirs) else (0, 0)


def shape(path):
    try:
        b = open(path, "rb").read()
        p = _Pe(b)
    except (OSError, ValueError, struct.error, IndexError):
        return None
    t = set()
    try:
        _base_relocs(p, t)
        _imports(p, t)
        _exports(p, t)
    except (struct.error, ValueError, IndexError):
        t.add("UNREADABLE")
    if p.directory(9)[0]:
        t.add("TLS")
    if p.chars & 1:
        t.add("RELSTRIP")
    if p.dllchars & 0x40:
        t.add("DYNBASE")
    return ",".join(sorted(t))


def _base_relocs(p, t):
    rva, size = p.directory(5)
    if not rva:
        return
    o = p.off(rva)
    end = o + size
    while o is not None and o + 8 <= end:
        page, bsize = struct.unpack_from("<II", p.b, o)
        if bsize < 8:
            break
        for e in range(o + 8, o + bsize, 2):
            v, = struct.unpack_from("<H", p.b, e)
            kind = v >> 12
            if kind == 0:
                continue
            t.add(f"BASE:{BASE_KINDS.get(kind, kind)}@{p.where(page + (v & 0xFFF))}")
        o += bsize


def _imports(p, t):
    rva, _ = p.directory(1)
    if not rva:
        return
    o = p.off(rva)
    ptr = 8 if p.pe32plus else 4
    flag = 1 << (ptr * 8 - 1)
    while o is not None:
        ilt, _, _, name, iat = struct.unpack_from("<IIIII", p.b, o)
        if not name and not iat:
            break
        dll = _strz(p.b, p.off(name)).lower()
        lo = p.off(ilt or iat)
        while lo is not None:
            v, = struct.unpack_from("<Q" if ptr == 8 else "<I", p.b, lo)
            if not v:
                break
            n = f"#{v & 0xFFFF}" if v & flag else _strz(p.b, p.off(v & 0x7FFFFFFF) + 2)
            if dll != "kernel32.dll":
                t.add(f"IMP:{dll}!{n}")
            lo += ptr
        o += 20


def _exports(p, t):
    rva, _ = p.directory(0)
    if not rva:
        return
    o = p.off(rva)
    base, nfun, nname, funcs, names, ords = struct.unpack_from("<IIIIII", p.b, o + 16)
    named = set()
    for i in range(nname):
        nrva, = struct.unpack_from("<I", p.b, p.off(names) + 4 * i)
        ordi, = struct.unpack_from("<H", p.b, p.off(ords) + 2 * i)
        named.add(ordi)
        n = _strz(p.b, p.off(nrva))
        if n.lstrip("_").split("@")[0] not in HARNESS_EXPORTS:
            t.add(f"EXP:{n}")
    for i in range(nfun):
        f, = struct.unpack_from("<I", p.b, p.off(funcs) + 4 * i)
        if f and i not in named:
            t.add(f"EXP:#{base + i}")


def diff(ref, got):
    """'+X -Y' tokens bald has extra (+) or lacks (-) against the reference."""
    a = set((ref or "").split(",")) - {""}
    b = set((got or "").split(",")) - {""}
    return " ".join(["+" + x for x in sorted(b - a)] + ["-" + x for x in sorted(a - b)])
