"""Static evaluation of an ARM64 grid cell's linked image (no runner).

The cell put `.quad SIGNATURE`, `.quad <target>` (an ADDR64 word, `ref`) and
the relocated field after it. evaluate() finds them and decodes the field
into the target address it encodes, less `ref` and the addend: 0 when the
field is right. It returns "RUN:<hex>" like a run, so the oracle and triage
are the same as for the machines that run.
"""

import struct

import coff_cells
import peshape

M64 = (1 << 64) - 1


def _sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def _sext_any(v):
    """A 64-bit address difference as a signed Python int."""
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def evaluate(path, cell):
    try:
        b = open(path, "rb").read()
        p = peshape._Pe(b)
    except (OSError, ValueError, struct.error):
        return "RUN:UNREADABLE"
    o = b.find(struct.pack("<Q", coff_cells.SIGNATURE))
    if o < 0:
        return "RUN:NOSIG"
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    base, = struct.unpack_from("<Q", b, pe + 24 + 24)
    sec = next(s for s in p.secs if s["rawptr"] <= o < s["rawptr"] + s["rawsize"])
    site = base + sec["va"] + (o - sec["rawptr"]) + 16
    ref, = struct.unpack_from("<Q", b, o + 8)
    f = o + 16
    a = cell["addend"]
    t = cell["rtype"]
    w32, = struct.unpack_from("<I", b, f)

    def secoff(va):
        s = p.sec_of((va - base) & M64)
        return None if s is None else (va - base - s["va"])

    def secidx(va):
        rva = (va - base) & M64
        for i, s in enumerate(p.secs):
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
                return i + 1
        return 0

    if cell["fam"] == "field":
        how = coff_cells.FIELD["arm64"][t][1]
        # 32-bit fields: the value the field must hold, and its range; a
        # linked field whose true value is out of range is "TRUNC" (the
        # linker wrote it truncated instead of refusing).
        true = {"abs32": (ref + a, -(1 << 31), 1 << 32),
                "rva": (ref + a - base, -(1 << 31), 1 << 32),
                "rel": (ref + a - site - 4, -(1 << 31), 1 << 31)}.get(how)
        if true is not None:
            val, lo, hi = true
            if not lo <= _sext_any(val) < hi:
                return "RUN:TRUNC"
            return "RUN:%x" % ((w32 - val) & 0xFFFFFFFF)
        if how == "abs":
            v = struct.unpack_from("<Q", b, f)[0] - a - ref
        elif how == "secrel":
            so = secoff(ref)
            v = (w32 - a - (so if so is not None else 0)) & 0xFFFFFFFF
        elif how == "section":
            v = (w32 & 0xFFFF) - secidx(ref)
        else:
            v = w32
        return "RUN:%x" % (v & M64)
    form = cell["form"]
    target = (ref + a) & M64
    if form == "adrp":
        imm = _sext(((w32 >> 5) & 0x7FFFF) << 2 | ((w32 >> 29) & 3), 21)
        if w32 & 0x9F000000 != 0x90000000:
            return "RUN:NOTADRP:%08x" % w32
        v = ((site & ~0xFFF) + (imm << 12)) - (target & ~0xFFF)
    elif form == "adr":
        imm = _sext(((w32 >> 5) & 0x7FFFF) << 2 | ((w32 >> 29) & 3), 21)
        if w32 & 0x9F000000 != 0x10000000:
            return "RUN:NOTADR:%08x" % w32
        v = site + imm - target
    elif form == "add_lo12":
        v = ((w32 >> 10) & 0xFFF) - (target & 0xFFF)
    elif form == "ldr_lo12":
        v = (((w32 >> 10) & 0xFFF) << 3) - (target & 0xFFF)
    elif form in ("bl", "b"):
        v = site + _sext(w32 & 0x3FFFFFF, 26) * 4 - ref
    elif form in ("bcond", "cbz"):
        v = site + _sext((w32 >> 5) & 0x7FFFF, 19) * 4 - ref
    elif form == "tbz":
        v = site + _sext((w32 >> 5) & 0x3FFF, 14) * 4 - ref
    elif form.startswith("secrel"):
        so = secoff(ref)
        so = (so if so is not None else 0) + a
        imm = (w32 >> 10) & 0xFFF
        if form == "secrel_lo12a":
            v = imm - (so & 0xFFF)
        elif form == "secrel_hi12a":
            v = imm - ((so >> 12) & 0xFFF)
        else:
            v = (imm << 3) - (so & 0xFFF)
    else:
        return "RUN:FORM?"
    return "RUN:%x" % (v & M64)
