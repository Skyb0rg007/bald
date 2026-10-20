"""Address-independent facts about an ELF file, for comparing two linkers.

Two correct linkers rarely agree on addresses, padding or section order, so
byte or `readelf` diffs drown in noise. `facts(path)` instead returns named
categories of layout-independent properties: the section set with types and
flags, segment shapes and which sections they hold, dynamic tags, symbol
bindings and versions, symbol values relative to their section, dynamic
relocation types per symbol, and the bytes of non-allocated metadata sections.
`compare(a, b)` reports, per category, what only one side has.

Only the standard library is used, so the lld lit shim can import it without
a dependency resolve per invocation.
"""

import struct
from collections import Counter

SHT = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH",
    6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL", 10: "SHLIB", 11: "DYNSYM",
    14: "INIT_ARRAY", 15: "FINI_ARRAY", 16: "PREINIT_ARRAY", 17: "GROUP",
    18: "SYMTAB_SHNDX", 19: "RELR", 0x6FFFFFF5: "GNU_ATTRIBUTES",
    0x6FFFFFF6: "GNU_HASH", 0x6FFFFFFD: "GNU_verdef", 0x6FFFFFFE: "GNU_verneed",
    0x6FFFFFFF: "GNU_versym", 0x6FFF4C00: "LLVM_ODRTAB",
    0x6FFF4C01: "LLVM_LINKER_OPTIONS", 0x6FFF4C03: "LLVM_ADDRSIG",
    0x6FFF4C04: "LLVM_DEPENDENT_LIBRARIES", 0x6FFF4C05: "LLVM_SYMPART",
    0x6FFF4C09: "LLVM_BB_ADDR_MAP", 0x6FFF4C0A: "LLVM_OFFLOADING",
    0x6FFF4C0B: "LLVM_LTO", 0x40000014: "CREL",
}
PT = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 5: "SHLIB",
    6: "PHDR", 7: "TLS", 0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO", 0x6474E553: "GNU_PROPERTY", 0x6474E554: "GNU_SFRAME",
    0x65A3DBE6: "OPENBSD_RANDOMIZE", 0x65A3DBE7: "OPENBSD_WXNEEDED",
    0x65A41BE6: "OPENBSD_BOOTDATA", 0x70000000: "LOPROC+0", 0x70000001: "LOPROC+1",
    0x70000002: "LOPROC+2", 0x70000003: "LOPROC+3",
}
SHF = [(0x1, "W"), (0x2, "A"), (0x4, "X"), (0x10, "M"), (0x20, "S"),
       (0x40, "I"), (0x80, "L"), (0x100, "O"), (0x200, "G"), (0x400, "T"),
       (0x800, "C"), (0x80000000, "E"), (0x200000, "R")]
DT_STRING = {1: "NEEDED", 14: "SONAME", 15: "RPATH", 29: "RUNPATH",
             0x7FFFFFFD: "AUXILIARY", 0x7FFFFFFF: "FILTER"}
DT_VALUE = {30: "FLAGS", 0x6FFFFFFB: "FLAGS_1", 24: "BIND_NOW", 22: "TEXTREL",
            16: "SYMBOLIC"}
STB = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
STT = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE",
       5: "COMMON", 6: "TLS", 10: "IFUNC"}
STV = {0: "DEFAULT", 1: "INTERNAL", 2: "HIDDEN", 3: "PROTECTED"}
# Symbols each linker defines on its own terms; compared in their own category.
LINKER_SYMBOLS = {
    "_DYNAMIC", "_GLOBAL_OFFSET_TABLE_", ".TOC.", "__bss_start", "_end", "end",
    "_edata", "edata", "_etext", "etext", "__ehdr_start", "__dso_handle",
    "_gp", "_gp_disp", "__global_pointer$", "__executable_start",
    "__init_array_start", "__init_array_end", "__fini_array_start",
    "__fini_array_end", "__preinit_array_start", "__preinit_array_end",
    "__rela_iplt_start", "__rela_iplt_end", "__rel_iplt_start",
    "__rel_iplt_end", "_TLS_MODULE_BASE_", "__tls_get_addr", "_SDA_BASE_",
}
# Sections only one of the linkers writes by design.
LINKER_SECTIONS = {".comment", ".relro_padding"}
# Contents that legitimately differ between two linkers.
SKIP_CONTENTS = (".comment", ".symtab", ".strtab", ".shstrtab", ".debug",
                 ".zdebug", ".note.gnu.build-id", ".llvm_addrsig", ".rel",
                 ".crel", ".gnu_debuglink", ".symtab_shndx", ".group")


class NotElf(Exception):
    pass


class Elf:
    def __init__(self, data):
        if data[:4] != b"\x7fELF":
            raise NotElf()
        self.data = data
        self.is64 = data[4] == 2
        self.e = "<" if data[5] == 1 else ">"
        if self.is64:
            hdr = struct.unpack_from(self.e + "HHIQQQIHHHHHH", data, 16)
        else:
            hdr = struct.unpack_from(self.e + "HHIIIIIHHHHHH", data, 16)
        (self.type, self.machine, _, self.entry, self.phoff, self.shoff,
         self.flags, _, self.phentsize, self.phnum, self.shentsize,
         self.shnum, self.shstrndx) = hdr
        self.osabi = data[7]
        self.sections = self._sections()
        self.segments = self._segments()

    def u(self, fmt, off):
        return struct.unpack_from(self.e + fmt, self.data, off)

    def _sections(self):
        if not self.shoff:
            return []
        shnum, shstrndx = self.shnum, self.shstrndx
        fmt = "IIQQQQIIQQ" if self.is64 else "IIIIIIIIII"
        first = self.u(fmt, self.shoff)
        if shnum == 0:
            shnum = first[5]
        if shstrndx == 0xFFFF:
            shstrndx = first[7]
        out = []
        for i in range(shnum):
            (name, typ, flags, addr, off, size, link, info, align,
             entsize) = self.u(fmt, self.shoff + i * self.shentsize)
            out.append(dict(idx=i, name_off=name, type=typ, flags=flags,
                            addr=addr, offset=off, size=size, link=link,
                            info=info, align=align, entsize=entsize))
        strtab = out[shstrndx] if shstrndx < len(out) else None
        for s in out:
            s["name"] = self.cstr(strtab["offset"] + s["name_off"]) if strtab else ""
        return out

    def _segments(self):
        out = []
        for i in range(self.phnum):
            off = self.phoff + i * self.phentsize
            if self.is64:
                (typ, flags, offset, vaddr, paddr, filesz, memsz,
                 align) = self.u("IIQQQQQQ", off)
            else:
                (typ, offset, vaddr, paddr, filesz, memsz, flags,
                 align) = self.u("IIIIIIII", off)
            out.append(dict(type=typ, flags=flags, offset=offset, vaddr=vaddr,
                            paddr=paddr, filesz=filesz, memsz=memsz,
                            align=align))
        return out

    def cstr(self, off):
        end = self.data.find(b"\0", off)
        if end < 0:
            end = len(self.data)
        return self.data[off:end].decode("utf-8", "replace")

    def body(self, s):
        if s["type"] == 8:
            return b""
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def symbols(self, s):
        strtab = self.sections[s["link"]]
        size = 24 if self.is64 else 16
        out = []
        for i in range(s["size"] // size):
            off = s["offset"] + i * size
            if self.is64:
                name, info, other, shndx, value, sz = self.u("IBBHQQ", off)
            else:
                name, value, sz, info, other, shndx = self.u("IIIBBH", off)
            out.append(dict(name=self.cstr(strtab["offset"] + name),
                            bind=info >> 4, type=info & 15, vis=other & 3,
                            other=other & ~3, shndx=shndx, value=value,
                            size=sz))
        return out

    def section_name(self, idx):
        if idx == 0:
            return "UND"
        if idx == 0xFFF1:
            return "ABS"
        if idx == 0xFFF2:
            return "COMMON"
        if idx >= 0xFF00:
            return f"SHN_{idx:#x}"
        if idx < len(self.sections):
            return self.sections[idx]["name"]
        return f"BAD_{idx}"

    def versions(self):
        """Version index -> name, from verdef and verneed."""
        names = {}
        for s in self.sections:
            strtab = self.sections[s["link"]] if s["link"] < len(self.sections) else None
            if strtab is None:
                continue
            base = s["offset"]
            if s["type"] == 0x6FFFFFFD:
                off = base
                for _ in range(s["info"]):
                    _, flags, ndx, cnt, _, aux, nxt = self.u("HHHHIII", off)
                    if cnt:
                        name = self.u("I", off + aux)[0]
                        names[ndx] = self.cstr(strtab["offset"] + name)
                    if not nxt:
                        break
                    off += nxt
            elif s["type"] == 0x6FFFFFFE:
                off = base
                for _ in range(s["info"]):
                    _, cnt, file, aux, nxt = self.u("HHIII", off)
                    lib = self.cstr(strtab["offset"] + file)
                    a = off + aux
                    for _ in range(cnt):
                        _, _, other, name, anext = self.u("IHHII", a)
                        names[other & 0x7FFF] = (
                            self.cstr(strtab["offset"] + name) + "(" + lib + ")")
                        if not anext:
                            break
                        a += anext
                    if not nxt:
                        break
                    off += nxt
        return names

    def relocations(self, s):
        """(offset, type, symbol index, addend) per record."""
        size = s["entsize"] or (
            (24 if s["type"] == 4 else 16) if self.is64 else
            (12 if s["type"] == 4 else 8))
        out = []
        for i in range(s["size"] // size if size else 0):
            off = s["offset"] + i * size
            if self.is64:
                if s["type"] == 4:
                    r_off, r_info, add = self.u("QQq", off)
                else:
                    (r_off, r_info), add = self.u("QQ", off), None
                sym, typ = r_info >> 32, r_info & 0xFFFFFFFF
                if self.machine == 8:  # MIPS64 packs three types
                    sym, typ = r_info & 0xFFFFFFFF, r_info >> 32
            else:
                if s["type"] == 4:
                    r_off, r_info, add = self.u("IIi", off)
                else:
                    (r_off, r_info), add = self.u("II", off), None
                sym, typ = r_info >> 8, r_info & 0xFF
            out.append((r_off, typ, sym, add))
        return out


def flag_string(flags):
    text = "".join(c for bit, c in SHF if flags & bit)
    rest = flags & ~sum(bit for bit, _ in SHF)
    return text + (f"+{rest:#x}" if rest else "")


def section_type(t):
    return SHT.get(t, f"{t:#x}")


def _containing(elf, value):
    for s in elf.sections:
        if s["flags"] & 2 and s["addr"] <= value < s["addr"] + max(s["size"], 1):
            return s
    return None


def facts(path, max_bytes=256 << 20):
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        return {"error": [f"larger than {max_bytes} bytes"]}
    elf = Elf(data)
    every = [s for s in elf.sections if s["idx"] and s["type"] != 0]
    # Whether an empty output section is kept is layout policy; symbols that
    # pointed into one are still compared below.
    secs = [s for s in every if (s["size"] or s["type"] in (6, 11, 2, 3))
            and s["name"] not in LINKER_SECTIONS]
    by_name = {}
    for s in secs:
        by_name.setdefault(s["name"], s)
    out = {}
    kind = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(elf.type, elf.type)
    out["header"] = [
        f"class={'64' if elf.is64 else '32'} data={'LE' if elf.e == '<' else 'BE'}",
        f"type={kind}", f"machine={elf.machine}", f"flags={elf.flags:#x}",
        f"osabi={elf.osabi}", f"entry={'set' if elf.entry else 'zero'}",
    ]
    out["empty-sections"] = sorted(s["name"] for s in every if s not in secs)
    out["sections"] = sorted(
        f"{s['name']} {section_type(s['type'])} {flag_string(s['flags'])}"
        + (f" entsize={s['entsize']}" if s["entsize"] else "")
        for s in secs)

    def linked(s, idx):
        return elf.sections[idx]["name"] if 0 < idx < len(elf.sections) else idx

    out["section-links"] = sorted(
        f"{s['name']} link={linked(s, s['link'])}"
        + (f" info={linked(s, s['info'])}" if s["flags"] & 0x40
           or s["type"] in (4, 9) else "")
        for s in secs if s["link"] or s["flags"] & 0x40)
    out["section-align"] = sorted(f"{s['name']} align={s['align']}"
                                  for s in secs)
    out["section-sizes"] = sorted(
        f"{s['name']} size={s['size']}" for s in secs
        if not s["name"].startswith(SKIP_CONTENTS) and s["type"] not in (2, 3, 11))
    order = [s["name"] for s in sorted(
        (s for s in secs if s["flags"] & 2), key=lambda s: (s["addr"], s["idx"]))]
    out["alloc-order"] = [" ".join(order)]

    def perms(p):
        return "".join(c for bit, c in ((4, "R"), (2, "W"), (1, "X"))
                       if p["flags"] & bit)

    def inside(p, s):
        # .tbss takes no address space outside PT_TLS (readelf's rule).
        tls = bool(s["flags"] & 0x400)
        if (p["type"] == 7 and not tls) or (tls and s["type"] == 8 and p["type"] != 7):
            return False
        return p["vaddr"] <= s["addr"] < p["vaddr"] + p["memsz"]

    def members(p):
        return [s["name"] for s in secs if s["flags"] & 2 and inside(p, s)]

    # How sections are grouped into LOADs is policy; what each section is
    # mapped as, and which sections the special segments cover, is not.
    loads = [p for p in elf.segments if p["type"] == 1]
    out["section-perms"] = sorted(
        f"{s['name']} " + "|".join(perms(p) for p in loads if inside(p, s))
        for s in secs if s["flags"] & 2 and loads)
    out["segment-types"] = sorted(
        f"{PT.get(p['type'], hex(p['type']))} {perms(p)} [{' '.join(members(p))}]"
        for p in elf.segments if p["type"] not in (1, 6))
    out["load-shapes"] = [f"LOAD {perms(p)} [{' '.join(members(p))}]" for p in loads]
    out["segment-align"] = [
        f"{PT.get(p['type'], hex(p['type']))} align={p['align']}"
        for p in elf.segments]

    dyn = by_name.get(".dynamic")
    tags = []
    if dyn and dyn["type"] == 6:
        strtab = elf.sections[dyn["link"]]
        fmt, size = ("qQ", 16) if elf.is64 else ("iI", 8)
        for i in range(dyn["size"] // size):
            tag, val = elf.u(fmt, dyn["offset"] + i * size)
            if tag == 0:
                break
            if tag in DT_STRING:
                tags.append(f"{DT_STRING[tag]}={elf.cstr(strtab['offset'] + val)}")
            elif tag in DT_VALUE:
                tags.append(f"{DT_VALUE[tag]}={val:#x}")
            else:
                tags.append(f"tag {tag:#x}")
    out["dynamic"] = sorted(tags)

    versions = elf.versions()
    versym = next((s for s in secs if s["type"] == 0x6FFFFFFF), None)
    reserved = []
    for label, styp in (("dynsym", 11), ("symtab", 2)):
        tab = next((s for s in secs if s["type"] == styp), None)
        rows, values = [], []
        if tab:
            syms = elf.symbols(tab)
            vers = []
            if styp == 11 and versym:
                vers = [elf.u("H", versym["offset"] + 2 * i)[0]
                        for i in range(versym["size"] // 2)]
            for i, sym in enumerate(syms[1:], 1):
                if sym["type"] in (3, 4):
                    continue
                if styp == 2 and sym["bind"] == 0 and (
                        sym["name"].startswith(("$", ".L")) or not sym["name"]):
                    continue
                if styp == 2 and sym["name"] in LINKER_SYMBOLS:
                    reserved.append(f"{sym['name']} {STB.get(sym['bind'])} "
                                    f"{STV.get(sym['vis'])} "
                                    f"{elf.section_name(sym['shndx'])}")
                    continue
                ver = ""
                if i < len(vers):
                    v = vers[i] & 0x7FFF
                    hidden = "@" if vers[i] & 0x8000 else "@@"
                    if v > 1:
                        ver = hidden + versions.get(v, f"#{v}")
                where = elf.section_name(sym["shndx"])
                rows.append(
                    f"{sym['name']}{ver} {STB.get(sym['bind'], sym['bind'])} "
                    f"{STT.get(sym['type'], sym['type'])} "
                    f"{STV.get(sym['vis'], sym['vis'])} {where}"
                    + (f" other={sym['other']:#x}" if sym["other"] else ""))
                values.append(_symbol_value(elf, sym, where))
        out[label] = sorted(rows)
        out[label + "-values"] = sorted(v for v in values if v)

    out["linker-symbols"] = sorted(reserved)
    dynsyms = []
    dt = next((s for s in secs if s["type"] == 11), None)
    if dt:
        dynsyms = elf.symbols(dt)
    relocs = Counter()
    static = Counter()
    for s in secs:
        if s["type"] not in (4, 9):
            continue
        syms = dynsyms if s["flags"] & 2 or s["link"] == (dt or {}).get("idx") \
            else (elf.symbols(elf.sections[s["link"]])
                  if 0 < s["link"] < len(elf.sections) else [])
        target = linked(s, s["info"]) if s["info"] else ""
        for r_off, typ, sym, add in elf.relocations(s):
            name = syms[sym]["name"] if sym < len(syms) else f"#{sym}"
            if sym < len(syms) and syms[sym]["type"] == 3:
                name = "section:" + elf.section_name(syms[sym]["shndx"])
            if s["flags"] & 2:
                relocs[f"{s['name']} type={typ} sym={name}"] += 1
            else:
                static[f"{target} +{r_off:#x} type={typ} sym={name} addend={add}"
                       if elf.type == 1 else
                       f"{target} type={typ} sym={name} addend={add}"] += 1
    out["dynamic-relocs"] = sorted(f"{k} x{v}" for k, v in relocs.items())
    out["static-relocs"] = sorted(f"{k} x{v}" for k, v in static.items())
    relr = sum(s["size"] // (8 if elf.is64 else 4) for s in secs if s["type"] == 19)
    out["relr-words"] = [f"present={bool(relr)}"]

    contents = []
    for s in secs:
        if s["flags"] & 2 and s["type"] != 7:
            continue
        if s["name"].startswith(SKIP_CONTENTS) or s["type"] in (2, 3, 4, 9, 11):
            continue
        body = elf.body(s)
        if s["type"] == 7 and s["flags"] & 2:
            body = _notes_without_build_id(elf, body)
        contents.append(f"{s['name']} {body[:64].hex()}"
                        + (f"...({len(body)} bytes, hash {hash(body) & 0xFFFFFFFF:08x})"
                           if len(body) > 64 else ""))
    out["contents"] = sorted(contents)
    groups = []
    for s in secs:
        if s["type"] == 17:
            body = elf.body(s)
            words = [elf.u("I", s["offset"] + 4 * i)[0] for i in range(len(body) // 4)]
            symtab = elf.sections[s["link"]]
            sig = elf.symbols(symtab)[s["info"]]["name"] if 0 < s["link"] < len(elf.sections) else "?"
            members = sorted(elf.sections[w]["name"] for w in words[1:]
                             if w < len(elf.sections))
            groups.append(f"{sig} flags={words[0] if words else '?'} [{' '.join(members)}]")
    out["groups"] = sorted(groups)
    return out


def _symbol_value(elf, sym, where):
    if sym["shndx"] == 0:
        return ""
    if where == "ABS":
        return f"{sym['name']} ABS={sym['value']:#x} size={sym['size']}"
    if where == "COMMON":
        return f"{sym['name']} COMMON align={sym['value']} size={sym['size']}"
    if sym["shndx"] >= len(elf.sections):
        return ""
    s = elf.sections[sym["shndx"]]
    rel = sym["value"] if elf.type == 1 else sym["value"] - s["addr"]
    if sym["type"] == 6 and elf.type != 1:
        rel = sym["value"]  # TLS values are offsets in the TLS image
        return f"{sym['name']} tls+{rel:#x} size={sym['size']}"
    # Report a symbol past its section's end, a common corruption.
    if elf.type != 1 and not 0 <= rel <= s["size"]:
        return f"{sym['name']} OUTSIDE {s['name']} size={sym['size']}"
    if s["flags"] & 0x10 and not s["flags"] & 0x20:
        rel = "merged"
    elif isinstance(rel, int):
        rel = f"{rel:#x}"
    return f"{sym['name']} {s['name']}+{rel} size={sym['size']}"


def _notes_without_build_id(elf, body):
    out, off = bytearray(), 0
    while off + 12 <= len(body):
        namesz, descsz, typ = struct.unpack_from(elf.e + "III", body, off)
        end = off + 12 + ((namesz + 3) & ~3) + ((descsz + 3) & ~3)
        name = body[off + 12:off + 12 + namesz]
        if not (typ == 3 and name.startswith(b"GNU")):
            out += body[off:end]
        off = end
    return bytes(out)


def compare(a, b):
    """Per category, (only in a, only in b), for categories that differ."""
    out = {}
    for key in sorted(set(a) | set(b)):
        ca, cb = Counter(a.get(key, [])), Counter(b.get(key, []))
        if ca != cb:
            out[key] = (sorted((ca - cb).elements()), sorted((cb - ca).elements()))
    return out
