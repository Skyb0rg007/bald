"""Reference-free consistency checks for a linked ELF file.

Every check is a rule any correct linker output satisfies, whatever the
linker: segments map the sections they claim to, symbols lie inside their
sections, dynamic tags point at the tables they name, hash tables find every
exported symbol, version indices resolve, `.eh_frame_hdr` indexes the FDEs
`.eh_frame` holds, relocations stay inside their sections, and so on.

`check(path)` returns a list of `(rule, message)`; an empty list means the file
passed. Rules are named so that findings cluster by kind. Only the standard
library is used (see elf_facts.py).
"""

import struct

from elf_facts import Elf, NotElf, PT, section_type

SHF_WRITE, SHF_ALLOC, SHF_EXEC = 0x1, 0x2, 0x4
SHF_MERGE, SHF_STRINGS, SHF_INFO_LINK, SHF_GROUP, SHF_TLS = 0x10, 0x20, 0x40, 0x200, 0x400
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_HASH = 1, 2, 3, 4, 5
SHT_DYNAMIC, SHT_NOTE, SHT_NOBITS, SHT_REL, SHT_DYNSYM = 6, 7, 8, 9, 11
SHT_INIT_ARRAY, SHT_FINI_ARRAY, SHT_PREINIT_ARRAY, SHT_GROUP = 14, 15, 16, 17
SHT_RELR, SHT_GNU_HASH, SHT_VERDEF, SHT_VERNEED, SHT_VERSYM = (
    19, 0x6FFFFFF6, 0x6FFFFFFD, 0x6FFFFFFE, 0x6FFFFFFF)
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_PHDR, PT_TLS = 1, 2, 3, 4, 6, 7
PT_GNU_EH_FRAME, PT_GNU_RELRO = 0x6474E550, 0x6474E552
EM_386, EM_PPC64, EM_X86_64, EM_ARM, EM_AARCH64, EM_RISCV = 3, 21, 62, 40, 183, 243
# Dynamic tags whose value is the address of a section of the given type.
DT_POINTERS = {
    5: ("DT_STRTAB", (SHT_STRTAB,)), 6: ("DT_SYMTAB", (SHT_DYNSYM,)),
    4: ("DT_HASH", (SHT_HASH,)), 0x6FFFFEF5: ("DT_GNU_HASH", (SHT_GNU_HASH,)),
    0x6FFFFFF0: ("DT_VERSYM", (SHT_VERSYM,)), 0x6FFFFFFC: ("DT_VERDEF", (SHT_VERDEF,)),
    0x6FFFFFFE: ("DT_VERNEED", (SHT_VERNEED,)),
}
# (address tag, size tag, name, section types) for ranges the tags describe.
DT_RANGES = [
    (7, 8, "DT_RELA", (SHT_RELA,)), (17, 18, "DT_REL", (SHT_REL,)),
    (23, 2, "DT_JMPREL", (SHT_RELA, SHT_REL)), (36, 35, "DT_RELR", (SHT_RELR,)),
    (25, 27, "DT_INIT_ARRAY", (SHT_INIT_ARRAY,)),
    (26, 28, "DT_FINI_ARRAY", (SHT_FINI_ARRAY,)),
    (32, 33, "DT_PREINIT_ARRAY", (SHT_PREINIT_ARRAY,)),
]
DT_STRINGS = {1: "DT_NEEDED", 14: "DT_SONAME", 15: "DT_RPATH", 29: "DT_RUNPATH"}
# R_*_RELATIVE and R_*_JUMP_SLOT per machine.
RELATIVE = {EM_X86_64: 8, EM_386: 8, EM_AARCH64: 1027, EM_ARM: 23, EM_RISCV: 3,
            EM_PPC64: 22}
LINKER_NOTES = (".note.gnu.build-id", ".note.gnu.property")
# Layouts a linker script may ask for on purpose (GNU ld writes them too):
# overlapping or unsorted LOADs, NOBITS inside a LOAD's file image, sections
# outside every LOAD, and so on. verify-output.py skips these for scripted
# links unless asked to be strict.
SCRIPT_LAYOUT = {
    "load-order", "load-overlap", "load-congruence", "nobits-in-file",
    "section-unmapped", "segment-in-file", "segment-sizes", "phdr", "permissions",
    "section-addr-align", "section-offset", "section-past-filesz", "section-split",
    "section-overlap", "relro", "note-segment", "interp", "tls", "dynamic-range",
    "symbol-range", "function-in-data", "eh-frame", "arm-exidx", "note",
}
# Symbols of a removed output section move to a neighbour, as in GNU ld, so
# these flag a GNU-compatible choice as often as a defect.
MOVED_SYMBOLS = {"symbol-range", "function-in-data"}


def elf_hash(name):
    h = 0
    for c in name.encode():
        h = ((h << 4) + c) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


def gnu_hash(name):
    h = 5381
    for c in name.encode():
        h = (h * 33 + c) & 0xFFFFFFFF
    return h


class Checker:
    def __init__(self, elf):
        self.elf = elf
        self.problems = []
        # Compressed sections cannot be read in place; leave them alone.
        self.secs = [s for s in elf.sections if s["idx"] and not s["flags"] & 0x800]
        self.final = elf.type in (2, 3)
        self.loads = [p for p in elf.segments if p["type"] == PT_LOAD]
        self.ptr = 8 if elf.is64 else 4

    def bad(self, rule, message):
        self.problems.append((rule, message))

    def by_type(self, typ):
        return [s for s in self.secs if s["type"] == typ]

    def section_at(self, addr, want=None):
        for s in self.secs:
            if s["flags"] & SHF_ALLOC and s["addr"] <= addr < s["addr"] + s["size"] \
                    and not (s["flags"] & SHF_TLS and s["type"] == SHT_NOBITS):
                if want is None or s["type"] in want:
                    return s
        return None

    def load_of(self, s):
        """The LOAD that maps `s`; with overlapping LOADs, the one whose file
        bytes are the section's."""
        hits = [p for p in self.loads if p["vaddr"] <= s["addr"] < p["vaddr"] + p["memsz"]]
        for p in hits:
            if s["type"] == SHT_NOBITS or s["offset"] == p["offset"] + s["addr"] - p["vaddr"]:
                return p
        return hits[0] if hits else None

    # ---------------------------------------------------------- structure

    def structure(self):
        elf, size = self.elf, len(self.elf.data)
        for s in self.secs:
            name = s["name"]
            if s["type"] != SHT_NOBITS and s["offset"] + s["size"] > size:
                self.bad("section-in-file", f"{name} extends past the end of the file")
            if s["link"] >= len(elf.sections):
                self.bad("section-link", f"{name} sh_link {s['link']} is not a section")
            if s["align"] > 1 and s["align"] & (s["align"] - 1):
                self.bad("section-align", f"{name} alignment {s['align']} is not a power of two")
            if s["flags"] & SHF_ALLOC and s["align"] > 1 and s["addr"] % s["align"]:
                self.bad("section-addr-align",
                         f"{name} address {s['addr']:#x} is not {s['align']}-aligned")
            ent = {SHT_SYMTAB: 24 if elf.is64 else 16, SHT_DYNSYM: 24 if elf.is64 else 16,
                   SHT_RELA: 24 if elf.is64 else 12, SHT_REL: 16 if elf.is64 else 8,
                   SHT_DYNAMIC: 16 if elf.is64 else 8}.get(s["type"])
            if ent and s["entsize"] != ent:
                self.bad("entsize", f"{name} sh_entsize {s['entsize']}, expected {ent}")
            if ent and s["size"] % ent:
                self.bad("entsize", f"{name} size {s['size']:#x} is not a multiple of {ent}")
            if s["type"] in (SHT_SYMTAB, SHT_DYNSYM) and \
                    elf.sections[s["link"]]["type"] != SHT_STRTAB:
                self.bad("section-link", f"{name} sh_link is not a string table")
            if s["type"] in (SHT_REL, SHT_RELA):
                if s["link"] and elf.sections[s["link"]]["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
                    self.bad("section-link", f"{name} sh_link is not a symbol table")
                if s["info"] >= len(elf.sections):
                    self.bad("section-link", f"{name} sh_info {s['info']} is not a section")
                elif s["info"] and not s["flags"] & SHF_INFO_LINK:
                    self.bad("info-link-flag", f"{name} sh_info names "
                             f"{elf.sections[s['info']]['name']} without SHF_INFO_LINK")
            if s["flags"] & SHF_MERGE:
                if s["entsize"] and s["size"] % s["entsize"]:
                    self.bad("merge-entsize", f"{name} size {s['size']:#x} is not a "
                             f"multiple of its entsize {s['entsize']}")
                # Downstream links parse a relocatable output's strings.
                if s["flags"] & SHF_STRINGS and s["size"] and s["type"] != SHT_NOBITS \
                        and not self.final:
                    width = s["entsize"] or 1
                    if elf.body(s)[-width:] != b"\0" * width:
                        self.bad("merge-strings", f"{name} does not end with a NUL")
            # Notes the linker writes itself; others are copied from inputs.
            if s["type"] == SHT_NOTE and s["name"] in LINKER_NOTES:
                self.notes(s["name"], elf.body(s), max(s["align"], 4))
        filed = sorted((s for s in self.secs if s["type"] != SHT_NOBITS and s["size"]),
                       key=lambda s: s["offset"])
        for a, b in zip(filed, filed[1:]):
            if a["offset"] + a["size"] > b["offset"]:
                self.bad("section-overlap", f"{a['name']} and {b['name']} overlap in the file")

    def notes(self, where, body, align):
        off = 0
        align = 8 if align >= 8 else 4
        while off < len(body):
            if off + 12 > len(body):
                self.bad("note", f"{where}: truncated note header at +{off:#x}")
                return
            namesz, descsz, _ = struct.unpack_from(self.elf.e + "III", body, off)
            off += 12 + ((namesz + align - 1) & -align) + ((descsz + align - 1) & -align)
            if off > len(body) + (align - 1):
                self.bad("note", f"{where}: note runs past the end of its section")
                return

    # ----------------------------------------------------------- segments

    def segments(self):
        elf = self.elf
        if not self.final or not elf.segments:
            return
        size = len(elf.data)
        last = -1
        for i, p in enumerate(elf.segments):
            name = f"{PT.get(p['type'], hex(p['type']))}#{i}"
            if p["filesz"] > p["memsz"] and p["type"] != PT_PHDR:
                self.bad("segment-sizes", f"{name} p_filesz > p_memsz")
            if p["offset"] + p["filesz"] > size:
                self.bad("segment-in-file", f"{name} extends past the end of the file")
            if p["align"] > 1 and p["align"] & (p["align"] - 1):
                self.bad("segment-align", f"{name} p_align {p['align']:#x} is not a power of two")
            if p["type"] == PT_LOAD:
                if p["align"] > 1 and (p["offset"] - p["vaddr"]) % p["align"]:
                    self.bad("load-congruence", f"{name} p_offset {p['offset']:#x} is not "
                             f"congruent to p_vaddr {p['vaddr']:#x} modulo {p['align']:#x}")
                if p["vaddr"] < last:
                    self.bad("load-order", f"{name} p_vaddr {p['vaddr']:#x} is below the "
                             "previous LOAD's (PT_LOADs must ascend)")
                last = p["vaddr"]
        loads = sorted(self.loads, key=lambda p: p["vaddr"])
        for a, b in zip(loads, loads[1:]):
            # OVERLAY members share addresses but load from disjoint LMAs.
            overlay = not (a["paddr"] < b["paddr"] + b["memsz"]
                           and b["paddr"] < a["paddr"] + a["memsz"])
            if a["vaddr"] + a["memsz"] > b["vaddr"] and not overlay:
                self.bad("load-overlap", f"LOAD {a['vaddr']:#x}+{a['memsz']:#x} overlaps "
                         f"LOAD {b['vaddr']:#x}")
        for s in self.secs:
            if not s["flags"] & SHF_ALLOC or not s["size"]:
                continue
            tbss = s["flags"] & SHF_TLS and s["type"] == SHT_NOBITS
            if tbss:
                continue
            p = self.load_of(s)
            if p is None:
                if self.loads:
                    self.bad("section-unmapped", f"{s['name']} is in no PT_LOAD")
                continue
            end = s["addr"] + s["size"]
            if end > p["vaddr"] + p["memsz"]:
                self.bad("section-split", f"{s['name']} runs past the end of its LOAD")
            if s["type"] != SHT_NOBITS:
                if end > p["vaddr"] + p["filesz"]:
                    self.bad("section-past-filesz",
                             f"{s['name']} has file contents past its LOAD's p_filesz")
                elif s["offset"] != p["offset"] + s["addr"] - p["vaddr"]:
                    self.bad("section-offset",
                             f"{s['name']} is at file offset {s['offset']:#x}, but its "
                             f"LOAD maps that address from {p['offset'] + s['addr'] - p['vaddr']:#x}")
            elif s["addr"] < p["vaddr"] + p["filesz"]:
                self.bad("nobits-in-file", f"NOBITS {s['name']} lies inside its LOAD's "
                         "file image, so the loader maps file bytes over it instead of zeros")
            if s["align"] > p["align"] > 1:
                self.bad("section-align-load", f"{s['name']} alignment {s['align']:#x} exceeds "
                         f"its LOAD's p_align {p['align']:#x}")
            if s["flags"] & SHF_WRITE and not p["flags"] & 2:
                self.bad("permissions", f"writable {s['name']} is in a read-only LOAD")
            if s["flags"] & SHF_EXEC and not p["flags"] & 1:
                self.bad("permissions", f"executable {s['name']} is in a non-executable LOAD")
        for i, p in enumerate(elf.segments):
            if p["type"] == PT_PHDR:
                # LLD reserves room for headers it later drops, so only a
                # table larger than PT_PHDR is an error.
                if p["offset"] != elf.phoff or p["filesz"] < elf.phnum * elf.phentsize:
                    self.bad("phdr", "PT_PHDR does not describe the program header table")
                if not any(q["vaddr"] <= p["vaddr"] and p["vaddr"] + p["memsz"]
                           <= q["vaddr"] + q["memsz"] for q in self.loads):
                    self.bad("phdr", "PT_PHDR is not inside a PT_LOAD")
                if any(q["type"] == PT_LOAD for q in elf.segments[:i]):
                    self.bad("phdr", "PT_PHDR follows a PT_LOAD")
            elif p["type"] == PT_INTERP:
                text = elf.data[p["offset"]:p["offset"] + p["filesz"]]
                if not text.endswith(b"\0"):
                    self.bad("interp", "PT_INTERP's string is not NUL-terminated")
                if not any(q["vaddr"] <= p["vaddr"] < q["vaddr"] + q["memsz"] for q in self.loads):
                    self.bad("interp", "PT_INTERP is not inside a PT_LOAD")
            elif p["type"] == PT_DYNAMIC:
                dyn = self.by_type(SHT_DYNAMIC)
                if dyn and (dyn[0]["addr"] != p["vaddr"] or dyn[0]["size"] != p["memsz"]):
                    self.bad("dynamic-segment", "PT_DYNAMIC does not match .dynamic")
            elif p["type"] == PT_GNU_EH_FRAME:
                hdr = [s for s in self.secs if s["name"] == ".eh_frame_hdr"]
                if hdr and (hdr[0]["addr"] != p["vaddr"] or hdr[0]["size"] != p["memsz"]):
                    self.bad("eh-frame-segment", "PT_GNU_EH_FRAME does not match .eh_frame_hdr")
            elif p["type"] == PT_TLS:
                self.tls_segment(p)
            elif p["type"] == PT_GNU_RELRO:
                self.relro(p)
            elif p["type"] == PT_NOTE:
                for s in self.secs:
                    if s["flags"] & SHF_ALLOC and s["size"] and s["type"] != SHT_NOTE and \
                            p["vaddr"] <= s["addr"] < p["vaddr"] + p["memsz"]:
                        self.bad("note-segment", f"PT_NOTE covers non-note {s['name']}")
        tls = [s for s in self.secs if s["flags"] & SHF_TLS and s["flags"] & SHF_ALLOC
               and s["size"]]
        if tls and not any(p["type"] == PT_TLS for p in elf.segments) and self.loads:
            self.bad("tls", f"{tls[0]['name']} is TLS but there is no PT_TLS")

    def tls_segment(self, p):
        top = 1
        for s in self.secs:
            if not s["flags"] & SHF_TLS or not s["flags"] & SHF_ALLOC or not s["size"]:
                continue
            top = max(top, s["align"])
            if not (p["vaddr"] <= s["addr"]
                    and s["addr"] + s["size"] <= p["vaddr"] + p["memsz"]):
                self.bad("tls", f"{s['name']} lies outside PT_TLS")
            if s["type"] != SHT_NOBITS and s["addr"] + s["size"] > p["vaddr"] + p["filesz"]:
                self.bad("tls", f"{s['name']} has contents past PT_TLS's p_filesz")
        if p["align"] < top:
            self.bad("tls", f"PT_TLS p_align {p['align']:#x} is below its sections' {top:#x}")

    def relro(self, p):
        holder = [q for q in self.loads
                  if q["vaddr"] <= p["vaddr"] and p["vaddr"] + p["memsz"] <= q["vaddr"] + q["memsz"]]
        if not holder:
            # lld lets RELRO span two LOADs; only a gap is an error.
            if not any(q["vaddr"] <= p["vaddr"] < q["vaddr"] + q["memsz"] for q in self.loads):
                self.bad("relro", "PT_GNU_RELRO starts outside every PT_LOAD")
        for s in self.secs:
            if not s["size"] or not s["flags"] & SHF_ALLOC:
                continue
            if s["flags"] & SHF_TLS and s["type"] == SHT_NOBITS:
                continue
            if p["vaddr"] <= s["addr"] < p["vaddr"] + p["memsz"]:
                name = s["name"]
                if name in (".data", ".bss", ".sdata", ".sbss") or (
                        name.startswith((".data.", ".bss.")) and ".rel.ro" not in name):
                    self.bad("relro", f"PT_GNU_RELRO covers {name}, which the program writes")
                if s["addr"] + s["size"] > p["vaddr"] + p["memsz"] and s["type"] != SHT_NOBITS \
                        and not self.lazy_plt_relro_prefix(p, s):
                    self.bad("relro", f"PT_GNU_RELRO ends inside {name}")

    def lazy_plt_relro_prefix(self, relro, section):
        """GNU x86-64 protects three reserved GOTPLT words, not lazy slots.

        Keep this exception ABI-specific and prove its complete shape: the
        boundary is exactly after the reserved prefix, dynamic tags select
        lazy RELA binding, and every advertised JUMP_SLOT stays writable.
        """
        elf = self.elf
        end = relro["vaddr"] + relro["memsz"]
        if elf.machine != EM_X86_64 or not elf.is64 or section["name"] != ".got.plt" \
                or not section["flags"] & SHF_WRITE or end != section["addr"] + 3 * self.ptr:
            return False
        tags = {}
        for dynamic in self.by_type(SHT_DYNAMIC):
            for offset in range(dynamic["offset"], dynamic["offset"] + dynamic["size"], 16):
                tag, value = elf.u("qQ", offset)
                if tag == 0:
                    break
                tags.setdefault(tag, value)
        if 24 in tags or tags.get(30, 0) & 8 or tags.get(0x6FFFFFFB, 0) & 1:
            return False  # DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW
        if tags.get(3) != section["addr"] or tags.get(20) != 7:
            return False  # DT_PLTGOT must name this section; DT_PLTREL is RELA.
        table = next((s for s in self.by_type(SHT_RELA)
                      if s["addr"] == tags.get(23) and s["size"] == tags.get(2)), None)
        load = self.load_of(section)
        if table is None or not table["size"] or load is None or not load["flags"] & 2:
            return False
        if table["entsize"] not in (0, 24) or table["size"] % 24 or not table["flags"] & SHF_ALLOC:
            return False
        records = elf.relocations(table)
        return bool(records) and all(kind == 7 and symbol and end <= offset
                   and offset + self.ptr <= section["addr"] + section["size"]
                   and offset % self.ptr == 0
                   for offset, kind, symbol, _ in records)

    # ------------------------------------------------------------ symbols

    def symbols(self):
        elf = self.elf
        tls = next((p for p in elf.segments if p["type"] == PT_TLS), None)
        dyn_undef = set()
        for tab in self.by_type(SHT_DYNSYM):
            dyn_undef |= {s["name"] for s in elf.symbols(tab) if s["shndx"] == 0}
        for tab in self.by_type(SHT_SYMTAB) + self.by_type(SHT_DYNSYM):
            syms = elf.symbols(tab)
            first_global = next((i for i, s in enumerate(syms) if s["bind"] != 0), len(syms))
            if tab["info"] != first_global:
                self.bad("symtab-info", f"{tab['name']} sh_info {tab['info']}, but the first "
                         f"non-local symbol is {first_global}")
            if any(s["bind"] == 0 for s in syms[first_global:]):
                self.bad("symtab-order", f"{tab['name']} has a local symbol after a global")
            for s in syms[1:]:
                self.symbol(tab, s, tls, dyn_undef)

    def symbol(self, tab, sym, tls, dyn_undef):
        elf, name = self.elf, sym["name"] or "<unnamed>"
        idx = sym["shndx"]
        where = f"{tab['name']} {name}"
        if idx == 0:
            # .symtab may spell a versioned import `func@v1`; .dynsym says `func`.
            plain = sym["name"].split("@", 1)[0]
            if self.final and tab["type"] == SHT_SYMTAB and sym["value"] and \
                    plain not in dyn_undef and sym["bind"] != 2:
                self.bad("undefined-with-value",
                         f"{where} is undefined but has value {sym['value']:#x} "
                         "(a defined symbol written as undefined?)")
            return
        if 0xFF00 <= idx:
            return
        if idx >= len(elf.sections):
            self.bad("symbol-section", f"{where} section index {idx} is not a section")
            return
        s = elf.sections[idx]
        if sym["type"] == 4:  # STT_FILE
            return
        if not self.final:
            if s["type"] != SHT_GROUP and sym["value"] > s["size"]:
                self.bad("symbol-range", f"{where} value {sym['value']:#x} is past "
                         f"{s['name']}'s size {s['size']:#x}")
            return
        if not s["flags"] & SHF_ALLOC:
            return
        if sym["type"] == 6:  # STT_TLS: an offset in the TLS image
            if tls and sym["value"] > tls["memsz"] and elf.machine != EM_PPC64:
                self.bad("symbol-range", f"{where} TLS offset {sym['value']:#x} is past "
                         f"PT_TLS's size {tls['memsz']:#x}")
            return
        if s["flags"] & SHF_TLS:
            return
        # Script and --defsym assignments may put NOTYPE symbols anywhere.
        if sym["type"] != 0 and not s["addr"] <= sym["value"] <= s["addr"] + s["size"]:
            self.bad("symbol-range", f"{where} = {sym['value']:#x} is outside its section "
                     f"{s['name']} [{s['addr']:#x}, {s['addr'] + s['size']:#x})")
        if sym["type"] in (2, 10) and not s["flags"] & SHF_EXEC and elf.machine != EM_PPC64 \
                and s["type"] != SHT_NOBITS:
            self.bad("function-in-data", f"{where} is a function in non-executable {s['name']}")

    # ------------------------------------------------------------ dynamic

    def dynamic(self):
        elf = self.elf
        dyn = self.by_type(SHT_DYNAMIC)
        if not dyn:
            return
        fmt, size = ("qQ", 16) if elf.is64 else ("iI", 8)
        tags = []
        for i in range(dyn[0]["size"] // size):
            tag, val = elf.u(fmt, dyn[0]["offset"] + i * size)
            if tag == 0:
                break
            tags.append((tag, val))
        first = {}
        for tag, val in tags:
            first.setdefault(tag, val)
        for tag, (name, types) in DT_POINTERS.items():
            if tag in first:
                s = self.section_at(first[tag], types)
                if s is None or s["addr"] != first[tag]:
                    self.bad("dynamic-pointer", f"{name} {first[tag]:#x} is not the start "
                             f"of a {'/'.join(section_type(t) for t in types)} section")
        strsz = first.get(10)
        for tag, val in tags:
            if tag in DT_STRINGS and strsz is not None and val >= strsz:
                self.bad("dynamic-string", f"{DT_STRINGS[tag]} offset {val} is past DT_STRSZ")
        for addr_tag, size_tag, name, types in DT_RANGES:
            if addr_tag not in first:
                continue
            start, length = first[addr_tag], first.get(size_tag, 0)
            covered = 0
            for s in sorted(self.secs, key=lambda s: s["addr"]):
                if s["type"] in types and s["flags"] & SHF_ALLOC and \
                        start <= s["addr"] and s["addr"] + s["size"] <= start + length:
                    covered += s["size"]
            if covered != length:
                self.bad("dynamic-range", f"{name} [{start:#x}, +{length:#x}) is not "
                         f"exactly a run of {'/'.join(section_type(t) for t in types)} sections")
        textrel = 22 in first or first.get(30, 0) & 4
        self.dynamic_relocs(first, textrel)
        if 0x6FFFFFF9 in first or 0x6FFFFFFA in first:  # DT_RELACOUNT / DT_RELCOUNT
            count = first.get(0x6FFFFFF9, first.get(0x6FFFFFFA))
            rtab = first.get(7, first.get(17))
            sec = self.section_at(rtab) if rtab is not None else None
            rel = RELATIVE.get(elf.machine)
            if sec is not None and rel is not None:
                recs = elf.relocations(sec)
                if count > len(recs) or any(r[1] != rel for r in recs[:count]):
                    self.bad("relcount", f"DT_REL(A)COUNT {count} does not match the leading "
                             "RELATIVE relocations")

    def dynamic_relocs(self, tags, textrel):
        elf = self.elf
        dynsym = self.by_type(SHT_DYNSYM)
        nsyms = dynsym[0]["size"] // dynsym[0]["entsize"] if dynsym and dynsym[0]["entsize"] else 0
        rel = RELATIVE.get(elf.machine)
        for s in self.secs:
            if s["type"] not in (SHT_REL, SHT_RELA) or not s["flags"] & SHF_ALLOC:
                continue
            for off, typ, sym, _ in elf.relocations(s):
                target = self.section_at(off)
                where = f"{s['name']} {typ} at {off:#x}"
                if target is None:
                    self.bad("reloc-target", f"{where} is in no allocated section")
                    continue
                if not target["flags"] & SHF_WRITE and not textrel:
                    self.bad("textrel", f"{where} writes read-only {target['name']} "
                             "without DT_TEXTREL")
                if sym >= max(nsyms, 1):
                    self.bad("reloc-symbol", f"{where} symbol index {sym} is past .dynsym")
                if typ == rel and sym:
                    self.bad("reloc-symbol", f"{where} RELATIVE has a symbol")
        for s in self.by_type(SHT_RELR):
            for addr in self.relr(s):
                target = self.section_at(addr)
                if target is None:
                    self.bad("relr", f"{s['name']} relocates {addr:#x}, in no allocated section")
                elif not target["flags"] & SHF_WRITE and not textrel:
                    self.bad("relr", f"{s['name']} relocates read-only {target['name']}")

    def relr(self, s):
        elf, word = self.elf, self.ptr
        fmt = "Q" if elf.is64 else "I"
        out, base = [], 0
        for i in range(s["size"] // word):
            entry = elf.u(fmt, s["offset"] + i * word)[0]
            if entry & 1 == 0:
                out.append(entry)
                base = entry + word
            else:
                bits, j = entry >> 1, 0
                while bits:
                    if bits & 1:
                        out.append(base + j * word)
                    bits >>= 1
                    j += 1
                base += (word * 8 - 1) * word
            if len(out) > 1_000_000:
                break
        return out

    # ------------------------------------------------------- hash tables

    def hashes(self):
        elf = self.elf
        dynsym = self.by_type(SHT_DYNSYM)
        if not dynsym:
            return
        syms = elf.symbols(dynsym[0])
        defined = [i for i, s in enumerate(syms) if i and s["shndx"] != 0]
        for h in self.by_type(SHT_HASH):
            if elf.sections[h["link"]] is not dynsym[0]:
                continue
            w = 8 if h["entsize"] == 8 else 4  # s390x and Alpha use 8
            fmt = "Q" if w == 8 else "I"
            nbucket, nchain = elf.u(fmt + fmt, h["offset"])
            if nchain != len(syms):
                self.bad("sysv-hash", f".hash nchain {nchain} != {len(syms)} dynamic symbols")
                continue
            base = h["offset"] + 2 * w
            for i in defined:
                b = elf_hash(syms[i]["name"]) % nbucket if nbucket else 0
                j, steps = elf.u(fmt, base + b * w)[0] if nbucket else 0, 0
                while j and j != i and steps <= nchain:
                    j = elf.u(fmt, base + (nbucket + j) * w)[0]
                    steps += 1
                if j != i:
                    self.bad("sysv-hash", f".hash cannot find {syms[i]['name']}")
        for h in self.by_type(SHT_GNU_HASH):
            if elf.sections[h["link"]] is not dynsym[0]:
                continue
            nbucket, symoff, bloom_size, shift = elf.u("IIII", h["offset"])
            bloom = h["offset"] + 16
            buckets = bloom + bloom_size * self.ptr
            chains = buckets + nbucket * 4
            bits = self.ptr * 8
            fmt = "Q" if elf.is64 else "I"
            for i in defined:
                if i < symoff:
                    continue
                name = syms[i]["name"]
                hv = gnu_hash(name)
                if bloom_size:
                    wv = elf.u(fmt, bloom + ((hv // bits) % bloom_size) * self.ptr)[0]
                    if not (wv >> (hv % bits)) & 1 or not (wv >> ((hv >> shift) % bits)) & 1:
                        self.bad("gnu-hash", f".gnu.hash bloom filter rejects {name}")
                        continue
                j = elf.u("I", buckets + (hv % nbucket) * 4)[0] if nbucket else 0
                found = False
                while j and j >= symoff and j < len(syms):
                    ch = elf.u("I", chains + (j - symoff) * 4)[0]
                    if ch | 1 == hv | 1 and j == i:
                        found = True
                        break
                    if ch & 1:
                        break
                    j += 1
                if not found:
                    self.bad("gnu-hash", f".gnu.hash cannot find {name}")

    # ----------------------------------------------------------- versions

    def versions(self):
        elf = self.elf
        versym = self.by_type(SHT_VERSYM)
        dynsym = self.by_type(SHT_DYNSYM)
        if not versym or not dynsym:
            return
        n = dynsym[0]["size"] // (24 if elf.is64 else 16)
        if versym[0]["size"] // 2 != n:
            self.bad("versym", f".gnu.version has {versym[0]['size'] // 2} entries for {n} symbols")
        known = {0, 1}
        for s in self.by_type(SHT_VERDEF):
            strtab = elf.sections[s["link"]]
            off = s["offset"]
            for k in range(s["info"]):
                _, flags, ndx, cnt, h, aux, nxt = elf.u("HHHHIII", off)
                known.add(ndx)
                if k == 0 and not flags & 1:
                    self.bad("verdef", "the first verdef entry lacks VER_FLG_BASE")
                if cnt:
                    name = elf.cstr(strtab["offset"] + elf.u("I", off + aux)[0])
                    if elf_hash(name) != h:
                        self.bad("verdef", f"verdef {name} hash {h:#x} != {elf_hash(name):#x}")
                if not nxt:
                    break
                off += nxt
        for s in self.by_type(SHT_VERNEED):
            strtab = elf.sections[s["link"]]
            off = s["offset"]
            for _ in range(s["info"]):
                _, cnt, _, aux, nxt = elf.u("HHIII", off)
                a = off + aux
                for _ in range(cnt):
                    h, _, other, name, anext = elf.u("IHHII", a)
                    known.add(other & 0x7FFF)
                    text = elf.cstr(strtab["offset"] + name)
                    if elf_hash(text) != h:
                        self.bad("verneed", f"vernaux {text} hash {h:#x} != {elf_hash(text):#x}")
                    if not anext:
                        break
                    a += anext
                if not nxt:
                    break
                off += nxt
        syms = elf.symbols(dynsym[0])
        for i in range(min(n, versym[0]["size"] // 2)):
            v = elf.u("H", versym[0]["offset"] + 2 * i)[0] & 0x7FFF
            if v not in known:
                self.bad("versym", f"{syms[i]['name']} has version index {v}, defined nowhere")

    # ---------------------------------------------------------- eh_frame

    def eh_frame(self):
        elf = self.elf
        frames = [s for s in self.secs if s["name"] == ".eh_frame" and s["type"] != SHT_NOBITS]
        if not frames or not self.final:
            return
        s = frames[0]
        body, off, cies, fdes = elf.body(s), 0, set(), []
        while off + 4 <= len(body):
            length = struct.unpack_from(elf.e + "I", body, off)[0]
            if length == 0:
                break
            if length == 0xFFFFFFFF:
                return  # 64-bit DWARF; not checked
            if off + 4 + length > len(body):
                self.bad("eh-frame", f".eh_frame record at +{off:#x} runs past the section")
                return
            cie_id = struct.unpack_from(elf.e + "I", body, off + 4)[0]
            if cie_id == 0:
                cies.add(off)
            else:
                cie = off + 4 - cie_id
                if cie not in cies:
                    self.bad("eh-frame", f".eh_frame FDE at +{off:#x} points to +{cie:#x}, "
                             "which is not a CIE before it")
                fdes.append(off)
            off += 4 + length
        hdr = [h for h in self.secs if h["name"] == ".eh_frame_hdr"]
        if not hdr:
            return
        h = hdr[0]
        data = elf.body(h)
        if len(data) < 4 or data[0] != 1:
            self.bad("eh-frame-hdr", ".eh_frame_hdr version is not 1")
            return
        ptr_enc, count_enc, table_enc = data[1], data[2], data[3]
        if (ptr_enc, count_enc, table_enc) != (0x1B, 0x03, 0x3B) or len(data) < 12:
            return  # only the encoding every linker uses is decoded
        frame_ptr = h["addr"] + 4 + struct.unpack_from(elf.e + "i", data, 4)[0]
        count = struct.unpack_from(elf.e + "I", data, 8)[0]
        if frame_ptr != s["addr"]:
            self.bad("eh-frame-hdr", ".eh_frame_hdr's eh_frame_ptr is not .eh_frame")
        if 12 + 8 * count > len(data):
            self.bad("eh-frame-hdr", f".eh_frame_hdr fde_count {count} overruns the section")
            return
        fde_addrs = {s["addr"] + f for f in fdes}
        prev = None
        for i in range(count):
            loc, fde = struct.unpack_from(elf.e + "ii", data, 12 + 8 * i)
            loc += h["addr"]
            fde += h["addr"]
            if fde not in fde_addrs:
                self.bad("eh-frame-hdr", f".eh_frame_hdr entry {i} points to {fde:#x}, "
                         "which is not an FDE")
            if prev is not None and loc < prev:
                self.bad("eh-frame-hdr", ".eh_frame_hdr's table is not sorted")
                break
            prev = loc

    # ------------------------------------------------- static relocations

    def static_relocs(self):
        elf = self.elf
        for s in self.secs:
            if s["type"] not in (SHT_REL, SHT_RELA) or s["flags"] & SHF_ALLOC:
                continue
            if not s["info"] or s["info"] >= len(elf.sections):
                continue
            target = elf.sections[s["info"]]
            if target["flags"] & 0x800:  # offsets are into the uncompressed bytes
                continue
            syms = elf.sections[s["link"]] if s["link"] < len(elf.sections) else None
            nsyms = syms["size"] // (24 if elf.is64 else 16) if syms else 0
            base = target["addr"] if self.final and target["flags"] & SHF_ALLOC else 0
            for off, typ, sym, _ in elf.relocations(s):
                where = f"{s['name']} type {typ} at {off:#x}"
                if sym >= max(nsyms, 1):
                    self.bad("reloc-symbol", f"{where}: symbol index {sym} is past {syms['name'] if syms else 'the symbol table'}")
                if typ and not base <= off < base + max(target["size"], 1):
                    self.bad("reloc-offset", f"{where} is outside {target['name']} "
                             f"[{base:#x}, {base + target['size']:#x})")
                if self.final and elf.machine == EM_X86_64 and typ in (41, 42) \
                        and base <= off < base + target["size"] and off - base >= 2:
                    at = target["offset"] + off - base
                    op = elf.data[at - 2]
                    if op in (0x8D, 0xC7, 0x81, 0xF7) or (op == 0x67 and typ == 41):
                        self.bad("emit-relocs-relaxed",
                                 f"{where}: GOTPCRELX kept for an instruction relaxed to "
                                 f"opcode {op:#x}; the record no longer describes it")

    def groups(self):
        elf = self.elf
        for s in self.by_type(SHT_GROUP):
            words = [elf.u("I", s["offset"] + 4 * i)[0] for i in range(s["size"] // 4)]
            for w in words[1:]:
                if w >= len(elf.sections):
                    self.bad("group", f"{s['name']} lists section {w}, which does not exist")
                elif not elf.sections[w]["flags"] & SHF_GROUP:
                    self.bad("group", f"{s['name']} member {elf.sections[w]['name']} "
                             "lacks SHF_GROUP")

    def arm_exidx(self):
        elf = self.elf
        if elf.machine != EM_ARM or not self.final:
            return
        for s in self.secs:
            if s["type"] != 0x70000001 or not s["size"]:
                continue
            prev = None
            for i in range(s["size"] // 8):
                word = elf.u("I", s["offset"] + 8 * i)[0]
                rel = word & 0x7FFFFFFF
                if rel & 0x40000000:
                    rel -= 0x80000000
                fn = (s["addr"] + 8 * i + rel) & 0xFFFFFFFF
                if prev is not None and fn <= prev:
                    self.bad("arm-exidx", f"{s['name']} entry {i} at {fn:#x} is not "
                             f"above the previous {prev:#x}")
                    break
                prev = fn


def check(path):
    with open(path, "rb") as f:
        data = f.read()
    try:
        elf = Elf(data)
    except NotElf:
        return None
    c = Checker(elf)
    for step in (c.structure, c.segments, c.symbols, c.dynamic, c.hashes,
                 c.versions, c.eh_frame, c.static_relocs, c.groups, c.arm_exidx):
        try:
            step()
        except (struct.error, IndexError, KeyError, ZeroDivisionError) as e:
            c.bad("unreadable", f"{step.__name__}: {type(e).__name__}: {e}")
    return c.problems
