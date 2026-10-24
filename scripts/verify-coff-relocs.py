#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check every relocation of a PE link against the linked image.

    scripts/verify-coff-relocs.py IMAGE MAP [ARCHIVE...]

MAP is the link's `/lldmap` file (lld-link's format; link with `/demangle:no`
so it names symbols as the objects do), which gives each kept
input section's RVA by object (`file:(section)`, archive members as
`lib(member)`; lld-link names a member alone, so pass the link's
ARCHIVEs to find it) and each defined symbol's RVA. For every relocation in every
input, the verifier finds where its site landed, reads the field there and
checks it encodes the target the relocation names: the symbol (or, for
imports, its thunk or import-address-table slot) plus the addend the input
field holds. An absolute pointer must also have a base relocation, or the
image breaks when loaded at another address. Targets in input sections the
map leaves out (merged string literals) are checked by content.

Shares no code with Bald: objects are parsed here; base relocations and
imports come from llvm-readobj. Exits 1 if any checked relocation is wrong.
"""

import os
import shutil
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

READOBJ = os.environ.get("LLVM_READOBJ") or shutil.which("llvm-readobj") or "llvm-readobj-18"
AMD64, ARM64 = 0x8664, 0xAA64
MASK64 = (1 << 64) - 1
X64 = {1: "ADDR64", 2: "ADDR32", 3: "ADDR32NB", 4: "REL32", 5: "REL32_1", 6: "REL32_2",
       7: "REL32_3", 8: "REL32_4", 9: "REL32_5", 0xA: "SECTION", 0xB: "SECREL"}
A64 = {1: "ADDR32", 2: "ADDR32NB", 3: "BRANCH26", 4: "PAGEBASE_REL21", 5: "REL21",
       6: "PAGEOFFSET_12A", 7: "PAGEOFFSET_12L", 8: "SECREL", 9: "SECREL_LOW12A",
       0xA: "SECREL_HIGH12A", 0xB: "SECREL_LOW12L", 0xD: "SECTION", 0xE: "ADDR64", 0x11: "REL32"}


def sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Object:
    """A COFF object: sections (with relocations) and symbols."""

    def __init__(self, name, data):
        self.name, self.data = name, data
        self.machine, nsec, _, symptr, nsym, opt, _ = struct.unpack_from("<HHIIIHH", data, 0)
        if self.machine not in (AMD64, ARM64):
            raise ValueError(f"{name}: unsupported machine {self.machine:#x}")
        strings = symptr + 18 * nsym
        self.sections = []
        for i in range(nsec):
            h = 20 + opt + 40 * i
            raw_name = data[h:h + 8].rstrip(b"\0").decode("latin-1")
            if raw_name.startswith("/"):
                at = strings + int(raw_name[1:])
                raw_name = data[at:data.index(b"\0", at)].decode("latin-1")
            _, _, size, ptr, relptr, _, nrel, _, flags = struct.unpack_from("<IIIIIIHHI", data, h + 8)
            if flags & 0x01000000 and nrel == 0xFFFF:  # IMAGE_SCN_LNK_NRELOC_OVFL
                nrel = struct.unpack_from("<I", data, relptr + 4)[0]
                relptr += 10
                nrel -= 1
            relocs = [struct.unpack_from("<IIH", data, relptr + 10 * j) for j in range(nrel)]
            self.sections.append(dict(name=raw_name, size=size, ptr=ptr, flags=flags, relocs=relocs,
                                      symbols=[], assoc=None))
        self.symbols = [None] * nsym
        i = 0
        while i < nsym:
            at = symptr + 18 * i
            short = data[at:at + 8]
            if short[:4] == b"\0\0\0\0":
                off = strings + struct.unpack_from("<I", short, 4)[0]
                sym_name = data[off:data.index(b"\0", off)].decode("latin-1")
            else:
                sym_name = short.rstrip(b"\0").decode("latin-1")
            value, section, _, klass, naux = struct.unpack_from("<IhHBB", data, at + 8)
            aux = data[at + 18:at + 18 + 18 * naux]
            self.symbols[i] = dict(name=sym_name, value=value, section=section, klass=klass, aux=aux)
            # Every symbol a section defines tells it apart from same-named
            # ones (a weak function's is its hidden `.weak.*.default`), but
            # not the section's own name symbol, which they all share.
            if section > 0 and not (klass == 3 and naux):
                self.sections[section - 1]["symbols"].append(sym_name)
            # A section definition's aux record names the section an
            # associative COMDAT (a function's .pdata, .xdata) belongs to.
            if section > 0 and klass == 3 and naux and len(aux) >= 15 and aux[14] == 5:
                self.sections[section - 1]["assoc"] = struct.unpack_from("<H", aux, 12)[0] - 1
            i += 1 + naux

    def bytes(self, section, offset, size):
        s = self.sections[section]
        if not s["ptr"]:
            return bytes(size)
        return self.data[s["ptr"] + offset:s["ptr"] + offset + size]


def archive_members(path):
    """{member name: bytes} of an MSVC or GNU ar archive (.lib)."""
    data, at, members, names = Path(path).read_bytes(), 8, {}, b""
    while at + 60 <= len(data):
        header = data[at:at + 60]
        name, size = header[:16].decode("latin-1").strip(), int(header[48:58])
        body = data[at + 60:at + 60 + size]
        if name == "//":
            names = body
        elif name.startswith("/") and name[1:].isdigit():
            start = int(name[1:])
            end = min(i for i in (names.find(b"\0", start), names.find(b"/\n", start), len(names)) if i >= 0)
            members.setdefault(names[start:end].decode("latin-1"), body)
        elif name != "/":
            members.setdefault(name.rstrip("/"), body)
        at += 60 + size + (size & 1)
    return members


class Image:
    """The linked PE: sections, base relocations, imports and the map."""

    def __init__(self, path, map_path):
        self.data = data = Path(path).read_bytes()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        nsec, opt_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        self.base = struct.unpack_from("<Q", data, opt + 24)[0]
        self.sections = []
        for i in range(nsec):
            h = opt + opt_size + 40 * i
            name = data[h:h + 8].rstrip(b"\0").decode("latin-1")
            vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, h + 8)
            self.sections.append(dict(name=name, rva=rva, size=vsize, rawsize=rawsize, ptr=rawptr))
        readobj = lambda flag: subprocess.run([READOBJ, flag, path], capture_output=True, text=True,
                                              check=True).stdout
        # ABSOLUTE entries only pad a block, at its page's address: skip them.
        self.base_relocs = {int(m[2], 16): m[1] for m in re.finditer(
            r"Type: (\w+)\s+Address: (0x[0-9A-Fa-f]+)", readobj("--coff-basereloc"))
            if m[1] != "ABSOLUTE"}
        self.has_base_relocs = any(s["name"] == ".reloc" for s in self.sections)
        # name -> IAT slot RVA, in each import's symbol order.
        self.iat = {}
        for block in readobj("--coff-imports").split("Import {")[1:]:
            table = re.search(r"ImportAddressTableRVA: (0x[0-9A-Fa-f]+)", block)
            if not table:
                continue
            for i, sym in enumerate(re.findall(r"Symbol: (\S+)", block)):
                self.iat[sym] = int(table[1], 16) + 8 * i
        self.contributions, self.symbols = [], {}
        current = None
        for line in Path(map_path).read_text().splitlines():
            m = re.match(r"\s*([0-9a-fA-F]+) ([0-9a-fA-F]+)\s+(\d+) (\s*)(.*)", line)
            if not m:
                continue
            rva, size, indent, rest = int(m[1], 16), int(m[2], 16), len(m[4]), m[5]
            if indent == 0:
                continue  # an output section
            if indent < 12:
                current = dict(rva=rva, size=size, input=rest, symbols=[])
                self.contributions.append(current)
            elif current is not None:
                current["symbols"].append(rest)
                self.symbols.setdefault(rest, rva)

    def section_at(self, rva):
        for i, s in enumerate(self.sections):
            if s["rva"] <= rva < s["rva"] + max(s["size"], s["rawsize"]):
                return i, s
        return None, None

    def read(self, rva, size):
        _, s = self.section_at(rva)
        if s is None or rva - s["rva"] + size > s["rawsize"]:
            return None
        at = s["ptr"] + rva - s["rva"]
        return self.data[at:at + size]

    def u32(self, rva):
        raw = self.read(rva, 4)
        return None if raw is None else struct.unpack("<I", raw)[0]


class Verifier:
    def __init__(self, image, map_path, archives=()):
        self.out = Image(image, map_path)
        self.objects, cache = {}, {}
        members = {}
        for archive in archives:
            for member, body in archive_members(archive).items():
                members.setdefault(member, body)
                members.setdefault(Path(member).name, body)
        for c in self.out.contributions:
            m = re.fullmatch(r"(.*):\((.*)\)", c["input"])
            if not m:
                continue
            file = m[1]
            if file in self.objects:
                continue
            archive = re.fullmatch(r"(.*)\((.*)\)", file)
            try:
                if archive:
                    members = cache.setdefault(archive[1], archive_members(archive[1]))
                    member = members.get(archive[2]) or members.get(Path(archive[2]).name)
                    self.objects[file] = Object(file, member) if member else None
                elif Path(file).exists():
                    self.objects[file] = Object(file, Path(file).read_bytes())
                else:
                    self.objects[file] = Object(file, members[file]) if file in members else None
            except (OSError, ValueError, struct.error):
                self.objects[file] = None
        self.match_contributions()
        self.stats, self.failures = Counter(), []

    def match_contributions(self):
        """{(file, section index): RVA}. Same-named sections of one object
        (one `.text$mn` per function) are told apart by the symbols each
        defines, then by size; symbol-less associative ones (each function's
        .pdata) by where their function landed; the rest in input order."""
        placed = self.place_section = {}
        by_object = defaultdict(list)
        for c in self.out.contributions:
            m = re.fullmatch(r"(.*):\((.*)\)", c["input"])
            if m and self.objects.get(m[1]) is not None:
                by_object[m[1]].append((m[2], c))
        for file, entries in by_object.items():
            obj = self.objects[file]
            free = set(range(len(obj.sections)))
            deferred = []
            for name, c in entries:
                candidates = [i for i in sorted(free) if obj.sections[i]["name"] == name]
                named = [i for i in candidates if set(c["symbols"]) & set(obj.sections[i]["symbols"])]
                if named:
                    candidates = named
                elif any(obj.sections[i]["assoc"] is not None for i in candidates):
                    deferred.append((name, c))
                    continue
                sized = [i for i in candidates if obj.sections[i]["size"] == c["size"]]
                candidates = sized or candidates
                if len(candidates) > 1 and not named:
                    # Symbol-less ties (constant-pool .rdata, jump tables):
                    # the one whose bytes, relocated fields included, the
                    # output holds there.
                    candidates.sort(key=lambda i: (not self.same_bytes(obj, i, c["rva"]),
                                                   not self.consistent(file, obj, i, c["rva"])))
                if candidates:
                    placed[(file, candidates[0])] = c["rva"]
                    free.discard(candidates[0])
            # Symbol-less ones (each function's .pdata and .xdata): the free
            # candidate whose unrelocated bytes the output holds there, else
            # the one whose associated section lies lowest.
            for name, c in deferred:
                candidates = [i for i in sorted(free) if obj.sections[i]["name"] == name
                              and obj.sections[i]["size"] == c["size"]]
                candidates.sort(key=lambda i: (not self.same_bytes(obj, i, c["rva"]),
                                               not self.consistent(file, obj, i, c["rva"]),
                                               placed.get((file, obj.sections[i]["assoc"]), 1 << 40)))
                if candidates:
                    placed[(file, candidates[0])] = c["rva"]
                    free.discard(candidates[0])
        return placed

    def consistent(self, file, obj, section, rva):
        """Whether the section's 32-bit relative and image-relative fields,
        resolved as if it sat at `rva`, match what the output holds there.
        Placement only: the checks proper run later."""
        for offset, symbol, rtype in obj.sections[section]["relocs"]:
            kind = (A64 if obj.machine == ARM64 else X64).get(rtype, "")
            if kind not in ("ADDR32NB", "REL32"):
                continue
            expected = self.target(file, symbol)
            raw = self.out.read(rva + offset, 4)
            if expected[0] != "rva" or raw is None:
                continue
            addend = sext(int.from_bytes(obj.bytes(section, offset, 4), "little"), 32)
            value = int.from_bytes(raw, "little")
            if kind == "ADDR32NB":
                want = (expected[1] + addend) & 0xFFFFFFFF
            else:
                want = (expected[1] + addend - (rva + offset + 4)) & 0xFFFFFFFF
            if value != want:
                return False
        return True

    def same_bytes(self, obj, section, rva):
        s = obj.sections[section]
        data = bytearray(obj.bytes(section, 0, s["size"]))
        got = self.out.read(rva, s["size"])
        if got is None or not s["ptr"]:
            return False
        for offset, _, rtype in s["relocs"]:
            arm64 = obj.machine == ARM64
            width = 8 if (rtype == 0xE if arm64 else rtype == 1) else 2 if rtype == (0xD if arm64 else 0xA) else 4
            data[offset:offset + width] = got[offset:offset + width]
        return bytes(data) == got

    def target(self, file, index):
        """("rva", value), ("abs", value), ("bytes", data) or ("unknown", why)."""
        obj = self.objects[file]
        sym = obj.symbols[index]
        if sym is None:
            return ("unknown", "aux record")
        if sym["section"] == -1:
            return ("abs", sym["value"])
        if sym["section"] > 0:
            rva = self.place_section.get((file, sym["section"] - 1))
            if sym["klass"] == 2 and sym["name"] in self.out.symbols:
                return ("rva", self.out.symbols[sym["name"]])
            if rva is not None:
                twins = self.twins(file, sym["section"] - 1)
                if len(twins) > 1:
                    return ("any", [twin + sym["value"] for twin in twins])
                return ("rva", rva + sym["value"])
            section = obj.sections[sym["section"] - 1]
            if not section["flags"] & 0x80 and section["name"].startswith(".rdata"):
                return ("bytes", obj.bytes(sym["section"] - 1, sym["value"],
                                           max(1, min(64, section["size"] - sym["value"]))))
            return ("unknown", "target section not placed")
        name = sym["name"]
        if name in self.out.symbols:
            return ("rva", self.out.symbols[name])
        if name.startswith("__imp_") and name[6:] in self.out.iat:
            return ("rva", self.out.iat[name[6:]])
        if name in self.out.iat:
            return ("import", self.out.iat[name])
        if sym["klass"] == 105 and len(sym["aux"]) >= 4:  # weak external: its default
            return self.target(file, struct.unpack_from("<I", sym["aux"], 0)[0])
        return ("unknown", f"undefined {name}")

    def twins(self, file, section):
        """Placed RVAs of the byte-identical, symbol-less sections of the
        same name in this object (two functions' identical unwind data):
        pointing at any of them is equivalent."""
        obj = self.objects[file]
        me = obj.sections[section]
        if me["symbols"] or me["relocs"]:
            return []
        content = obj.bytes(section, 0, me["size"])
        return [self.place_section[(file, i)] for i, s in enumerate(obj.sections)
                if s["name"] == me["name"] and s["size"] == me["size"] and not s["symbols"]
                and not s["relocs"] and (file, i) in self.place_section
                and obj.bytes(i, 0, s["size"]) == content]

    def reaches(self, actual, expected):
        if expected[0] == "any":
            return actual in expected[1]
        if expected[0] == "import":
            return self.thunk_slot(actual) == expected[1]
        if expected[0] == "rva":
            if actual == expected[1]:
                return True
            # A call to an import goes through a thunk that jumps through
            # the import's address-table slot.
            return self.thunk_slot(actual) == expected[1]
        if expected[0] == "bytes":
            return self.out.read(actual, len(expected[1])) == expected[1]
        return False

    def thunk_slot(self, rva):
        raw = self.out.read(rva, 12)
        if raw is None:
            return None
        if raw[:2] == b"\xff\x25":  # jmp qword ptr [rip + disp32]
            return rva + 6 + sext(int.from_bytes(raw[2:6], "little"), 32)
        adrp, ldr, br = struct.unpack("<III", raw)
        if adrp & 0x9F00001F == 0x90000010 and br == 0xD61F0200:
            page = (rva & ~0xFFF) + (sext((adrp >> 29) & 3 | ((adrp >> 5) & 0x7FFFF) << 2, 21) << 12)
            return page + (((ldr >> 10) & 0xFFF) << 3)
        return None

    def exception_entries(self, file, obj, index):
        """The linker sorts the exception table by function address, so an
        input .pdata entry need not stay where its section was placed: each
        must appear, resolved, somewhere in the output's .pdata."""
        if not hasattr(self, "output_pdata"):
            self.output_pdata = set()
            for s in self.out.sections:
                if s["name"] == ".pdata":
                    width = 8 if obj.machine == ARM64 else 12
                    data = self.out.read(s["rva"], s["size"]) or b""
                    for at in range(0, len(data) - width + 1, width):
                        self.output_pdata.add(struct.unpack_from("<II" if width == 8 else "<III", data, at))
        width = 8 if obj.machine == ARM64 else 12
        section = obj.sections[index]
        relocs = {offset: (symbol, rtype) for offset, symbol, rtype in section["relocs"]}
        for at in range(0, section["size"] - width + 1, width):
            options = [[]]
            for field in range(at, at + width, 4):
                literal = int.from_bytes(obj.bytes(index, field, 4), "little")
                if field not in relocs:
                    values = [literal]
                else:
                    expected = self.target(file, relocs[field][0])
                    if expected[0] == "rva":
                        values = [(expected[1] + literal) & 0xFFFFFFFF]
                    elif expected[0] == "any":
                        values = [(candidate + literal) & 0xFFFFFFFF for candidate in expected[1]]
                    else:
                        values = None
                if values is None:
                    options = None
                    break
                options = [o + [v] for o in options for v in values]
            if options is None:
                self.stats["exception entry with an unplaced target"] += 1
                continue
            ok = any(tuple(o) in self.output_pdata for o in options)
            self.check("exception entry", ok,
                       f"{file} .pdata+{at:#x}: no output entry {[hex(v) for v in options[0]]}")

    def check(self, label, ok, detail):
        self.stats[label + (" ok" if ok else " WRONG")] += 1
        if not ok:
            self.failures.append(f"{label}: {detail}")

    def run(self):
        for file, obj in self.objects.items():
            if obj is None:
                self.stats["unreadable input"] += 1
                continue
            for index, section in enumerate(obj.sections):
                if section["flags"] & 0x800 or section["name"].startswith(".debug"):
                    self.stats[f"skipped {section['name']}"] += len(section["relocs"])
                    continue
                if section["name"] == ".pdata" and (file, index) in self.place_section:
                    self.exception_entries(file, obj, index)
                    continue
                base = self.place_section.get((file, index))
                for offset, symbol, rtype in section["relocs"]:
                    if base is None:
                        self.stats["dropped site"] += 1
                        continue
                    self.one(file, obj, index, base + offset, offset, symbol, rtype)
        return not self.failures

    def one(self, file, obj, section, site, offset, symbol, rtype):
        expected = self.target(file, symbol)
        if expected[0] != "any":
            return self.judge(file, obj, section, site, offset, rtype, expected)
        # Byte-identical twins: right if it reaches any of them.
        outcomes = []
        for candidate in expected[1]:
            trial = []
            self.check = lambda label, ok, detail, trial=trial: trial.append((label, ok, detail))
            self.judge(file, obj, section, site, offset, rtype, ("rva", candidate))
            del self.check
            outcomes.append(trial)
            if trial and all(ok for _, ok, _ in trial):
                break
        for label, ok, detail in outcomes[-1]:
            self.check(label, ok, detail)

    def judge(self, file, obj, section, site, offset, rtype, expected):
        arm64 = obj.machine == ARM64
        name = (A64 if arm64 else X64).get(rtype, f"type {rtype}")
        where = f"{file} {obj.sections[section]['name']}+{offset:#x} at RVA {site:#x}"
        if expected[0] == "unknown":
            self.stats[f"target {expected[1].split()[0]}"] += 1
            return
        base = self.out.base
        if name in ("ADDR64", "ADDR32", "ADDR32NB", "SECREL", "SECTION", "REL32") or (
                not arm64 and name.startswith("REL32")):
            width = 8 if name == "ADDR64" else 2 if name == "SECTION" else 4
            addend = sext(int.from_bytes(obj.bytes(section, offset, width), "little"), 8 * width)
            raw = self.out.read(site, width)
            value = int.from_bytes(raw, "little") if raw else None
            if name == "SECTION":
                index, _ = self.out.section_at(expected[1]) if expected[0] == "rva" else (None, None)
                return self.check(name, index is not None and value == index + 1,
                                  f"{where} holds {value}, expected section {index}")
            if expected[0] in ("bytes", "import"):
                if name == "ADDR64" and self.out.has_base_relocs:
                    self.check("ADDR64 base relocation", self.out.base_relocs.get(site) == "DIR64",
                               f"{where} has no DIR64 base relocation")
                if name in ("ADDR64", "ADDR32"):
                    actual = (value - base) & MASK64
                elif name == "ADDR32NB":
                    actual = value
                elif name.startswith("REL32"):
                    extra = 0 if name == "REL32" else int(name[-1])
                    actual = site + 4 + extra + sext(value, 32)
                else:
                    return
                return self.check(name, self.reaches(actual - addend, expected),
                                  f"{where} reaches {actual:#x}, expected {expected}")
            target = expected[1] if expected[0] == "rva" else expected[1] - base
            if name == "ADDR64":
                ok = value == (base + target + addend) & MASK64
                needs_base = expected[0] == "rva"
                if ok and needs_base and self.out.has_base_relocs:
                    self.check("ADDR64 base relocation", self.out.base_relocs.get(site) == "DIR64",
                               f"{where} has no DIR64 base relocation")
            elif name == "ADDR32":
                ok = value == (base + target + addend) & 0xFFFFFFFF
            elif name == "ADDR32NB":
                ok = value == (target + addend) & 0xFFFFFFFF
            elif name == "SECREL":
                _, s = self.out.section_at(target)
                ok = s is not None and value == (target - s["rva"] + addend) & 0xFFFFFFFF
            else:
                extra = 0 if name == "REL32" else int(name[-1])
                actual = site + 4 + extra + sext(value, 32)
                ok = actual - addend == target or self.reaches(actual - addend, ("rva", target))
            return self.check(name, ok, f"{where} holds {value:#x}, expected target {target:#x}+{addend}")
        if not arm64:
            self.stats[f"unhandled {name}"] += 1
            return
        word, original = self.out.u32(site), int.from_bytes(obj.bytes(section, offset, 4), "little")
        if name == "BRANCH26" and expected[0] in ("rva", "import") and word is not None:
            actual = site + (sext(word & 0x3FFFFFF, 26) << 2)
            addend = sext(original & 0x3FFFFFF, 26) << 2
            ok = (expected[0] == "rva" and actual - addend == expected[1]) or self.reaches(
                actual - addend, expected)
            return self.check(name, ok, f"{where} reaches {actual:#x}, expected {expected}")
        if expected[0] != "rva" or word is None:
            self.stats[f"unchecked {name}"] += 1
            return
        target = expected[1]
        if name == "BRANCH26":
            actual = site + (sext(word & 0x3FFFFFF, 26) << 2)
            addend = sext(original & 0x3FFFFFF, 26) << 2
            ok = actual - addend == target or self.reaches(actual - addend, expected)
            return self.check(name, ok, f"{where} reaches {actual:#x}, expected {target:#x}")
        if name in ("PAGEBASE_REL21", "REL21"):
            addend = (original >> 29) & 3 | ((original >> 3) & 0x1FFFFC)
            immediate = sext((word >> 29) & 3 | ((word >> 5) & 0x7FFFF) << 2, 21)
            if name == "REL21":
                ok = site + immediate == target + addend
            else:
                ok = (site & ~0xFFF) + (immediate << 12) == (target + addend) & ~0xFFF
            return self.check(name, ok, f"{where} {word:#010x}, expected target {target:#x}+{addend:#x}")
        if name.startswith("SECREL_"):
            # The target's offset in its output section, split over add/ldr
            # immediates (thread-local variables).
            _, out_section = self.out.section_at(target)
            if out_section is None:
                return self.check(name, False, f"{where} target {target:#x} is in no section")
            secrel = target - out_section["rva"]
            part = (secrel >> 12) & 0xFFF if name == "SECREL_HIGH12A" else secrel & 0xFFF
            scale = 0
            if name == "SECREL_LOW12L":
                scale = word >> 30
                if word & 0x04000000 and scale == 0 and (word >> 23) & 1:
                    scale = 4
            expected_imm = ((part >> scale) + ((original >> 10) & 0xFFF)) & 0xFFF
            return self.check(name, (word >> 10) & 0xFFF == expected_imm,
                              f"{where} imm {(word >> 10) & 0xFFF:#x}, expected {expected_imm:#x}")
        if name in ("PAGEOFFSET_12A", "PAGEOFFSET_12L"):
            scale = 0
            if name == "PAGEOFFSET_12L":
                scale = word >> 30
                if word & 0x04000000 and scale == 0 and (word >> 23) & 1:
                    scale = 4
            expected_imm = (((target & 0xFFF) >> scale) + ((original >> 10) & 0xFFF)) & 0xFFF
            return self.check(name, (word >> 10) & 0xFFF == expected_imm,
                              f"{where} imm {(word >> 10) & 0xFFF:#x}, expected {expected_imm:#x}")
        self.stats[f"unhandled {name}"] += 1


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    verifier = Verifier(sys.argv[1], sys.argv[2], sys.argv[3:])
    ok = verifier.run()
    for label, count in sorted(verifier.stats.items()):
        print(f"{count:8d}  {label}")
    for failure in verifier.failures[:50]:
        print("WRONG", failure)
    if len(verifier.failures) > 50:
        print(f"... and {len(verifier.failures) - 50} more")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
