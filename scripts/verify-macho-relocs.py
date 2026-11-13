#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check every relocation of a Mach-O link against the linked output.

    scripts/verify-macho-relocs.py OUTPUT MAP

MAP is the link's `-map` file, which names every input object (archive
members as `lib.a(member.o)`) and gives each kept atom's output address. For
every relocation in every input, the verifier finds where its site landed,
decodes the instruction or pointer there, and checks that it reaches the
target the relocation names: the symbol plus addend, its stub, GOT or
thread-pointer slot, or (for literals) bytes equal to the input's. Linker
rewrites are accepted when they still reach the target: `adr`/`nop` for
`adrp` pairs, direct `add`/`leaq` for GOT loads, literal loads, branch
thunks.

It shares no code with Bald: objects are parsed here, and the output's
fixups and indirect symbols come from llvm-objdump. Relocations it cannot
judge (in __eh_frame, __compact_unwind, debug sections, non-extern
SUBTRACTOR pairs, sites in dropped atoms) are counted, not checked. Exits 1
if any checked relocation is wrong.
"""

import bisect
import os
import shutil
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

OBJDUMP = os.environ.get("LLVM_OBJDUMP") or shutil.which("llvm-objdump") or "llvm-objdump-18"
MASK64 = (1 << 64) - 1
CPU_ARM64, CPU_X86_64 = 0x0100000C, 0x01000007
N_TYPE, N_SECT, N_UNDF, N_EXT, N_STAB = 0x0E, 0x0E, 0x00, 0x01, 0xE0
S_CSTRING, S_LITERAL4, S_LITERAL8, S_LITERAL16 = 2, 3, 4, 0xE
LITERALS = {S_CSTRING, S_LITERAL4, S_LITERAL8, S_LITERAL16}
SKIPPED_SECTIONS = {("__LD", "__compact_unwind"), ("__TEXT", "__eh_frame")}

A64 = dict(UNSIGNED=0, SUBTRACTOR=1, BRANCH26=2, PAGE21=3, PAGEOFF12=4, GOT_LOAD_PAGE21=5,
           GOT_LOAD_PAGEOFF12=6, POINTER_TO_GOT=7, TLVP_LOAD_PAGE21=8, TLVP_LOAD_PAGEOFF12=9,
           ADDEND=10, AUTHENTICATED_POINTER=11)
X64 = dict(UNSIGNED=0, SIGNED=1, BRANCH=2, GOT_LOAD=3, GOT=4, SUBTRACTOR=5, SIGNED_1=6,
           SIGNED_2=7, SIGNED_4=8, TLV=9)


class Expect:
    """What a relocation must reach. kind "addr": base + addend; "import":
    the named symbol (+ addend) of another image; "bytes": a literal equal to
    `data`; "dropped": nothing the verifier can place. `name` is set for a
    weak definition, which the image may also bind by name so that dyld can
    coalesce it with another image's copy."""

    def __init__(self, kind, base=0, addend=0, name=None, data=b""):
        self.kind, self.base, self.addend, self.name, self.data = kind, base, addend, name, data

    def __repr__(self):
        if self.kind == "addr":
            return f"{self.base + self.addend:#x}" + (f" (weak {self.name})" if self.name else "")
        if self.kind == "import":
            return f"import {self.name}+{self.addend}"
        return f"{self.kind} {self.data[:24]!r}"


def sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def cstr(data, at):
    end = data.index(b"\0", at)
    return data[at:end].decode("utf-8", "replace")


class Object:
    """A relocatable Mach-O object: sections, symbols and relocations."""

    def __init__(self, name, data):
        self.name, self.data = name, data
        magic, self.cpu, _, filetype, ncmds = struct.unpack_from("<IiiII", data, 0)
        if magic != 0xFEEDFACF or filetype != 1:
            raise ValueError(f"{name}: not a 64-bit Mach-O object")
        self.sections, self.symbols, self.hints, at = [], [], [], 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, at)
            if cmd == 0x19:
                nsects = struct.unpack_from("<I", data, at + 64)[0]
                for i in range(nsects):
                    s = at + 72 + 80 * i
                    sect, seg = data[s:s + 16].rstrip(b"\0").decode(), data[s + 16:s + 32].rstrip(b"\0").decode()
                    addr, ssize, off, _, reloff, nreloc, flags = struct.unpack_from("<QQIIIII", data, s + 32)
                    relocs = [struct.unpack_from("<iI", data, reloff + 8 * j) for j in range(nreloc)]
                    self.sections.append(dict(seg=seg, sect=sect, addr=addr, size=ssize, off=off,
                                              flags=flags, relocs=relocs))
            elif cmd == 0x2E:  # LC_LINKER_OPTIMIZATION_HINT: uleb (kind, count, addresses...)
                dataoff, datasize = struct.unpack_from("<II", data, at + 8)
                values, value, shift = [], 0, 0
                for byte in data[dataoff:dataoff + datasize]:
                    value |= (byte & 0x7F) << shift
                    shift += 7
                    if not byte & 0x80:
                        values.append(value)
                        value, shift = 0, 0
                i = 0
                while i + 1 < len(values) and values[i]:
                    kind, count = values[i], values[i + 1]
                    self.hints.append((kind, values[i + 2:i + 2 + count]))
                    i += 2 + count
            elif cmd == 0x2:
                symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", data, at + 8)
                for i in range(nsyms):
                    strx, ntype, nsect, desc, value = struct.unpack_from("<IBBhQ", data, symoff + 16 * i)
                    self.symbols.append(dict(name=cstr(data, stroff + strx), type=ntype, sect=nsect,
                                             desc=desc, value=value))
            at += size

    def section_of(self, addr):
        for index, s in enumerate(self.sections):
            if s["addr"] <= addr < s["addr"] + max(s["size"], 1):
                return index
        return None

    def bytes_at(self, addr, size):
        s = self.sections[self.section_of(addr)]
        if s["off"] == 0:
            return bytes(size)
        at = s["off"] + addr - s["addr"]
        return self.data[at:at + size]


def archive_members(path):
    """{member name: bytes} of a BSD or GNU ar archive."""
    data, at, members, names = Path(path).read_bytes(), 8, {}, b""
    while at + 60 <= len(data):
        header = data[at:at + 60]
        name, size = header[:16].decode().strip(), int(header[48:58])
        body = data[at + 60:at + 60 + size]
        if name.startswith("#1/"):
            length = int(name[3:])
            name, body = body[:length].rstrip(b"\0").decode(), body[length:]
        elif name == "//":
            names = body
        elif name.startswith("/") and name[1:].isdigit():
            start = int(name[1:])
            name = names[start:names.index(b"/\n", start)].decode()
        else:
            name = name.rstrip("/")
        members[name] = body
        at += 60 + size + (size & 1)
    return members


class Output:
    """The linked image: sections, atom addresses from the map, fixups."""

    def __init__(self, path, map_path):
        self.data = Path(path).read_bytes()
        self.sections, at, self.header = [], 32, 0
        ncmds = struct.unpack_from("<I", self.data, 16)[0]
        self.chained = False
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", self.data, at)
            if cmd == 0x19:
                segname = self.data[at + 8:at + 24].rstrip(b"\0").decode()
                if segname == "__TEXT":
                    self.header = struct.unpack_from("<Q", self.data, at + 24)[0]
                for i in range(struct.unpack_from("<I", self.data, at + 64)[0]):
                    s = at + 72 + 80 * i
                    sect = self.data[s:s + 16].rstrip(b"\0").decode()
                    seg = self.data[s + 16:s + 32].rstrip(b"\0").decode()
                    addr, ssize, off = struct.unpack_from("<QQI", self.data, s + 32)
                    flags = struct.unpack_from("<I", self.data, s + 64)[0]
                    self.sections.append(dict(seg=seg, sect=sect, addr=addr, size=ssize, off=off,
                                              type=flags & 0xFF))
            elif cmd == 0x80000034:
                self.chained = True
            at += size
        self.objects, self.atoms = {}, defaultdict(dict)
        part = None
        for line in Path(map_path).read_text().splitlines():
            if line.startswith("# Object files:"):
                part = "objects"
            elif line.startswith("# Symbols:"):
                part = "symbols"
            elif line.startswith("#"):
                part = None if line.startswith("# Sections") else part
            elif part == "objects" and (m := re.match(r"\[\s*(\d+)\] (.*)", line)):
                self.objects[int(m[1])] = m[2]
            elif part == "symbols" and (m := re.match(r"(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+\[\s*(\d+)\] (.*)", line)):
                self.atoms[int(m[3])][m[4]] = (int(m[1], 16), int(m[2], 16))
        self.fixups, self.slots = {}, defaultdict(dict)
        dump = lambda *args: subprocess.run([OBJDUMP, "--macho", *args, path], capture_output=True,
                                            text=True, check=True).stdout
        if self.chained:
            for line in dump("--dyld-info").splitlines():
                f = line.split()
                if len(f) >= 6 and f[2].startswith("0x") and f[4] in ("rebase", "bind"):
                    addr = int(f[2], 16)
                    self.fixups[addr] = (("rebase", int(f[5], 16)) if f[4] == "rebase"
                                         else ("bind", f[-1], int(f[5], 16)))
        else:
            for line in dump("--rebase").splitlines():
                f = line.split()
                if len(f) == 4 and f[2].startswith("0x"):
                    addr = int(f[2], 16)
                    self.fixups[addr] = ("rebase", self.u64(addr))
            for line in dump("--bind", "--weak-bind", "--lazy-bind").splitlines():
                f = line.split()
                if len(f) >= 5 and f[2].startswith("0x"):
                    addend = int(f[4]) if len(f) >= 7 and re.fullmatch(r"-?\d+", f[4]) else 0
                    self.fixups[int(f[2], 16)] = ("bind", f[-1], addend)
        section = None
        for line in dump("--indirect-symbols").splitlines():
            if m := re.match(r"Indirect symbols for \((\w+),(\w+)\)", line):
                section = m[2]
            elif section and (m := re.match(r"(0x[0-9a-f]+)\s+(?:\d+ (\S+)|LOCAL)", line)):
                self.slots[section][int(m[1], 16)] = m[2]

    def section_at(self, addr):
        for s in self.sections:
            if s["addr"] <= addr < s["addr"] + s["size"]:
                return s
        return None

    def read(self, addr, size):
        s = self.section_at(addr)
        if s is None or s["off"] == 0:
            return None
        at = s["off"] + addr - s["addr"]
        return self.data[at:at + size]

    def u32(self, addr):
        raw = self.read(addr, 4)
        return None if raw is None else struct.unpack("<I", raw)[0]

    def u64(self, addr):
        raw = self.read(addr, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    def stub_slot(self, stub):
        """The pointer slot a stub jumps through: `adrp x16; ldr x16; br
        x16` on arm64, `jmp *slot(%rip)` on x86-64."""
        first = self.u32(stub)
        if first is None:
            return None
        if first & 0x9F00001F == 0x90000010:
            page = (stub & ~0xFFF) + (sext((first >> 29) & 3 | ((first >> 5) & 0x7FFFF) << 2, 21) << 12)
            load = self.u32(stub + 4)
            return page + (((load >> 10) & 0xFFF) << 3) if load is not None else None
        raw = self.read(stub, 6)
        if raw and raw[:2] == b"\xff\x25":
            return stub + 6 + sext(int.from_bytes(raw[2:6], "little"), 32)
        return None

    def slot_target(self, slot):
        """What a GOT or thread-pointer slot holds: an address or a name."""
        fixup = self.fixups.get(slot)
        if fixup is None:
            value = self.u64(slot)
            return None if value is None else ("rebase", value)
        return fixup


class Verifier:
    def __init__(self, output, map_path):
        self.out = Output(output, map_path)
        self.objects = {}
        cache = {}
        for index, name in self.out.objects.items():
            if name == "linker synthesized":
                continue
            if m := re.fullmatch(r"(.*)\((.*)\)", name):
                members = cache.setdefault(m[1], archive_members(m[1]))
                if m[2] not in members:
                    continue
                self.objects[index] = Object(name, members[m[2]])
            else:
                self.objects[index] = Object(name, Path(name).read_bytes())
        # Kept external definitions by name, wherever they came from, and
        # what the linker defines: commons, the header, section bounds.
        self.globals = {name: addr for name, (addr, _) in self.out.atoms[0].items()}
        self.weak = set()
        for name in ("___dso_handle", "__mh_dylib_header", "__mh_execute_header"):
            self.globals[name] = self.out.header
        for section in self.out.sections:
            bounds = (section["addr"], section["addr"] + section["size"])
            for kind, addr in zip(("start", "end"), bounds):
                self.globals.setdefault(f"section${kind}${section['seg']}${section['sect']}", addr)
        for index, obj in self.objects.items():
            for sym in obj.symbols:
                defined = sym["type"] & N_TYPE == N_SECT
                common = sym["type"] & N_TYPE == N_UNDF and sym["value"] != 0
                if sym["type"] & N_EXT and (defined or common) and sym["name"] in self.out.atoms[index]:
                    self.globals.setdefault(sym["name"], self.out.atoms[index][sym["name"]][0])
                    if sym["desc"] & 0x80:  # N_WEAK_DEF
                        self.weak.add(sym["name"])
        self.stats, self.failures = Counter(), []
        self.anchors, self.content = {}, {}
        self.nops, self.exact, self.pair_key, self.adrp_pages = [], set(), None, set()

    # Where an input address landed. Its atom starts at the nearest symbol at
    # or before it in the same input section. A symbol the map lists gives
    # the atom's address; an assembler-local label (`ltmp3`, `l_anon...`),
    # which maps leave out, is found by content: the atom's bytes with every
    # relocated field masked must match exactly one place in the output.
    def place(self, index, addr):
        obj = self.objects[index]
        section = obj.section_of(addr)
        if section is None:
            return None
        if (index, section) not in self.anchors:
            kept = sorted((sym["value"], sym["name"]) for sym in obj.symbols
                          if not sym["type"] & N_STAB and sym["type"] & N_TYPE == N_SECT
                          and sym["sect"] - 1 == section)
            self.anchors[(index, section)] = ([value for value, _ in kept], kept)
        values, kept = self.anchors[(index, section)]
        at = bisect.bisect_right(values, addr) - 1
        if at < 0:
            return None
        value, name = kept[at]
        listed = self.out.atoms[index].get(name)
        if listed is not None:
            out, size = listed
            offset = addr - value
            return out + offset if offset <= size else None
        start = self.atom_start(index, section, at)
        if start is None:
            # Atoms the content cannot pin down (a vtable is all pointers):
            # between two placed atoms that kept their input distance,
            # everything kept its input layout.
            before = next((k for k in range(at - 1, max(at - 64, -1), -1)
                           if self.atom_start(index, section, k) is not None), None)
            after = next((k for k in range(at + 1, min(at + 64, len(kept)))
                          if kept[k][0] > value and self.atom_start(index, section, k) is not None), None)
            if before is not None and after is not None:
                low, high = self.atom_start(index, section, before), self.atom_start(index, section, after)
                if high - low == kept[after][0] - kept[before][0]:
                    start = low + value - kept[before][0]
                    self.stats["placed by neighbours"] += 1
        return None if start is None else start + addr - value

    def atom_start(self, index, section, k):
        """Output address of the atom starting at the k-th symbol of an
        input section, from the map or by content; None if unknown."""
        obj = self.objects[index]
        values, kept = self.anchors[(index, section)]
        value = kept[k][0]
        # Labels at the same address name one atom: use a listed one.
        same = [n for v, n in kept if v == value and n in self.out.atoms[index]]
        if same:
            return self.out.atoms[index][same[0]][0]
        end = next((v for v, _ in kept[k + 1:] if v > value), None)
        s = obj.sections[section]
        end = s["addr"] + s["size"] if end is None else end
        return self.by_content(index, section, value, end)

    def by_content(self, index, section, start, end):
        key = (index, section, start)
        if key in self.content:
            return self.content[key]
        obj = self.objects[index]
        s = obj.sections[section]
        found = None
        # Not in code: short functions look alike (`movl x(%rip), %eax;
        # ret`), and a dead-stripped one would match a kept twin. Every
        # function has a symbol the map lists anyway.
        if s["off"] and end > start and not s["flags"] & 0x80000000:
            data = bytearray(obj.bytes_at(start, end - start))
            mask = bytearray(len(data))
            for address, info in s["relocs"]:
                if address < 0:
                    continue
                at = s["addr"] + address - start
                width = 4 if obj.cpu == CPU_ARM64 and (info >> 28) not in (0, 1) else 1 << ((info >> 25) & 3)
                for i in range(max(at, 0), min(at + width, len(data))):
                    mask[i] = 1
            # Search for the longest unrelocated run, then compare the rest.
            runs, run = [], None
            for i, masked in enumerate(mask + b"\1"):
                if not masked and run is None:
                    run = i
                elif masked and run is not None:
                    runs.append((i - run, run))
                    run = None
            if runs and max(runs)[0] >= 8:
                length, offset = max(runs)
                needle = bytes(data[offset:offset + length])
                hits = []
                for out in self.out.sections:
                    if (out["seg"], out["sect"]) != (s["seg"], s["sect"]) or not out["off"]:
                        continue
                    body = self.out.data[out["off"]:out["off"] + out["size"]]
                    hit = body.find(needle)
                    while hit >= 0 and len(hits) < 2:
                        candidate = hit - offset
                        window = body[candidate:candidate + len(data)] if candidate >= 0 else b""
                        if len(window) == len(data) and all(
                                m or a == b for a, b, m in zip(window, data, mask)):
                            hits.append(out["addr"] + candidate)
                        hit = body.find(needle, hit + 1)
                if len(hits) == 1:
                    found = hits[0]
        self.stats["placed by content" if found is not None else "unplaceable by content"] += 1
        self.content[key] = found
        return found

    def target(self, index, sym_index, addend):
        """The Expect a relocation against symbol `sym_index` must meet."""
        obj = self.objects[index]
        sym = obj.symbols[sym_index]
        name = sym["name"]
        if sym["type"] & N_TYPE == N_SECT and not (sym["type"] & N_EXT and name in self.globals):
            return self.local_target(index, sym["value"], addend)
        if name in self.globals:
            return Expect("addr", self.globals[name], addend, name if name in self.weak else None)
        return Expect("import", 0, addend, name)

    def local_target(self, index, base, addend=0):
        addr = base + addend
        obj = self.objects[index]
        section = obj.section_of(addr)
        if section is not None and obj.sections[section]["flags"] & 0xFF in LITERALS:
            s = obj.sections[section]
            kind = s["flags"] & 0xFF
            if kind == S_CSTRING:
                data = obj.bytes_at(s["addr"], s["size"])
                start = data.rfind(b"\0", 0, addr - s["addr"]) + 1
                end = data.index(b"\0", addr - s["addr"])
                return Expect("bytes", data=data[addr - s["addr"]:end + 1])
            width = {S_LITERAL4: 4, S_LITERAL8: 8, S_LITERAL16: 16}[kind]
            base = s["addr"] + (addr - s["addr"]) // width * width
            start = s["addr"] + (addr - s["addr"]) // width * width
            return Expect("bytes", data=obj.bytes_at(addr, start + width - addr))
        placed = self.place(index, addr)
        return Expect("addr", placed) if placed is not None else Expect("dropped")

    def reaches(self, actual, expected, via=None):
        """Does `actual` reach `expected`, directly or through a slot of the
        `via` sections (GOT, thread pointers) or a stub?"""
        if expected.kind == "addr" and actual == (expected.base + expected.addend) & MASK64:
            return True
        if expected.kind == "bytes":
            return self.out.read(actual, len(expected.data)) == expected.data
        # Through a slot, the addend applies to the slot's address.
        slot = actual - expected.addend
        for section in via or ():
            slots = self.out.slots.get(section, {})
            if slot in slots:
                if expected.name is not None and slots[slot] == expected.name:
                    return True
                held = self.out.slot_target(slot)
                if (expected.kind == "addr" and held and held[0] == "rebase"
                        and held[1] == expected.base):
                    return True
                if held and held[0] == "bind" and expected.name is not None and held[1] == expected.name:
                    return True
                # A stub the image resolves itself jumps through a rebased slot.
                if section == "__stubs" and slots[slot] is None:
                    pointer = self.out.stub_slot(slot)
                    if pointer is not None and self.reaches(pointer, expected, ("__got", "__la_symbol_ptr")):
                        return True
        return False

    def stub_or_thunk(self, actual, expected):
        """A branch may go through a stub (imports) or a range thunk."""
        if self.reaches(actual, expected, ("__stubs",)):
            return True
        word = self.out.u32(actual)
        if word is not None and word & 0x9F000000 == 0x90000000:
            add, br = self.out.u32(actual + 4), self.out.u32(actual + 8)
            if add is not None and add & 0xFF800000 == 0x91000000 and br is not None and br & 0xFFFFFC1F == 0xD61F0000:
                page = (actual & ~0xFFF) + (sext((word >> 29) & 3 | ((word >> 5) & 0x7FFFF) << 2, 21) << 12)
                destination = page + ((add >> 10) & 0xFFF)
                return self.reaches(destination, expected, ("__stubs",))
        return False

    def check(self, label, ok, detail):
        self.stats[label + (" ok" if ok else " WRONG")] += 1
        if not ok:
            self.failures.append(f"{label}: {detail}")

    def run(self):
        for index, obj in self.objects.items():
            arm64 = obj.cpu == CPU_ARM64
            for section in obj.sections:
                key = (section["seg"], section["sect"])
                if not section["relocs"]:
                    continue
                if key in SKIPPED_SECTIONS or section["seg"] == "__DWARF":
                    self.stats[f"skipped {section['sect']}"] += len(section["relocs"])
                    continue
                relocs, i, pending = section["relocs"], 0, 0
                while i < len(relocs):
                    address, info = relocs[i]
                    rtype, extern, length = info >> 28, (info >> 27) & 1, (info >> 25) & 3
                    symnum = info & 0xFFFFFF
                    if address < 0:  # scattered: not produced for 64-bit
                        i += 1
                        continue
                    site_in = section["addr"] + address
                    if arm64 and rtype == A64["ADDEND"]:
                        pending = sext(symnum, 24)
                        i += 1
                        continue
                    subtractor = rtype == (A64["SUBTRACTOR"] if arm64 else X64["SUBTRACTOR"])
                    step = 2 if subtractor else 1
                    site = self.place(index, site_in)
                    if site is None:
                        self.stats["dropped site"] += step
                    elif subtractor:
                        self.subtractor(index, obj, site, site_in, relocs[i], relocs[i + 1], arm64)
                    elif arm64:
                        self.arm64(index, obj, site, site_in, rtype, extern, length, symnum, pending)
                    else:
                        self.x86_64(index, obj, site, site_in, rtype, extern, length, symnum)
                    pending = 0
                    i += step
        # A nop'd adrp is also right when an earlier adrp of the same
        # function already loaded the page (ld64's ADRP_ADRP rewrite).
        for key, name, where, pages, index, site_in, expected in self.nops:
            reused = any((key[0], key[1], page) in self.adrp_pages for page in pages)
            folded = self.hint_load_reaches(index, site_in, expected)
            self.check(f"{name} rewritten to nop", key in self.exact or reused or folded,
                       f"{where}: its pair has no half that reaches the target exactly, "
                       "and no adrp loaded its page")
        return not self.failures

    def where(self, obj, site_in, site):
        return f"{obj.name} at input {site_in:#x}, output {site:#x}"

    def pointer(self, index, obj, site, site_in, extern, length, symnum, addend):
        raw = obj.bytes_at(site_in, 1 << length)
        field = int.from_bytes(raw, "little", signed=False)
        if extern:
            expected = self.target(index, symnum, addend + sext(field, 8 << length))
        else:
            expected = self.local_target(index, field, addend)
        if expected.kind == "dropped":
            self.stats["target dropped"] += 1
            return
        fixup = self.out.fixups.get(site)
        section = self.out.section_at(site)
        if section and section["type"] == 0x13 and fixup is None and expected.kind == "addr":
            # A thread-local descriptor's third word: the variable's offset
            # into the thread template (__thread_data, then __thread_bss).
            template = min(s["addr"] for s in self.out.sections if s["type"] in (0x11, 0x12))
            value = self.out.u64(site)
            offset = expected.base + expected.addend - template
            return self.check("tlv offset", value == offset,
                              f"{self.where(obj, site_in, site)} holds {value:#x}, expected {offset:#x}")
        if length == 3 and fixup is not None:
            if fixup[0] == "bind":
                ok = (expected.name is not None and fixup[1] == expected.name
                      and fixup[2] == expected.addend)
            else:
                ok = self.reaches(fixup[1], expected)
        else:
            value = self.out.read(site, 1 << length)
            ok = value is not None and self.reaches(int.from_bytes(value, "little"), expected)
        self.check("pointer", ok, f"{self.where(obj, site_in, site)} expected {expected}, fixup {fixup}")

    def subtractor(self, index, obj, site, site_in, sub, unsigned, arm64):
        length = (sub[1] >> 25) & 3
        if not ((sub[1] >> 27) & 1 and (unsigned[1] >> 27) & 1):
            self.stats["non-extern subtractor"] += 2
            return
        addend = sext(int.from_bytes(obj.bytes_at(site_in, 1 << length), "little"), 8 << length)
        minus = self.target(index, sub[1] & 0xFFFFFF, 0)
        plus = self.target(index, unsigned[1] & 0xFFFFFF, 0)
        if minus.kind != "addr" or plus.kind != "addr":
            self.stats["subtractor of imports or dropped"] += 2
            return
        raw = self.out.read(site, 1 << length)
        value = sext(int.from_bytes(raw, "little"), 8 << length)
        expected = sext(plus.base + plus.addend - minus.base - minus.addend + addend, 8 << length)
        self.check("subtractor", value == expected,
                   f"{self.where(obj, site_in, site)} holds {value:#x}, expected {expected:#x}")

    def arm64(self, index, obj, site, site_in, rtype, extern, length, symnum, addend):
        if rtype == A64["UNSIGNED"]:
            return self.pointer(index, obj, site, site_in, extern, length, symnum, addend)
        if rtype == A64["AUTHENTICATED_POINTER"]:
            self.stats["arm64e pointer"] += 1
            return
        expected = self.target(index, symnum, addend) if extern else None
        # An adrp/add or adrp/ldr pair's halves name the same symbol and
        # addend; a nop'd half needs its partner rewritten to reach exactly.
        self.pair_key = (index, site_in & ~0xFFFFF, symnum, addend, rtype in (
            A64["TLVP_LOAD_PAGE21"], A64["TLVP_LOAD_PAGEOFF12"]) or rtype in (
            A64["GOT_LOAD_PAGE21"], A64["GOT_LOAD_PAGEOFF12"]) and 1 or 0)
        if not extern:
            self.stats["non-extern arm64"] += 1
            return
        if expected.kind == "dropped":
            self.stats["target dropped"] += 1
            return
        word = self.out.u32(site)
        where = self.where(obj, site_in, site)
        name = {v: k for k, v in A64.items()}[rtype]
        via = {"GOT_LOAD_PAGE21": ("__got",), "GOT_LOAD_PAGEOFF12": ("__got",),
               "TLVP_LOAD_PAGE21": ("__thread_ptrs",), "TLVP_LOAD_PAGEOFF12": ("__thread_ptrs",),
               "POINTER_TO_GOT": ("__got",)}.get(name, ())
        if rtype == A64["BRANCH26"]:
            ok = word & 0x7C000000 == 0x14000000
            actual = site + (sext(word & 0x3FFFFFF, 26) << 2)
            ok = ok and (self.reaches(actual, expected) or self.stub_or_thunk(actual, expected))
            return self.check("BRANCH26", ok, f"{where} reaches {actual:#x}, expected {expected}")
        if rtype == A64["POINTER_TO_GOT"]:
            actual = site + sext(word, 32)
            return self.check(name, self.reaches(actual, expected, via),
                              f"{where} reaches {actual:#x}, expected {expected}")
        if name.endswith("PAGE21"):
            if word == 0xD503201F:
                pages = {c & ~0xFFF for c in self.candidates(expected, via)}
                self.nops.append((self.pair_key, name, self.where(obj, site_in, site), pages,
                                  index, site_in, expected))
                return
            immediate = sext((word >> 29) & 3 | ((word >> 5) & 0x7FFFF) << 2, 21)
            if word & 0x9F000000 == 0x10000000:  # adr: exact
                actual = site + immediate
                ok = self.reaches(actual, expected, via)
                if ok:
                    self.exact.add(self.pair_key)
                return self.check(name, ok, f"{where} adr reaches {actual:#x}, expected {expected}")
            ok = word & 0x9F000000 == 0x90000000
            page = (site & ~0xFFF) + (immediate << 12)
            if ok:
                self.adrp_pages.add((index, site_in & ~0xFFFFF, page))
            candidates = self.candidates(expected, via)
            return self.check(name, ok and any(c & ~0xFFF == page for c in candidates),
                              f"{where} page {page:#x}, expected one of {[hex(c) for c in candidates]} ({expected})")
        if name.endswith("PAGEOFF12"):
            if word == 0xD503201F:
                self.nops.append((self.pair_key, name, self.where(obj, site_in, site), set(),
                                  index, site_in, expected))
                return
            candidates = self.candidates(expected, via)
            if word & 0x9F000000 == 0x10000000:  # adr after a nop'd adrp
                actual = site + sext((word >> 29) & 3 | ((word >> 5) & 0x7FFFF) << 2, 21)
                ok = actual in candidates or self.reaches(actual, expected, via)
                if ok:
                    self.exact.add(self.pair_key)
                return self.check(name, ok, f"{where} adr reaches {actual:#x}, expected {expected}")
            if word & 0x3B000000 == 0x18000000:  # ldr literal
                actual = site + (sext((word >> 5) & 0x7FFFF, 19) << 2)
                ok = actual in candidates or self.reaches(actual, expected, via)
                if ok:
                    self.exact.add(self.pair_key)
                return self.check(name, ok, f"{where} ldr literal at {actual:#x}, expected {expected}")
            if word & 0x7F800000 == 0x11000000:  # add immediate
                offset = (word >> 10) & 0xFFF
            elif word & 0x3B000000 == 0x39000000:  # ldr/str unsigned offset
                scale = word >> 30
                if word & 0x04000000 and scale == 0 and (word >> 23) & 1:
                    scale = 4
                offset = ((word >> 10) & 0xFFF) << scale
            else:
                return self.check(name, False, f"{where} unexpected instruction {word:#010x}")
            return self.check(name, any(c & 0xFFF == offset for c in candidates),
                              f"{where} offset {offset:#x}, expected one of {[hex(c) for c in candidates]}")
        self.stats[f"unhandled arm64 type {rtype}"] += 1

    def hint_load_reaches(self, index, site_in, expected):
        """An optimization hint of three instructions (adrp; add or GOT ldr;
        ldr/str) whose first two became nops: the third must now load or
        store the target directly, at its own offset."""
        obj = self.objects[index]
        for kind, args in obj.hints:
            if len(args) != 3 or site_in not in args[:2]:
                continue
            third_out = self.place(index, args[2])
            if third_out is None:
                return False
            word, original = self.out.u32(third_out), int.from_bytes(obj.bytes_at(args[2], 4), "little")
            if word is None or word & 0x3B000000 != 0x18000000:
                return False
            scale = original >> 30
            if original & 0x04000000 and scale == 0 and (original >> 23) & 1:
                scale = 4
            offset = ((original >> 10) & 0xFFF) << scale if original & 0x3B000000 == 0x39000000 else 0
            loads = third_out + (sext((word >> 5) & 0x7FFFF, 19) << 2)
            return expected.kind == "addr" and loads == expected.base + expected.addend + offset
        return False

    def candidates(self, expected, via):
        """Addresses an instruction may point at to reach `expected`: the
        target itself (a relaxed load) or a slot holding it."""
        found = []
        if expected.kind == "addr":
            found.append(expected.base + expected.addend)
        if expected.kind == "bytes":
            found.extend(self.literal_copies(expected))
        for section in via:
            for slot in self.out.slots.get(section, {}):
                if self.reaches(slot, expected, (section,)):
                    found.append(slot)
        return found

    def literal_copies(self, expected):
        bytes_ = expected.data
        found = []
        for s in self.out.sections:
            if s["sect"] in ("__cstring", "__literal4", "__literal8", "__literal16", "__const") and s["off"]:
                data = self.out.data[s["off"]:s["off"] + s["size"]]
                at = data.find(bytes_)
                while at >= 0:
                    found.append(s["addr"] + at)
                    at = data.find(bytes_, at + 1)
        return found

    def x86_64(self, index, obj, site, site_in, rtype, extern, length, symnum):
        if rtype == X64["UNSIGNED"]:
            return self.pointer(index, obj, site, site_in, extern, length, symnum, 0)
        name = {v: k for k, v in X64.items()}[rtype]
        extra = {"SIGNED_1": 1, "SIGNED_2": 2, "SIGNED_4": 4}.get(name, 0)
        field_in = sext(int.from_bytes(obj.bytes_at(site_in, 4), "little"), 32)
        if extern:
            expected = self.target(index, symnum, field_in + extra)
        else:
            expected = self.local_target(index, site_in + 4 + extra + field_in)
        if expected.kind == "dropped":
            self.stats["target dropped"] += 1
            return
        raw = self.out.read(site, 4)
        actual = site + 4 + extra + sext(int.from_bytes(raw, "little"), 32)
        where = self.where(obj, site_in, site)
        if name == "BRANCH":
            ok = self.reaches(actual, expected) or self.reaches(actual, expected, ("__stubs",))
        elif name in ("GOT_LOAD", "GOT"):
            ok = self.reaches(actual, expected, ("__got",))
        elif name == "TLV":
            ok = self.reaches(actual, expected, ("__thread_ptrs",))
        else:
            ok = self.reaches(actual, expected)
        self.check(name, ok, f"{where} reaches {actual:#x}, expected {expected}")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    verifier = Verifier(sys.argv[1], sys.argv[2])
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
