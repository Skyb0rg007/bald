#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Run a small linked PE program (x64, ARM64 or i386) without Windows.

Loads the image into unicorn at its preferred base (or, with --relocate,
elsewhere, applying its base relocations), binds its imports and delay
imports to stubs of a minimal stand-in kernel32/msvcrt, sets up a TEB with
the image's static TLS block, runs the TLS callbacks (DLL_PROCESS_ATTACH),
then the entry point, then the callbacks again (DLL_PROCESS_DETACH). It
prints what the program wrote to stdout and exits with its exit code;
--json prints a record of the exit code, output and any fault instead.

The stand-in covers CRT-free test programs: ExitProcess, GetStdHandle,
WriteFile, the heap and TLS slot APIs, puts/printf/putchar, exit, malloc
and the string/memory routines, and a few constant-valued queries. A call to
any other import stops the run with an error naming it. Nothing runs static
constructors for the program: a CRT-free program walks its own .CRT$XCA..
.CRT$XCZ table, as the programs scripts/fuzz-pe-relink-behavior.py
generates do. The structure summary (--structure) lists what a link's
behaviour depends on besides its code: imports, exports, TLS callbacks and
sections.

    scripts/pe-emulate.py IMAGE [--relocate] [--max-insns N] [--json]
    scripts/pe-emulate.py IMAGE --structure
"""
import argparse
import json
import re
import struct
import sys
from dataclasses import asdict, dataclass, field

import unicorn
from unicorn import arm64_const, x86_const

AMD64, ARM64, I386 = 0x8664, 0xAA64, 0x14C
MACHINES = {AMD64: "x64", ARM64: "arm64", I386: "i386"}

STACK, STACK_SIZE = 0x5000_0000, 0x10_0000
TEB, TEB_SIZE = 0x5F00_0000, 0x1_0000
HEAP, HEAP_SIZE = 0x6000_0000, 0x100_0000
STUBS, STUB_SIZE, STUB_COUNT = 0x7000_0000, 16, 4096
RETURN = STUBS  # stub 0: where entry points and callbacks return to

SCN_EXECUTE, SCN_READ, SCN_WRITE = 0x2000_0000, 0x4000_0000, 0x8000_0000


class EmulationError(Exception):
    pass


@dataclass
class Section:
    name: str
    rva: int
    vsize: int
    raw: bytes
    characteristics: int


@dataclass
class Image:
    machine: int
    pe32plus: bool
    image_base: int
    entry: int
    size_of_image: int
    size_of_headers: int
    section_alignment: int
    characteristics: int
    subsystem: int
    dll_characteristics: int
    directories: list
    sections: list
    headers: bytes

    def directory(self, index):
        return self.directories[index] if index < len(self.directories) else (0, 0)

    @property
    def pointer(self):
        return 8 if self.pe32plus else 4


def parse(data: bytes) -> Image:
    u16 = lambda at: struct.unpack_from("<H", data, at)[0]
    u32 = lambda at: struct.unpack_from("<I", data, at)[0]
    if data[:2] != b"MZ":
        raise EmulationError("not a PE image: no MZ header")
    pe = u32(0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise EmulationError("not a PE image: no PE signature")
    coff = pe + 4
    machine, nsections = u16(coff), u16(coff + 2)
    optional_size, characteristics = u16(coff + 16), u16(coff + 18)
    opt = coff + 20
    magic = u16(opt)
    if magic not in (0x10B, 0x20B):
        raise EmulationError(f"unknown optional header magic {magic:#x}")
    plus = magic == 0x20B
    image_base = struct.unpack_from("<Q", data, opt + 24)[0] if plus else u32(opt + 28)
    count = u32(opt + (108 if plus else 92))
    table = opt + (112 if plus else 96)
    directories = [(u32(table + 8 * i), u32(table + 8 * i + 4)) for i in range(min(count, 16))]
    sections = []
    for i in range(nsections):
        at = opt + optional_size + 40 * i
        name = data[at:at + 8].rstrip(b"\0").decode("latin-1")
        vsize, rva, raw_size, raw_at = struct.unpack_from("<IIII", data, at + 8)
        raw = data[raw_at:raw_at + raw_size] if raw_size else b""
        sections.append(Section(name, rva, vsize or raw_size, raw, u32(at + 36)))
    return Image(machine, plus, image_base, u32(opt + 16), u32(opt + 56), u32(opt + 60),
                 u32(opt + 32), characteristics, u16(opt + 68), u16(opt + 70), directories,
                 sections, data[:u32(opt + 60)])


def page_up(value):
    return (value + 0xFFF) & ~0xFFF


@dataclass
class Result:
    exit_code: int | None = None
    stdout: str = ""
    fault: str | None = None
    calls: list = field(default_factory=list)


class Process:
    """One emulated process: its memory, stubs and stand-in API state."""

    def __init__(self, image: Image, relocate=False, max_insns=50_000_000):
        if image.machine not in MACHINES:
            raise EmulationError(f"unsupported machine {image.machine:#x}")
        self.image = image
        self.max_insns = max_insns
        self.result = Result()
        self.out = bytearray()
        self.heap_next = HEAP
        self.stubs = {}  # stub address -> (dll, name)
        self.stub_by_name = {}
        self.tls_slots = {}
        self.last_error = 0
        self.atexit = []
        self.exit_handlers = False
        self.exited = False
        self.fault_access = None
        if image.machine == ARM64:
            self.uc = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        else:
            mode = unicorn.UC_MODE_64 if image.machine == AMD64 else unicorn.UC_MODE_32
            self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, mode)
        self.base = image.image_base
        if relocate:
            self.base = self.relocated_base()
        self.map_image()
        if relocate:
            self.apply_base_relocations()
        self.map_runtime()
        self.bind_imports()
        self.setup_tls()

    # Memory.
    def relocated_base(self):
        image = self.image
        if image.characteristics & 1:
            raise EmulationError("image has its relocations stripped")
        if image.directory(5)[1] == 0 and image.image_base != 0:
            raise EmulationError("image has no base relocations")
        if image.machine == I386:
            return 0x2000_0000 if image.image_base != 0x2000_0000 else 0x3000_0000
        return 0x7_1230_0000

    def map_image(self):
        image = self.image
        size = page_up(image.size_of_image)
        for low, high in ((STACK, STACK_SIZE), (TEB, TEB_SIZE), (HEAP, HEAP_SIZE),
                          (STUBS, STUB_COUNT * STUB_SIZE)):
            if self.base < low + high and low < self.base + size:
                raise EmulationError(f"image at {self.base:#x} overlaps the emulator's memory")
        self.uc.mem_map(self.base, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        self.uc.mem_write(self.base, image.headers[:size])
        for section in image.sections:
            if section.raw:
                self.uc.mem_write(self.base + section.rva, section.raw[:section.vsize])

    def protect(self):
        """Give each page-aligned section its own protection."""
        image = self.image
        if image.section_alignment < 0x1000:
            self.uc.mem_protect(self.base, page_up(image.size_of_image), unicorn.UC_PROT_ALL)
            return
        self.uc.mem_protect(self.base, page_up(image.size_of_headers), unicorn.UC_PROT_READ)
        for section in image.sections:
            prot = 0
            if section.characteristics & SCN_READ:
                prot |= unicorn.UC_PROT_READ
            if section.characteristics & SCN_WRITE:
                prot |= unicorn.UC_PROT_WRITE | unicorn.UC_PROT_READ
            if section.characteristics & SCN_EXECUTE:
                prot |= unicorn.UC_PROT_EXEC | unicorn.UC_PROT_READ
            if section.vsize:
                self.uc.mem_protect(self.base + section.rva, page_up(section.vsize), prot)

    def map_runtime(self):
        uc = self.uc
        uc.mem_map(STACK, STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(TEB, TEB_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(HEAP, HEAP_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(STUBS, STUB_COUNT * STUB_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        uc.hook_add(unicorn.UC_HOOK_CODE, self.on_stub, begin=STUBS,
                    end=STUBS + STUB_COUNT * STUB_SIZE - 1)
        uc.hook_add(unicorn.UC_HOOK_MEM_INVALID, self.on_invalid)
        self.stub_code(RETURN, 0)

    def read(self, address, size):
        return bytes(self.uc.mem_read(address, size))

    def ptr(self, address):
        size = self.image.pointer
        return int.from_bytes(self.read(address, size), "little")

    def write_ptr(self, address, value):
        size = self.image.pointer
        self.uc.mem_write(address, (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little"))

    def u32(self, address):
        return struct.unpack("<I", self.read(address, 4))[0]

    def cstring(self, address, wide=False, limit=1 << 16):
        if address == 0:
            return None
        out = bytearray()
        step = 2 if wide else 1
        while len(out) < limit:
            chunk = self.read(address, step)
            if chunk == b"\0" * step:
                break
            out += chunk
            address += step
        return out.decode("utf-16-le" if wide else "latin-1", "replace")

    def alloc(self, size, align=16):
        at = (self.heap_next + align - 1) & ~(align - 1)
        if at + size > HEAP + HEAP_SIZE:
            raise EmulationError("stand-in heap exhausted")
        self.heap_next = at + max(size, 1)
        self.uc.mem_write(at, b"\0" * size)
        return at

    # Loading.
    def apply_base_relocations(self):
        rva, size = self.image.directory(5)
        delta = self.base - self.image.image_base
        at, end = rva, rva + size
        while at + 8 <= end:
            page, block = struct.unpack("<II", self.read(self.base + at, 8))
            if block < 8:
                raise EmulationError(f"base-relocation block at RVA {at:#x} has size {block}")
            for i in range((block - 8) // 2):
                entry = struct.unpack("<H", self.read(self.base + at + 8 + 2 * i, 2))[0]
                kind, offset = entry >> 12, entry & 0xFFF
                site = self.base + page + offset
                if kind == 0:
                    continue
                if kind == 3:
                    value = (self.u32(site) + delta) & 0xFFFF_FFFF
                    self.uc.mem_write(site, value.to_bytes(4, "little"))
                elif kind == 10:
                    value = (int.from_bytes(self.read(site, 8), "little") + delta) & (2**64 - 1)
                    self.uc.mem_write(site, value.to_bytes(8, "little"))
                else:
                    raise EmulationError(f"unsupported base relocation type {kind}")
            at += block

    def stub_code(self, address, pop):
        if self.image.machine == ARM64:
            code = struct.pack("<I", 0xD65F03C0)  # ret
        elif pop:
            code = b"\xc2" + struct.pack("<H", pop)  # ret imm16
        else:
            code = b"\xc3"
        self.uc.mem_write(address, code)

    def stub(self, dll, name):
        key = (dll.lower(), name)
        if key in self.stub_by_name:
            return self.stub_by_name[key]
        index = len(self.stubs) + 1
        if index >= STUB_COUNT:
            raise EmulationError("too many imports")
        address = STUBS + index * STUB_SIZE
        api = API.get(name)
        pop = 4 * api[1] if api and api[2] and self.image.machine == I386 else 0
        self.stub_code(address, pop)
        self.stubs[address] = key
        self.stub_by_name[key] = address
        return address

    def bind_table(self, dll, names_rva, iat_rva):
        pointer = self.image.pointer
        flag = 1 << (8 * pointer - 1)
        i = 0
        while True:
            entry = self.ptr(self.base + names_rva + i * pointer)
            if entry == 0:
                return
            if entry & flag:
                name = f"#{entry & 0xFFFF}"
            else:
                name = self.cstring(self.base + (entry & 0x7FFF_FFFF) + 2)
            self.write_ptr(self.base + iat_rva + i * pointer, self.stub(dll, name))
            i += 1

    def bind_imports(self):
        rva, size = self.image.directory(1)
        at = rva
        while size:
            ilt, _, _, name_rva, iat = struct.unpack("<IIIII", self.read(self.base + at, 20))
            if name_rva == 0:
                break
            dll = self.cstring(self.base + name_rva)
            self.bind_table(dll, ilt or iat, iat)
            at += 20
        rva, size = self.image.directory(13)
        at = rva
        while size:
            fields = struct.unpack("<8I", self.read(self.base + at, 32))
            attributes, name_rva, _, iat, names = fields[:5]
            if name_rva == 0:
                break
            # Version 1 descriptors hold RVAs, version 0 virtual addresses.
            fix = (lambda value: value) if attributes & 1 else (lambda value: value - self.image.image_base)
            dll = self.cstring(self.base + fix(name_rva))
            self.bind_table(dll, fix(names), fix(iat))
            at += 32

    def setup_tls(self):
        uc, image = self.uc, self.image
        tls_array = TEB + 0x1000
        peb = TEB + 0x2000
        if image.machine == I386:
            for offset, value in ((0x04, STACK + STACK_SIZE), (0x08, STACK), (0x18, TEB),
                                  (0x2C, tls_array), (0x30, peb)):
                uc.mem_write(TEB + offset, value.to_bytes(4, "little"))
            uc.mem_write(peb + 8, self.base.to_bytes(4, "little"))
        else:
            for offset, value in ((0x08, STACK + STACK_SIZE), (0x10, STACK), (0x30, TEB),
                                  (0x58, tls_array), (0x60, peb)):
                uc.mem_write(TEB + offset, value.to_bytes(8, "little"))
            uc.mem_write(peb + 0x10, self.base.to_bytes(8, "little"))
        if image.machine == AMD64:
            uc.reg_write(x86_const.UC_X86_REG_GS_BASE, TEB)
        elif image.machine == I386:
            # Protected mode reaches the TEB through a GDT data segment; the
            # stack segment must then be a flat 32-bit one too.
            gdt = TEB + 0x8000

            def segment(index, base, limit, access, flags):
                value = ((limit & 0xFFFF) | ((base & 0xFF_FFFF) << 16) | (access << 40)
                         | ((limit >> 16) << 48) | (flags << 52) | ((base >> 24) << 56))
                uc.mem_write(gdt + 8 * index, value.to_bytes(8, "little"))
                return index << 3

            flat = segment(2, 0, 0xF_FFFF, 0x92, 0xC)  # data, 4 KiB granules, 32-bit
            teb = segment(3, TEB, 0xFFF, 0x92, 0x4)
            uc.reg_write(x86_const.UC_X86_REG_GDTR, (0, gdt, 8 * 4 - 1, 0))
            for register in (x86_const.UC_X86_REG_SS, x86_const.UC_X86_REG_DS,
                             x86_const.UC_X86_REG_ES):
                uc.reg_write(register, flat)
            uc.reg_write(x86_const.UC_X86_REG_FS, teb)
        else:
            uc.reg_write(arm64_const.UC_ARM64_REG_X18, TEB)
        self.callbacks = []
        rva, size = image.directory(9)
        if not size:
            return
        p = image.pointer
        directory = self.base + rva
        start, end, index, callbacks = (self.ptr(directory + i * p) for i in range(4))
        zero_fill = self.u32(directory + 4 * p)
        template = self.read(start, end - start) if end > start else b""
        block = self.alloc(len(template) + zero_fill)
        uc.mem_write(block, template)
        self.write_ptr(tls_array, block)
        if index:
            uc.mem_write(index, b"\0\0\0\0")
        while callbacks:
            callback = self.ptr(callbacks)
            if callback == 0:
                break
            self.callbacks.append(callback)
            callbacks += p

    # Running.
    def reg(self, name):
        return self.uc.reg_read(REGS[self.image.machine][name])

    def set_reg(self, name, value):
        self.uc.reg_write(REGS[self.image.machine][name], value)

    def arg(self, i):
        machine = self.image.machine
        if machine == AMD64:
            if i < 4:
                return self.reg(("rcx", "rdx", "r8", "r9")[i])
            return self.ptr(self.reg("sp") + 8 * (i + 1))
        if machine == ARM64:
            if i < 8:
                return self.uc.reg_read(arm64_const.UC_ARM64_REG_X0 + i)
            return self.ptr(self.reg("sp") + 8 * (i - 8))
        return self.u32(self.reg("sp") + 4 + 4 * i)

    def call(self, function, args):
        """Run `function(args)` until it returns to the emulator."""
        machine = self.image.machine
        sp = STACK + STACK_SIZE - 0x1000
        if machine == AMD64:
            sp -= 8 * max(4, len(args))
            for i, value in enumerate(args):
                if i < 4:
                    self.set_reg(("rcx", "rdx", "r8", "r9")[i], value)
                self.write_ptr(sp + 8 * i, value)
            sp -= 8
            self.write_ptr(sp, RETURN)
        elif machine == I386:
            for value in reversed(args):
                sp -= 4
                self.write_ptr(sp, value)
            sp -= 4
            self.write_ptr(sp, RETURN)
        else:
            for i, value in enumerate(args):
                self.uc.reg_write(arm64_const.UC_ARM64_REG_X0 + i, value)
            self.uc.reg_write(arm64_const.UC_ARM64_REG_LR, RETURN)
        self.set_reg("sp", sp)
        try:
            self.uc.emu_start(function, RETURN, count=self.max_insns)
        except unicorn.UcError as error:
            if self.exited:
                return None
            pc = self.reg("pc")
            detail = f" ({self.fault_access})" if self.fault_access else ""
            raise EmulationError(f"fault at pc {pc:#x}: {error}{detail}") from None
        if self.exited:
            return None
        if self.reg("pc") != RETURN:
            raise EmulationError(f"instruction limit {self.max_insns} reached at pc {self.reg('pc'):#x}")
        return self.reg("ret")

    def on_invalid(self, uc, access, address, size, value, user):
        kinds = {unicorn.UC_MEM_READ_UNMAPPED: "read", unicorn.UC_MEM_WRITE_UNMAPPED: "write",
                 unicorn.UC_MEM_FETCH_UNMAPPED: "fetch", unicorn.UC_MEM_WRITE_PROT: "write to protected",
                 unicorn.UC_MEM_READ_PROT: "read of protected", unicorn.UC_MEM_FETCH_PROT: "fetch from non-executable"}
        self.fault_access = f"{kinds.get(access, access)} at {address:#x}"
        return False

    def on_stub(self, uc, address, size, user):
        if address == RETURN:
            return
        key = self.stubs.get(address)
        if key is None:
            self.fail(f"jump into the import stub area at {address:#x}")
            return
        dll, name = key
        api = API.get(name)
        if api is None:
            self.fail(f"call to unimplemented import {dll}!{name}")
            return
        self.result.calls.append(name)
        try:
            value = api[0](self)
        except EmulationError as error:
            self.fail(str(error))
            return
        if self.exited:
            uc.emu_stop()
            return
        if value is not None:
            self.set_reg("ret", value & ((1 << (8 * self.image.pointer)) - 1))

    def fail(self, message):
        self.result.fault = message
        self.exited = True
        self.uc.emu_stop()

    def exit(self, code):
        self.result.exit_code = code & 0xFFFF_FFFF
        self.exited = True
        self.uc.emu_stop()

    def write_out(self, data):
        self.out += data

    def run(self):
        self.protect()
        try:
            for callback in self.callbacks:
                self.call(callback, [self.base, 1, 0])
                if self.exited:
                    return self.finish()
            code = self.call(self.base + self.image.entry, [])
            if not self.exited:
                self.result.exit_code = code & 0xFFFF_FFFF
            if self.exit_handlers and self.result.fault is None:
                code = self.result.exit_code
                for function in reversed(self.atexit):
                    self.exited = False
                    self.call(function, [])
                self.result.exit_code = code
            if self.result.fault is None:
                code = self.result.exit_code
                for callback in self.callbacks:
                    self.exited = False
                    self.call(callback, [self.base, 0, 0])
                self.result.exit_code = code
        except EmulationError as error:
            self.result.fault = str(error)
        return self.finish()

    def finish(self):
        self.result.stdout = self.out.decode("latin-1")
        return self.result


REGS = {
    AMD64: dict(sp=x86_const.UC_X86_REG_RSP, pc=x86_const.UC_X86_REG_RIP, ret=x86_const.UC_X86_REG_RAX,
                rcx=x86_const.UC_X86_REG_RCX, rdx=x86_const.UC_X86_REG_RDX, r8=x86_const.UC_X86_REG_R8,
                r9=x86_const.UC_X86_REG_R9),
    I386: dict(sp=x86_const.UC_X86_REG_ESP, pc=x86_const.UC_X86_REG_EIP, ret=x86_const.UC_X86_REG_EAX),
    ARM64: dict(sp=arm64_const.UC_ARM64_REG_SP, pc=arm64_const.UC_ARM64_REG_PC, ret=arm64_const.UC_ARM64_REG_X0),
}


class VarArgs:
    """printf's variadic arguments, from argument `first` on."""

    def __init__(self, process, first):
        self.process, self.next = process, first

    def word(self):
        value = self.process.arg(self.next)
        self.next += 1
        return value

    def wide(self):
        if self.process.image.machine == I386:
            low = self.word()
            return low | (self.word() << 32)
        return self.word()


FORMAT = re.compile(rb"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|I64|I32|I|z|j|t|L)?([diouxXcspfFeEgGaA%])")


def format_printf(process, fmt, args):
    out = bytearray()
    at = 0
    while True:
        match = FORMAT.search(fmt, at)
        if match is None:
            out += fmt[at:]
            return bytes(out)
        out += fmt[at:match.start()]
        at = match.end()
        flags, width, precision, length, conversion = (part.decode() if part else ""
                                                       for part in match.groups())
        if conversion == "%":
            out += b"%"
            continue
        if width == "*":
            width = str(struct.unpack("<i", struct.pack("<I", args.word() & 0xFFFF_FFFF))[0])
        if precision == "*":
            precision = str(args.word() & 0xFFFF_FFFF)
        spec = "%" + flags + width + ("." + precision if precision else "")
        pointer = process.image.pointer
        wide = length in ("ll", "I64", "j") or (length in ("z", "t", "I") and pointer == 8)
        if conversion in "di":
            value = args.wide() if wide else args.word()
            bits = 64 if wide else 32
            value &= (1 << bits) - 1
            if value >> (bits - 1):
                value -= 1 << bits
            if length == "h":
                value = struct.unpack("<h", struct.pack("<H", value & 0xFFFF))[0]
            out += (spec + "d").encode() % value
        elif conversion in "ouxX":
            value = args.wide() if wide else args.word() & 0xFFFF_FFFF
            if length == "h":
                value &= 0xFFFF
            out += (spec + {"u": "d"}.get(conversion, conversion)).encode() % value
        elif conversion == "c":
            out += (spec + "c").encode() % (args.word() & 0xFF)
        elif conversion == "s":
            text = process.cstring(args.word(), wide=length == "l")
            out += (spec + "s").encode() % (b"(null)" if text is None else text.encode("latin-1", "replace"))
        elif conversion == "p":
            out += b"%0*X" % (2 * pointer, args.word())
        elif conversion in "fFeEgGaA":
            value = struct.unpack("<d", struct.pack("<Q", args.wide()))[0]
            out += (spec + conversion.replace("a", "e").replace("A", "E")).encode() % value
        else:  # %n is refused, as the UCRT does by default
            raise EmulationError("printf %n is not supported")


# Stand-in API: name -> (implementation, argument count, stdcall).
def _exit_process(p):
    p.exit(p.arg(0))


def _write_file(p):
    handle, buffer, count, written = (p.arg(i) for i in range(4))
    if handle in (0x7E00_0011, 0x7E00_0012):
        p.write_out(p.read(buffer, count))
    if written:
        p.uc.mem_write(written, count.to_bytes(4, "little"))
    return 1


def _heap_alloc(p):
    return p.alloc(p.arg(2) & 0xFFFF_FFFF)


def _heap_realloc(p):
    old, size = p.arg(2), p.arg(3) & 0xFFFF_FFFF
    new = p.alloc(size)
    if old:
        p.uc.mem_write(new, p.read(old, min(size, new - old if new > old else size)))
    return new


def _tls_alloc(p):
    index = len(p.tls_slots)
    p.tls_slots[index] = 0
    return index


def _tls_set(p):
    p.tls_slots[p.arg(0)] = p.arg(1)
    return 1


def _set_last_error(p):
    p.last_error = p.arg(0)


def _query_counter(p):
    p.uc.mem_write(p.arg(0), (1_000_000).to_bytes(8, "little"))
    return 1


def _get_proc_address(p):
    name = p.cstring(p.arg(1))
    return p.stub("kernel32.dll", name) if name in API else 0


def _puts(p):
    p.write_out(p.cstring(p.arg(0)).encode("latin-1") + b"\n")
    return 0


def _printf(p):
    text = format_printf(p, p.cstring(p.arg(0)).encode("latin-1"), VarArgs(p, 1))
    p.write_out(text)
    return len(text)


def _sprintf(p, bounded):
    first = 2 if bounded else 1
    fmt = p.cstring(p.arg(first)).encode("latin-1")
    text = format_printf(p, fmt, VarArgs(p, first + 1))
    limit = p.arg(1) & 0xFFFF_FFFF if bounded else len(text) + 1
    if limit:
        kept = text[:limit - 1]
        p.uc.mem_write(p.arg(0), kept + b"\0")
    return len(text)


def _putchar(p):
    p.write_out(bytes([p.arg(0) & 0xFF]))
    return p.arg(0) & 0xFF


def _exit(p):
    # `run` calls the atexit functions once the emulation has stopped.
    p.exit(p.arg(0))
    p.exit_handlers = True


def _abort(p):
    p.exit(3)


def _memcpy(p):
    dest, source, count = p.arg(0), p.arg(1), p.arg(2)
    if count:
        p.uc.mem_write(dest, p.read(source, count))
    return dest


def _memset(p):
    dest, value, count = p.arg(0), p.arg(1), p.arg(2)
    if count:
        p.uc.mem_write(dest, bytes([value & 0xFF]) * count)
    return dest


def _memcmp(p):
    a, b = p.read(p.arg(0), p.arg(2)), p.read(p.arg(1), p.arg(2))
    return 0 if a == b else (-1 if a < b else 1)


def _strcmp(p, limit=None):
    a, b = p.cstring(p.arg(0)), p.cstring(p.arg(1))
    if limit is not None:
        a, b = a[:limit], b[:limit]
    return 0 if a == b else (-1 if a < b else 1)


def _strcpy(p):
    text = p.cstring(p.arg(1)).encode("latin-1")
    p.uc.mem_write(p.arg(0), text + b"\0")
    return p.arg(0)


def _calloc(p):
    return p.alloc((p.arg(0) & 0xFFFF_FFFF) * (p.arg(1) & 0xFFFF_FFFF))


def _realloc(p):
    old, size = p.arg(0), p.arg(1) & 0xFFFF_FFFF
    new = p.alloc(size)
    if old:
        p.uc.mem_write(new, p.read(old, min(size, max(0, new - old))))
    return new


def _atexit(p):
    p.atexit.append(p.arg(0))
    return 0


def constant(value):
    return lambda p: value


API = {
    "ExitProcess": (_exit_process, 1, True),
    "GetStdHandle": (lambda p: 0x7E00_0000 + ((-p.arg(0)) & 0xFF), 1, True),
    "WriteFile": (_write_file, 5, True),
    "WriteConsoleA": (_write_file, 5, True),
    "GetCurrentProcessId": (constant(1234), 0, True),
    "GetCurrentThreadId": (constant(5678), 0, True),
    "GetProcessHeap": (constant(0x7E00_1000), 0, True),
    "HeapAlloc": (_heap_alloc, 3, True),
    "HeapFree": (constant(1), 3, True),
    "HeapReAlloc": (_heap_realloc, 4, True),
    "GetModuleHandleA": (lambda p: p.base if p.arg(0) == 0 else 0, 1, True),
    "GetModuleHandleW": (lambda p: p.base if p.arg(0) == 0 else 0, 1, True),
    "LoadLibraryA": (constant(0x7E00_2000), 1, True),
    "GetProcAddress": (_get_proc_address, 2, True),
    "GetLastError": (lambda p: p.last_error, 0, True),
    "SetLastError": (_set_last_error, 1, True),
    "TlsAlloc": (_tls_alloc, 0, True),
    "TlsGetValue": (lambda p: p.tls_slots.get(p.arg(0), 0), 1, True),
    "TlsSetValue": (_tls_set, 2, True),
    "TlsFree": (constant(1), 1, True),
    "Sleep": (constant(0), 1, True),
    "GetTickCount": (constant(1000), 0, True),
    "QueryPerformanceCounter": (_query_counter, 1, True),
    "QueryPerformanceFrequency": (_query_counter, 1, True),
    "IsDebuggerPresent": (constant(0), 0, True),
    "OutputDebugStringA": (constant(0), 1, True),
    "lstrlenA": (lambda p: len(p.cstring(p.arg(0)) or ""), 1, True),
    "puts": (_puts, 1, False),
    "printf": (_printf, 1, False),
    "sprintf": (lambda p: _sprintf(p, False), 2, False),
    "snprintf": (lambda p: _sprintf(p, True), 3, False),
    "_snprintf": (lambda p: _sprintf(p, True), 3, False),
    "putchar": (_putchar, 1, False),
    "exit": (_exit, 1, False),
    "_exit": (_exit_process, 1, False),
    "abort": (_abort, 0, False),
    "atexit": (_atexit, 1, False),
    "malloc": (lambda p: p.alloc(p.arg(0) & 0xFFFF_FFFF), 1, False),
    "calloc": (_calloc, 2, False),
    "realloc": (_realloc, 2, False),
    "free": (constant(0), 1, False),
    "memcpy": (_memcpy, 3, False),
    "memmove": (_memcpy, 3, False),
    "memset": (_memset, 3, False),
    "memcmp": (_memcmp, 3, False),
    "strlen": (lambda p: len(p.cstring(p.arg(0))), 1, False),
    "strcmp": (_strcmp, 2, False),
    "strncmp": (lambda p: _strcmp(p, p.arg(2)), 3, False),
    "strcpy": (_strcpy, 2, False),
    "abs": (lambda p: abs(struct.unpack("<i", struct.pack("<I", p.arg(0) & 0xFFFF_FFFF))[0]), 1, False),
}


def run(path, relocate=False, max_insns=50_000_000) -> Result:
    """Emulate the image at `path`; errors loading it are a Result fault."""
    try:
        with open(path, "rb") as image:
            process = Process(parse(image.read()), relocate, max_insns)
    except (EmulationError, unicorn.UcError, struct.error) as error:
        return Result(fault=f"load: {error}")
    return process.run()


def structure(path) -> dict:
    """What a link's behaviour depends on besides its code and data."""
    with open(path, "rb") as source:
        data = source.read()
    image = parse(data)

    def at(rva, size):
        for section in image.sections:
            if section.rva <= rva and rva + size <= section.rva + max(section.vsize, len(section.raw)):
                offset = rva - section.rva
                return section.raw[offset:offset + size].ljust(size, b"\0")
        if rva + size <= len(image.headers):
            return image.headers[rva:rva + size]
        raise EmulationError(f"RVA {rva:#x} is outside the image")

    def string(rva):
        out = bytearray()
        while (byte := at(rva + len(out), 1)) != b"\0":
            out += byte
        return out.decode("latin-1")

    pointer = image.pointer
    imports = {}
    rva, size = image.directory(1)
    while size:
        ilt, _, _, name, iat = struct.unpack("<IIIII", at(rva, 20))
        if name == 0:
            break
        names, i = [], 0
        while entry := int.from_bytes(at((ilt or iat) + i * pointer, pointer), "little"):
            if entry >> (8 * pointer - 1):
                names.append(f"#{entry & 0xFFFF}")
            else:
                names.append(string((entry & 0x7FFF_FFFF) + 2))
            i += 1
        # A patch may add a second descriptor for a DLL the image imported.
        dll = string(name).lower()
        imports[dll] = sorted(set(imports.get(dll, [])) | set(names))
        rva += 20
    exports = []
    rva, size = image.directory(0)
    if size:
        count, names_rva = struct.unpack("<I", at(rva + 24, 4))[0], struct.unpack("<I", at(rva + 32, 4))[0]
        exports = sorted(string(struct.unpack("<I", at(names_rva + 4 * i, 4))[0]) for i in range(count))
    tls_callbacks = 0
    rva, size = image.directory(9)
    if size:
        callbacks = int.from_bytes(at(rva + 3 * pointer, pointer), "little")
        while callbacks and int.from_bytes(at(callbacks - image.image_base + tls_callbacks * pointer,
                                                pointer), "little"):
            tls_callbacks += 1
    return {
        "machine": MACHINES.get(image.machine, hex(image.machine)),
        "characteristics": image.characteristics,
        "subsystem": image.subsystem,
        "dll_characteristics": image.dll_characteristics,
        "imports": imports,
        "exports": exports,
        "tls_callbacks": tls_callbacks,
        "sections": [(s.name, s.characteristics) for s in image.sections],
        "entry_in_code": any(s.rva <= image.entry < s.rva + s.vsize and s.characteristics & SCN_EXECUTE
                             for s in image.sections),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("image")
    parser.add_argument("--relocate", action="store_true",
                        help="load away from the preferred base, applying base relocations")
    parser.add_argument("--max-insns", type=int, default=50_000_000)
    parser.add_argument("--json", action="store_true", help="print a JSON record instead")
    parser.add_argument("--structure", action="store_true",
                        help="print the image's imports, exports, TLS callbacks and sections")
    args = parser.parse_args()
    if args.structure:
        print(json.dumps(structure(args.image), indent=1))
        return 0
    result = run(args.image, args.relocate, args.max_insns)
    if args.json:
        record = asdict(result)
        del record["calls"]
        print(json.dumps(record))
        return 0
    sys.stdout.write(result.stdout)
    if result.fault:
        print(f"pe-emulate: {result.fault}", file=sys.stderr)
        return 125
    return result.exit_code & 0xFF


if __name__ == "__main__":
    sys.exit(main())
