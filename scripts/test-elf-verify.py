#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Test elf_verify.py and linker_args.py.

Outputs the reference LLD links from small assembled objects must pass every
rule; copies with one field corrupted must break the rule that field belongs
to. Needs a C compiler to assemble and the pinned toolchain's rust-lld.
"""

import glob
import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elf_verify  # noqa: E402
from elf_facts import Elf  # noqa: E402
from linker_args import flavor_of, output_path  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAIN = """
    .text
    .globl _start, func
    .type func, @function
_start:
    .cfi_startproc
    call func@PLT
    call lib_func@PLT
    movq lib_data@GOTPCREL(%rip), %rax
    ret
    .cfi_endproc
func:
    .cfi_startproc
    ret
    .cfi_endproc
    .data
    .globl ptr
ptr:
    .quad func
    .section .rodata.str1.1,"aMS",@progbits,1
    .asciz "hello"
"""
LIB = """
    .text
    .globl lib_func, lib_old, lib_new
    .type lib_func, @function
lib_func:
    .cfi_startproc
    ret
    .cfi_endproc
lib_old:
lib_new:
    ret
    .symver lib_old, lib_v@V1
    .symver lib_new, lib_v@@V2
    .data
    .globl lib_data
    .type lib_data, @object
lib_data:
    .quad lib_func
"""
VERSIONS = "V1 { global: lib_func; lib_data; local: *; }; V2 { } V1;\n"


def reference_lld():
    found = sorted(glob.glob(os.path.join(ROOT, "target", "reference-lld", "*", "ld.lld")))
    if found:
        return found[-1]
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True,
                             text=True, cwd=ROOT, check=True).stdout.strip()
    return glob.glob(os.path.join(sysroot, "lib", "rustlib", "*", "bin", "rust-lld"))[0]


def run(*cmd):
    subprocess.run(cmd, check=True, capture_output=True)


def link(lld, *args):
    cmd = [lld, *args]
    if os.path.basename(lld) == "rust-lld":
        cmd[1:1] = ["-flavor", "gnu"]
    run(*cmd)


def assemble(d, name, text):
    src, obj = os.path.join(d, name + ".s"), os.path.join(d, name + ".o")
    with open(src, "w") as f:
        f.write(text)
    run(os.environ.get("CLANG", "clang"), "--target=x86_64-linux-gnu", "-c", src, "-o", obj)
    return obj


def rules(path):
    return {rule for rule, _ in elf_verify.check(path) or []}


def corrupt(path, out, patch):
    data = bytearray(open(path, "rb").read())
    patch(Elf(bytes(data)), data)
    with open(out, "wb") as f:
        f.write(data)
    return out


def section(elf, name):
    return next(s for s in elf.sections if s["name"] == name)


def symbol_offset(elf, table, name):
    tab = section(elf, table)
    for i, sym in enumerate(elf.symbols(tab)):
        if sym["name"] == name:
            return tab["offset"] + i * 24
    raise KeyError(name)


def undefine_func(elf, data):
    struct.pack_into("<H", data, symbol_offset(elf, ".symtab", "func") + 6, 0)


def shift_load(elf, data):
    i = next(i for i, p in enumerate(elf.segments) if p["type"] == 1 and p["offset"])
    off = elf.phoff + i * elf.phentsize + 8
    struct.pack_into("<Q", data, off, elf.segments[i]["offset"] + 0x10)


def clear_bloom(elf, data):
    h = section(elf, ".gnu.hash")
    _, _, bloom_size, _ = struct.unpack_from("<IIII", data, h["offset"])
    data[h["offset"] + 16:h["offset"] + 16 + 8 * bloom_size] = bytes(8 * bloom_size)


def bad_version(elf, data):
    s = section(elf, ".gnu.version")
    struct.pack_into("<H", data, s["offset"] + s["size"] - 2, 9)


def extra_fde(elf, data):
    s = section(elf, ".eh_frame_hdr")
    count = struct.unpack_from("<I", data, s["offset"] + 8)[0]
    struct.pack_into("<I", data, s["offset"] + 8, count + 1)


def move_symtab_tag(elf, data):
    dyn = section(elf, ".dynamic")
    for i in range(dyn["size"] // 16):
        tag, val = struct.unpack_from("<qQ", data, dyn["offset"] + 16 * i)
        if tag == 6:
            struct.pack_into("<Q", data, dyn["offset"] + 16 * i + 8, val + 8)
            return
    raise KeyError("DT_SYMTAB")


def far_reloc(elf, data):
    s = section(elf, ".rela.text")
    struct.pack_into("<Q", data, s["offset"], 0x100000)


def lazy_plt_relro_prefix(d, obj, failures):
    # GNU protects only the three reserved x86-64 GOTPLT words. LLD normally
    # puts all lazy slots outside RELRO, so its clean fixtures miss this shape.
    probe = subprocess.run(["ld", "--version"], capture_output=True, text=True)
    if probe.returncode or "GNU ld" not in probe.stdout:
        print("skipping GNU lazy-GOTPLT prefix fixture: no GNU ld")
        return
    image = os.path.join(d, "gnu-lazy.so")
    run("ld", "-shared", "--hash-style=both", "--eh-frame-hdr", obj, "-o", image)
    original = bytearray(open(image, "rb").read())
    elf = Elf(original)
    got = section(elf, ".got.plt")
    ri = next(i for i, p in enumerate(elf.segments) if p["type"] == 0x6474E552)
    relro = elf.segments[ri]
    end = relro["vaddr"] + relro["memsz"]
    assert end == got["addr"] + 24 and end < got["addr"] + got["size"]
    found = elf_verify.check(image)
    if found:
        failures.append(f"valid GNU lazy-GOTPLT prefix: {found}")

    def boundary(data, value):
        for field in (32, 40):  # p_filesz and p_memsz
            struct.pack_into("<Q", data, elf.phoff + ri * elf.phentsize + field,
                             value - relro["vaddr"])

    variants = []
    data = original.copy()
    boundary(data, end + 1)  # The first byte of an actual JUMP_SLOT is covered.
    variants.append(("inside-jump-slot", data))
    data = original.copy()
    dyn = section(elf, ".dynamic")
    boundary(data, dyn["addr"] + dyn["size"] - 1)
    variants.append(("inside-other-section", data))
    # Replace the optional SysV hash tag, leaving GNU hash lookup and the
    # complete GOTPLT/JMPREL layout unchanged, to isolate each NOW spelling.
    hash_tag = next(offset for offset in range(dyn["offset"], dyn["offset"] + dyn["size"], 16)
                    if elf.u("qQ", offset)[0] == 4)
    for name, tag, value in (("bind-now", 24, 0), ("flags-now", 30, 8),
                             ("flags1-now", 0x6FFFFFFB, 1)):
        data = original.copy()
        struct.pack_into("<qQ", data, hash_tag, tag, value)
        variants.append((name, data))
    data = original.copy()
    relocations = section(elf, ".rela.plt")
    struct.pack_into("<Q", data, relocations["offset"], end - 8)
    variants.append(("jump-slot-in-reserved-prefix", data))
    for name, data in variants:
        path = os.path.join(d, name)
        with open(path, "wb") as output:
            output.write(data)
        if "relro" not in rules(path):
            failures.append(f"{name}: invalid partial RELRO was accepted")


def main():
    lld = reference_lld()
    failures = []
    with tempfile.TemporaryDirectory(prefix="bald-elf-verify-") as d:
        main_o = assemble(d, "main", MAIN)
        lib_o = assemble(d, "lib", LIB)
        vers = os.path.join(d, "v.map")
        with open(vers, "w") as f:
            f.write(VERSIONS)
        lib = os.path.join(d, "libv.so")
        link(lld, "-shared", "--version-script", vers, "--eh-frame-hdr", lib_o, "-o", lib)
        pie = os.path.join(d, "pie")
        link(lld, "-pie", "--eh-frame-hdr", "--hash-style=both", main_o, lib, "-o", pie)
        exe = os.path.join(d, "exe")
        link(lld, "--emit-relocs", main_o, lib, "-o", exe)
        rel = os.path.join(d, "r.o")
        link(lld, "-r", main_o, lib_o, "-o", rel)
        for path in (lib, pie, exe, rel):
            found = elf_verify.check(path)
            if found:
                failures.append(f"clean {os.path.basename(path)}: {found}")
        cases = [
            (pie, undefine_func, "undefined-with-value"),
            (pie, shift_load, "section-offset"),
            (lib, clear_bloom, "gnu-hash"),
            (lib, bad_version, "versym"),
            (pie, extra_fde, "eh-frame-hdr"),
            (pie, move_symtab_tag, "dynamic-pointer"),
            (rel, far_reloc, "reloc-offset"),
        ]
        for path, patch, want in cases:
            out = corrupt(path, os.path.join(d, patch.__name__), patch)
            got = rules(out)
            if want not in got:
                failures.append(f"{patch.__name__}: expected {want}, got {sorted(got)}")
        with open(os.path.join(d, "text"), "w") as f:
            f.write("not ELF")
        if elf_verify.check(os.path.join(d, "text")) is not None:
            failures.append("a non-ELF file was checked")
        lazy_plt_relro_prefix(d, main_o, failures)

    paths = [
        (("ld.lld", ["a.o", "-o", "out"]), "/w/out"),
        (("ld.lld", ["a.o", "-oout"]), "/w/out"),
        (("ld.lld", ["a.o", "--output=x/y"]), "/w/x/y"),
        (("ld.lld", ["a.o"]), "/w/a.out"),
        (("ld.lld", ["a.o", "-o", "/dev/null"]), None),
        (("lld-link", ["/out:c.exe", "a.obj"]), "/w/c.exe"),
        (("lld-link", ["a.obj"]), None),
        (("wasm-ld", ["a.o", "-o", "a.wasm"]), "/w/a.wasm"),
    ]
    for (flavor, args), want in paths:
        got = output_path(flavor, args, "/w")
        if got != want:
            failures.append(f"output_path({flavor}, {args}) = {got}, expected {want}")
    flavors = [("/usr/bin/ld.lld", [], "ld.lld"), ("bald", ["-flavor", "link"], "lld-link"),
               ("ld64.lld", [], "ld64.lld"), ("bald", ["-flavor", "wasm"], "wasm-ld"),
               ("lld-link.exe", [], "lld-link")]
    for argv0, args, want in flavors:
        if flavor_of(argv0, args) != want:
            failures.append(f"flavor_of({argv0}, {args}) = {flavor_of(argv0, args)}")

    for f in failures:
        print("FAIL:", f)
    if failures:
        sys.exit(1)
    print("elf_verify and linker_args: ok")


if __name__ == "__main__":
    if not shutil.which(os.environ.get("CC", "cc")):
        sys.exit("test-elf-verify: no C compiler to assemble with")
    main()
