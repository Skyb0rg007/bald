#!/usr/bin/env python3
"""Focused cross-target regressions; pass the freshly built bald executable."""
import pathlib
import subprocess
import sys
import tempfile

bald = str(pathlib.Path(sys.argv[1]).resolve())


def run(*args, ok=True):
    result = subprocess.run(args, text=True, capture_output=True)
    if ok:
        assert result.returncode == 0, (args, result.stderr)
    return result


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for mode in ["ld", "ld.lld"]:
        (root / mode).symlink_to(bald)

    def obj(name, triple, source):
        asm = root / (name + ".s")
        asm.write_text(source)
        out = root / (name + ".o")
        run("clang", "-target", triple, "-c", str(asm), "-o", str(out))
        return str(out)

    def link(mode, name, *args):
        out = str(root / name)
        run(str(root / mode), *args, "-o", out)
        return out

    x = obj("x", "x86_64-linux-gnu",
            ".globl _start\n.text\n_start: ret\n.data\n.quad 0\n.bss\n.zero 64\n")
    for placement in ["-Tdata=0x400000", "-Tdata=0x400080", "-Tbss=0x400000"]:
        result = run(str(root / "ld"), x, placement, "-o", str(root / "bad"), ok=False)
        assert result.returncode != 0 and "ELF headers" in result.stderr, result.stderr

    f = obj("f", "powerpc64-linux-gnu",
            '.abiversion 1\n.section .opd,"aw"\n.p2align 3\n.globl foo\n'
            'foo: .quad .Lfoo,.TOC.@tocbase,0\n.text\n.Lfoo: li 3,42\nblr\n')
    m = obj("m", "powerpc64-linux-gnu",
            '.abiversion 1\n.text\n.globl _start\n_start: bl .foo\nnop\nblr\n')
    self_call = obj("self", "powerpc64-linux-gnu",
                    pathlib.Path(f).with_suffix(".s").read_text() +
                    ".text\n.globl _start\n_start: bl .foo\nnop\nblr\n")
    link("ld", "self", "-m", "elf64ppc", self_call)
    archive = str(root / "libf.a")
    run("llvm-ar", "rcs", archive, f)
    for source in [f, archive]:
        out = link("ld", "dot", "-m", "elf64ppc", m, source)
        symbols = run("readelf", "-sW", out).stdout
        assert ".foo" in symbols and " foo" in symbols, symbols

    dso = obj("dso", "powerpc64le-linux-gnu",
              ".abiversion 2\n.data\n.globl ext\next: .quad 1,2,3\n")
    so = link("ld", "lib.so", "-m", "elf64lppc", "-shared", dso)
    p = obj("p", "powerpc64le-linux-gnu",
            ".abiversion 2\n.text\n.globl _start\n_start:\n"
            "pld 3,ext@got@pcrel+8\npld 4,ext@got@pcrel\nblr\n")
    out = link("ld", "got", "-m", "elf64lppc", "-pie", p, so)
    relocs = run("readelf", "-rW", out).stdout
    assert any("GLOB_DAT" in line and "ext + 8" in line for line in relocs.splitlines()), relocs

    script = root / "layout.ld"
    script.write_text("SECTIONS { . = 0x10000; .text : { *(.text) } "
                      ".r : ALIGN(0x1000) { PROVIDE_HIDDEN(rs = .); } "
                      ".data : { *(.data) } }")
    for used in [False, True]:
        source = obj("script", "x86_64-linux-gnu",
                     ".globl _start\n.text\n_start: ret\n.data\n.quad " +
                     ("rs" if used else "0") + "\n")
        out = link("ld.lld", "script", source, "-T", str(script))
        sections = run("readelf", "-SW", out).stdout
        assert (" .r " in sections) == used, sections
        if used:
            assert "0000000000011000" in sections, sections

    script.write_text(script.read_text() + '\nASSERT(rs % 0x1000 == 0, "aligned")\n')
    unused = obj("assert", "x86_64-linux-gnu",
                 ".globl _start\n.text\n_start: ret\n.data\n.quad 0\n")
    out = link("ld.lld", "assert", unused, "-T", str(script))
    assert " .r " in run("readelf", "-SW", out).stdout

    r = obj("r", "riscv64-linux-gnu",
            ".option norelax\n.text\n.globl _start\n_start: nop\nnop\n"
            ".Lhi: auipc a0,%pcrel_hi(var)\naddi a0,a0,%pcrel_lo(.Lhi)\n"
            "sw a1,%pcrel_lo(.Lhi)(a0)\n.data\nvar: .word 1\n")
    for mode in ["ld", "ld.lld"]:
        out = link(mode, "riscv", "-m", "elf64lriscv", "-q", r)
        relocs = run("readelf", "-rW", out).stdout
        lows = [line for line in relocs.splitlines() if "PCREL_LO12" in line]
        assert len(lows) == 2 and all(".Lhi + 0" in line for line in lows), relocs
print("F1583–F1587 regressions passed")
