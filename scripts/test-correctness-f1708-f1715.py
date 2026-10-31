#!/usr/bin/env python3
"""F1708-F1715 output regressions. Takes a bald executable; requires clang/binutils."""
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

binary = str(pathlib.Path(sys.argv[1]).resolve())
env = dict(os.environ, BALD_CACHE="0", RAYON_NUM_THREADS="1")


def run(args, ok=True):
    p = subprocess.run(args, env=env, capture_output=True, text=True)
    assert (p.returncode == 0) == ok, (args, p.stdout, p.stderr)
    return p.stdout


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for mode in ("ld", "ld.lld"):
        pathlib.Path(mode).symlink_to(binary)

    # Keep argv[0]'s personality symlink.
    def link(mode, *args, ok=True):
        return run([str(pathlib.Path.cwd() / mode), *args], ok)

    def asm(name, text, target="x86_64-linux-gnu"):
        pathlib.Path(name + ".s").write_text(text)
        run(["clang", "-target", target, "-c", name + ".s", "-o", name + ".o"])
        return name + ".o"

    def words(section, width=8):
        run(["objcopy", "--dump-section", section + "=bytes", "out"])
        data = pathlib.Path("bytes").read_bytes()
        return list(struct.unpack("<" + ("Q" if width == 8 else "I") * (len(data) // width), data))

    start = asm("start", ".globl _start\n_start: ret\n.globl undeclared\n")
    ct = asm("ct", '.section .ctors_tab,"aw"\n.quad 5\n.section .dtorsfoo,"aw"\n.quad 6\n')
    link("ld.lld", start, ct, "--gc-sections", "-o", "out")
    sections = run(["readelf", "-SW", "out"])
    assert ".ctors_tab" in sections and ".dtorsfoo" in sections
    link("ld", start, ct, "--gc-sections", "-o", "out")
    assert ".ctors_tab" not in run(["readelf", "-SW", "out"])

    for section in (".init_array", ".fini_array", ".ctors", ".dtors"):
        suffixes = ["", ".-5", ".+7", ".4294967295", ".2147483648",
                    ".100", ".0x10", ".70000", ".00100", ".x.5"]
        obj = asm("priorities", "".join(
            f'.section {section}{s},"aw"\n.quad {i}\n'
            for i, s in enumerate(suffixes, 1)))
        link("ld.lld", start, obj, "-o", "out")
        expected = ([2, 10, 6, 9, 1, 3, 4, 5, 7, 8] if "array" in section
                    else [2, 1, 3, 4, 5, 7, 6, 9, 10, 8])
        assert words(section) == expected, (section, words(section))

    for target, body, data in [
        ("aarch64-linux-gnu", "adrp x0, ifn\nadd x0,x0,:lo12:ifn\nret", ".quad ifn"),
        ("i386-linux-gnu", "call ifn\nlea ifn@GOTOFF(%ebx),%eax\nret", ".long ifn")]:
        obj = asm("ifunc", f".text\nres: ret\n.globl ifn\n.type ifn,@gnu_indirect_function\n.set ifn,res\n.globl _start\n_start: {body}\n.data\n{data}\n", target)
        for kind in ("-static", "-pie", "-no-pie"):
            link("ld.lld", obj, kind, "-o", "out")
            row = next(x for x in run(["readelf", "-sW", "out"]).splitlines()
                       if x.endswith(" ifn"))
            assert "FUNC" in row and "IFUNC" not in row, row
            if target.startswith("i386") and kind == "-pie":
                relocations = run(["readelf", "-rW", "out"])
                assert "IRELATIVE" in relocations and "R_386_RELATIVE" in relocations, relocations
                assert words(".data", 4)[0] == int(row.split()[1], 16), row
                link("ld", "-m", "elf_i386", obj, kind, "-o", "gnu-out", ok=False)

    calls = asm("calls", ".text\nres: ret\n.globl ifn\n.type ifn,@gnu_indirect_function\n.set ifn,res\n.globl _start\n_start: bl ifn\n", "aarch64-linux-gnu")
    link("ld.lld", "-static", calls, "-o", "out")
    assert any("IFUNC" in row and row.endswith(" ifn") for row in run(["readelf", "-sW", "out"]).splitlines())

    tls = asm("tls", '.globl v\n.section .tdata,"awT",@progbits\nv: .long 100\n', "i386-linux-gnu")
    link("ld.lld", "-shared", tls, "-o", "libtls.so")
    ie = asm("ie", ".globl _start\n_start: movl v@INDNTPOFF,%eax\nret\n", "i386-linux-gnu")
    for mode in ("ld", "ld.lld"):
        link(mode, "-m", "elf_i386", "-pie", *(["-z", "notext"] if mode == "ld.lld" else []), ie, "libtls.so", "-o", "out")
        rel = run(["readelf", "-rW", "out"])
        assert "R_386_RELATIVE" in rel and "R_386_TLS_TPOFF" in rel, rel
        assert "TEXTREL" in run(["readelf", "-dW", "out"])

    pathlib.Path("v.map").write_text("V1 { global: _start; };")
    pathlib.Path("sub").mkdir()
    for mode, expected in [("ld", "libv.so"), ("ld.lld", "sub/libv.so")]:
        link(mode, "-shared", start, "--version-script=v.map", "-o", "sub/libv.so")
        assert "Name: " + expected in run(["readelf", "-VW", "sub/libv.so"])
    for mode in ("ld", "ld.lld"):
        for kind in ("-static", "-pie", "-no-pie"):
            link(mode, start, kind, "-o", "out")
            rows = [x for x in run(["readelf", "-sW", "out"]).splitlines()
                    if x.endswith(" undeclared")]
            assert (len(rows) == 1 and "GLOBAL" in rows[0]) if mode == "ld.lld" else not rows, rows

    for opcode in ("movl", "addl", "subl", "xorl"):
        obj = asm("gotie", f".globl _start\n_start: {opcode} v@gotntpoff(%ebx),%eax\nret\n", "i386-linux-gnu")
        for kind in ("-static", "-pie", "-no-pie"):
            link("ld", "-m", "elf_i386", obj, tls, kind, "-o", "out")
            dis = run(["objdump", "-d", "out"])
            if opcode != "xorl":
                assert "$0xfffffffc,%eax" in dis, dis
            else:
                assert "xor " in dis and "(%ebx)" in dis, dis
print("F1708-F1715 passed")
