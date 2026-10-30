#!/usr/bin/env python3
"""Regressions for F1608-F1611. Pass a bald executable; needs clang and ELF tools."""
import os
import pathlib
import subprocess
import sys
import tempfile

bald = str(pathlib.Path(sys.argv[1]).resolve())
env = dict(os.environ, BALD_CACHE="0")


def run(args, ok=True):
    if len(args) > 1 and args[1].startswith("--mode="):
        mode = args.pop(1).split("=")[1]
        args[0] = str(pathlib.Path.cwd() / mode)
    p = subprocess.run(args, capture_output=True, text=True, env=env)
    assert (p.returncode == 0) == ok, (args, p.stdout, p.stderr)
    return p.stdout


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for mode in ["ld", "ld.lld"]:
        pathlib.Path(mode).symlink_to(bald)
    def assemble(name, source, target="x86_64-linux-gnu"):
        pathlib.Path(name + ".s").write_text(source)
        run(["clang", "-target", target, "-c", name + ".s", "-o", name + ".o"])
        return name + ".o"

    x = assemble("x", ".globl _start\n.text\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .foo,\"a\"\n.long 123\n")
    for anchor in [".eh_frame", ".strtab", ".shstrtab", ".relro_padding"]:
        for side in ["BEFORE", "AFTER"]:
            pathlib.Path("s.ld").write_text(
                f"SECTIONS {{ .foo : {{ *(.foo) }} }} INSERT {side} {anchor};")
            run([bald, "--mode=ld.lld", x, "-T", "s.ld", "-o", "a"])
            run(["./a"])
            if anchor == ".eh_frame":
                rows = run(["readelf", "-SW", "a"])
                assert rows.index(" .foo ") < rows.index(" .text "), rows

    a = assemble("a", ".data\n.globl a\na: .long 1\n")
    b = assemble("b", ".data\n.globl b\nb: .long 2\n")
    for option in ["-Tdata=0x1000000", "--section-start=.data=0x1000000"]:
        run([bald, "--mode=ld", x, a, b, "--unique=.data", option, "-o", "a"])
        syms = run(["nm", "a"])
        addresses = [int(line.split()[0], 16) for line in syms.splitlines()
                     if line.split()[-1] in ("a", "b")]
        assert len(set(addresses)) == 2 and 0x1000000 not in addresses, syms
        run(["./a"])
    for addr in [0x300000, 0x500000, 0x1000000]:
        run([bald, "--mode=ld", x, a, f"-Tldata-segment={addr:#x}", "-o", "a"])
        syms = run(["nm", "a"])
        assert any(int(line.split()[0], 16) == addr and line.split()[-1] == "_end"
                   for line in syms.splitlines()), syms

    large = assemble("large", '.section .ldata,"awl"\n.quad 7\n')
    run([bald, "--mode=ld", x, large, "-Tldata-segment=0x1000000", "-o", "a"])
    syms = run(["nm", "a"])
    assert any(int(line.split()[0], 16) == 0x1000008 and line.split()[-1] == "_end"
               for line in syms.splitlines()), syms

    prefix = ".text\n.globl get,target\nget:\n lla a0,target\n .reloc ., R_RISCV_BRANCH, target\n .word 0x00b50063\n .reloc ., R_RISCV_RVC_BRANCH, target\n .2byte 0xc101\n"
    suffix = "target: ret\n"
    rv = assemble("rv", prefix + suffix, "riscv64-linux-gnu")
    run([bald, "--mode=ld", "-shared", rv, "-o", "r.so"])
    assert "There are no relocations" in run(["readelf", "-r", "r.so"])
    run([bald, "--mode=ld.lld", "-shared", rv, "-o", "r.so"], ok=False)
    for jump in ["jal target", "j target"]:
        rv = assemble("bad", prefix + jump + "\n" + suffix, "riscv64-linux-gnu")
        run([bald, "--mode=ld", "-shared", rv, "-o", "r.so"], ok=False)
    rv = assemble("import", prefix + "ret\n", "riscv64-linux-gnu")
    run([bald, "--mode=ld", "-shared", rv, "-o", "r.so"], ok=False)
print("F1608-F1611 passed")
