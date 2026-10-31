#!/usr/bin/env python3
"""ELF regressions for F1761–F1767; requires clang, readelf and qemu-arm."""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()

def run(args, code=0):
    p = subprocess.run(args, text=True, capture_output=True, env=dict(os.environ, BALD_CACHE="0"))
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    return p.stdout

def section(name):
    rows = run(["readelf", "-SW", "out"])
    m = re.search(r"\[\s*\d+\]\s+" + re.escape(name) + r"\s+\S+\s+([0-9a-f]+)", rows)
    assert m, rows
    return int(m[1], 16)

def symbol(name):
    rows = run(["readelf", "-sW", "out"])
    return next(int(x.split()[1], 16) for x in rows.splitlines() if x.split() and x.split()[-1] == name)

def assemble(text, target="x86_64-linux-gnu"):
    pathlib.Path("in.s").write_text(text)
    run(["clang", "-target", target, "-c", "in.s", "-o", "in.o"])

def link(*args, mode="ld.lld"):
    return run([str(pathlib.Path.cwd() / mode), "in.o", "-o", "out", *args])

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for mode in ["ld", "ld.lld"]:
        pathlib.Path(mode).symlink_to(binary)
    assemble('.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.zero 8\n')
    link("-r", "-Ttext=0x1000", "-Tdata=0x2000", "-Tbss=0x3000", mode="ld")
    assert [section(n) for n in [".text", ".data", ".bss"]] == [0x1000, 0x2000, 0x3000]
    assert symbol("_start") == 0
    link("-r", "-Ttext=0x1000")
    assert section(".text") == 0
    # The array must stay ahead of ordinary data even with a WAX orphan.
    assemble('.globl _start\n_start: movl $7,var(%rip)\nmov var(%rip),%edi\nmov $60,%eax\nsyscall\n.data\nvar: .long 0\n.section myrwx,"awx",@progbits\nret\n.section myinit,"aw",@init_array\n.quad 0\n')
    link("-pie", "-z", "rodynamic", "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2")
    assert section("myinit") < section(".data")
    run(["./out"], 7)
    assemble('.globl _start\n_start: ret\n.section .data.rel.ro,"aw"\n.quad 0\n.section .bss.rel.ro,"aw",@nobits\n.zero 8\n.section .got.plt,"aw"\n.quad 0\n.data\n.quad 1\n')
    link("-z", "now")
    assert section(".got.plt") < section(".bss.rel.ro") < section(".data")
    for bss in ["", ".bss\n.zero 8\n"]:
        assemble('.globl _start\n_start: nop\n.data\n.quad __bss_start\n.section .sbss,"aw",@nobits\n.zero 8\n' + bss, "riscv64-linux-gnu")
        link()
        assert symbol("__bss_start") == section(".sbss")
    assemble('.globl _start\n_start: ret\n.section .rodata,"a"\n.quad 1\n.data\n.quad 2\n', "aarch64-linux-gnu")
    link("--execute-only")
    rows = run(["readelf", "-lW", "out"])
    assert re.search(r"LOAD .*\sE\s+0x", rows) and not re.search(r"LOAD .*R E", rows), rows
    for branch in ["b.w", "bl", "beq.w"]:
        assemble('.arch armv7-a\n.syntax unified\n.text\n.thumb\n.globl _start\n.thumb_func\n_start: movs r4,#7\ncmp r4,#7\n' + branch + ' tgt\n.section .text.far,"ax",%progbits\n.arm\ntgt: mov r0,r4\nmov r7,#1\nsvc 0\n', "armv7a-linux-gnueabihf")
        pathlib.Path("script").write_text('SECTIONS { .text 0x10000 : { *(.text) } .text.far 0x8000000 : { *(.text.far) } }')
        link("-T", "script")
        run(["qemu-arm-static", "./out"], 7)
    for target, directive in [("x86_64-linux-gnu", ".quad"), ("i386-linux-gnu", ".long"), ("aarch64-linux-gnu", ".quad")]:
        assemble(f'.globl _start\n_start: ret\n.data\n{directive} s\n', target)
        for expr, relative in [(".", True), ("_start + 4", True), (". - _start", False), ("ADDR(.text) + 4", True), ("ALIGN(16)", False), ("ABSOLUTE(.)", False), (". + 4", True), (". - 4", True), ("4 + .", True), (". + 0", True), (". & ~0xf", True), (". | 1", True), ("ALIGN(.,16)", True), ("(. + 4) - 4", True), (". + SIZEOF(.text)", True), ("0 ? 0 : . + 8", True), ("_start - .", False)]:
            pathlib.Path("script").write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) } s = ' + expr + '; .bss : { *(.bss) } }')
            link("-pie", "-T", "script")
            rows = run(["readelf", "-rW", "out"])
            assert ("RELATIVE" in rows) == relative, (target, expr, rows)
        for options in [("--defsym=s=.+4",), ("-T", "plain")]:
            pathlib.Path("plain").write_text("s = . + 4;")
            link("-pie", *options)
            assert "RELATIVE" in run(["readelf", "-rW", "out"]), (target, options)
print("F1761–F1767 passed")
