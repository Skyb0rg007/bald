#!/usr/bin/env python3
"""Focused output and execution regressions for F1716–F1723."""
import os
import pathlib
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()
def run(*args, ok=True):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if ok:
        assert p.returncode == 0, (args, p.stderr)
    return p

with tempfile.TemporaryDirectory() as directory:
    os.chdir(directory)
    ld = pathlib.Path(directory) / "ld"
    lld = pathlib.Path(directory) / "ld.lld"
    ld.symlink_to(binary)
    lld.symlink_to(binary)
    pathlib.Path("x.s").write_text(".globl _start\n.text\n_start: ret\n.data\n.balign 64\nx: .quad 1\n")
    run("as", "x.s", "-o", "x.o")
    assert run(str(ld), "--oformat=elf32-i386", "x.o", "-o", "bad", ok=False).returncode
    run(str(ld), "--oformat=elf64-little", "x.o", "-o", "generic")
    assert "None" in run("readelf", "-h", "generic").stdout
    for linker in [ld, lld]:
        for flag in ["-n", "-N"]:
            run(str(linker), flag, "x.o", "-o", "aligned")
            loads = [line for line in run("readelf", "-lW", "aligned").stdout.splitlines() if "LOAD" in line]
            assert loads and max(int(line.split()[-1], 16) for line in loads) == 64, loads
    run(str(ld), "-shared", "x.o", "--depaud=libx.so", "--no-ld-generated-unwind", "-o", "shared", "--out-implib=import")
    assert "libx.so" in run("readelf", "-d", "shared").stdout
    assert "ABS _start" in run("readelf", "-sW", "import").stdout
    for target, emulation in [("i386-none-elf", "elf_i386"), ("aarch64_be-none-elf", "aarch64elfb")]:
        pathlib.Path("import.s").write_text(".text\n.globl f\nf: ret\n")
        run("clang", "--target=" + target, "-c", "import.s", "-o", "import.o")
        run(str(ld), "-m", emulation, "-shared", "import.o", "-o", "import.so", "--out-implib=other.imp")
        assert "ABS f" in run("readelf", "-sW", "other.imp").stdout
    pathlib.Path("gc.s").write_text(".globl _start\n.text\n_start: lea _edata(%rip),%rdi\nlea _end(%rip),%rcx\n1: cmp %rcx,%rdi\njae 2f\nmovb $0,(%rdi)\ninc %rdi\njmp 1b\n2: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .data.unused,\"aw\"\n.quad 1\n")
    run("as", "gc.s", "-o", "gc.o")
    run(str(ld), "--gc-sections", "gc.o", "-o", "gc")
    run("./gc")
    for target, instruction, space in [("armv7a", "b", "0x1000000"), ("armv4t", "bl", "0x500000")]:
        pathlib.Path("arm.s").write_text(f".syntax unified\n.text\n.arm\n.globl _start\n.type _start,%function\n_start: {instruction} tf\n{instruction} tf\n.thumb\n.type tf,%function\ntf: bx lr\n.space {space}\n")
        run("clang", f"--target={target}-none-eabi", "-c", "arm.s", "-o", "arm.o")
        run(str(lld), "arm.o", "-o", "arm")
    pathlib.Path("thumb.s").write_text(".syntax unified\n.text\n.thumb\n.globl _start\n.type _start,%function\n.thumb_func\n_start: b.w af\n.arm\n.type af,%function\naf: bx lr\n.space 0x1000000\n")
    run("clang", "--target=armv7a-none-eabi", "-c", "thumb.s", "-o", "thumb.o")
    run(str(lld), "thumb.o", "-o", "thumb")
    pathlib.Path("wide.s").write_text('.syntax unified\n.section .text.a,"ax"\n.arm\n.globl _start\n.type _start,%function\n_start: bl f2\n.space 0x1100000\n.section .text.b,"ax"\n.type f2,%function\nf2: b tf\n.thumb\n.type tf,%function\ntf: bx lr\n')
    run("clang", "--target=armv7a-none-eabi", "-c", "wide.s", "-o", "wide.o")
    run(str(lld), "wide.o", "-o", "wide")
    pathlib.Path("stack.s").write_text(".globl _start\n_start: ldr x0,=_stack\nmov sp,x0\nret\n")
    run("clang", "--target=aarch64-none-elf", "-c", "stack.s", "-o", "stack.o")
    run(str(ld), "-m", "aarch64elf", "stack.o", "-o", "stack")
    assert "0000000000080000" in run("nm", "stack").stdout
    run(str(ld), "-m", "aarch64elf", "-shared", "stack.o", "-o", "stack.so")
    assert "GNU_RELRO" not in run("readelf", "-lW", "stack.so").stdout
print("F1716–F1723 regressions passed")
