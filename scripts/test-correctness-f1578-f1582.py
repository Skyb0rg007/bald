"""Focused ELF regressions for F1578 through F1582; pass the Bald binary."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    def run(*args, code=0):
        p = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE="0"),
                           capture_output=True, text=True)
        assert p.returncode == code, (args, p.returncode, p.stderr)
        return p.stdout
    def asm(name, source, target=None):
        (d / (name + ".s")).write_text(source)
        run("clang", *(["--target=" + target] if target else []),
            "-c", name + ".s", "-o", name + ".o")
    for target, emulation in [("powerpc64le-linux-gnu", "elf64lppc"),
                              ("powerpc-linux-gnu", "elf32ppclinux")]:
        asm("ppc", ".globl _start\n_start: nop\n", target)
        for flag in ["--dotsyms", "--no-dotsyms", "--no-opd-optimize",
                     "--non-overlapping-opd", "--sdata-got",
                     "--no-ppc476-workaround", "--vle-reloc-fixup"]:
            run(binary, "-m", emulation, flag, "ppc.o", "-o", "ppc")
        p = subprocess.run([binary, "-m", emulation, "--ppc476-workaround",
                            "ppc.o", "-o", "ppc"], cwd=d, capture_output=True)
        assert p.returncode and b"not implemented" in p.stderr
    asm("s390", ".globl _start\n_start: br %r14\n", "s390x-linux-gnu")
    for flags, expected in [([], 0), (["--s390-pgste"], 1)]:
        run(binary, "-m", "elf64_s390", *flags, "s390.o", "-o", "s390")
        data = (d / "s390").read_bytes()
        off = struct.unpack_from(">Q", data, 32)[0]
        size, count = struct.unpack_from(">HH", data, 54)
        headers = [struct.unpack_from(">IIQQQQQQ", data, off + i * size)
                   for i in range(count)]
        pgste = [h for h in headers if h[0] == 0x70000000]
        assert len(pgste) == expected, headers
        if pgste:
            assert pgste[0] == (0x70000000, 0, 0, 0, 0, 0, 0, 8)
    asm("lib", ".bss\n.globl s2,other\n.type s2,@object\n.size s2,8\n.p2align 3\ns2: .zero 8\nother: .zero 8\n.text\n.globl lib_other,lib_s2\nlib_other: mov other@GOTPCREL(%rip),%rax\nmov (%rax),%rax\nret\nlib_s2: mov s2@GOTPCREL(%rip),%rax\nret\n")
    run("ld", "-shared", "lib.o", "-o", "libcommon.so")
    asm("common", ".comm s2,32,16\n")
    (d / "main.c").write_text("extern long s2[4]; long lib_other(void); long *lib_s2(void); int main(){s2[1]=7;s2[3]=9;return lib_other()!=0 || lib_s2()!=s2;}")
    run("gcc", "-fPIC", "-c", "main.c", "-o", "main.o")
    (d / "ld").symlink_to(binary)
    for mode in ["-pie", "-no-pie"]:
        run("gcc", "-B" + tmp, mode, "main.o", "-L.", "-lcommon", "common.o",
            "-Wl,-rpath," + tmp, "-o", "common")
        run(str(d / "common"))
    for name, value in [("early", 7), ("late", 4)]:
        asm(name, f".data\n.globl s0\n.type s0,@object\n.size s0,8\ns0: .quad {value}\n")
        run("ld", "-shared", name + ".o", "-soname", name + ".so", "-o", name + ".so")
    asm("reader", ".globl _start\n_start: mov $60,%eax\nmov s0@GOTPCREL(%rip),%rdi\nmov (%rdi),%rdi\nsyscall\n")
    asm("weak", ".weak s0\n.data\n.quad s0\n")
    for root in ["-us0", "--require-defined=s0"]:
        run(binary, "-pie", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2",
            "--as-needed", "early.so", "--no-as-needed", "late.so", "reader.o",
            root, "-rpath", tmp, "-o", "reader")
        run(str(d / "reader"), code=4)
        assert "early.so" not in run("readelf", "-d", "reader")
        if root == "-us0":
            run(binary, "-shared", "--as-needed", "early.so", "weak.o", root, "-o", "weak.so")
            assert "NEEDED" not in run("readelf", "-d", "weak.so")
    asm("insert", '.globl _start\n.text\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .note.x,"a",@note\n.long 1\n.section myset,"a"\n.quad 1\n.data\n.quad 2\n.bss\n.zero 0x2000000\n')
    (d / "i.ld").write_text("SECTIONS { .bald_note : { KEEP(*(.note.x)) } } INSERT AFTER .text;")
    (d / "ld.lld").symlink_to(binary)
    run(str(d / "ld.lld"), "insert.o", "--section-start=myset=0x800000",
        "-T", "i.ld", "-o", "insert")
    run(str(d / "insert"))
print("F1578–F1582 regressions passed")
