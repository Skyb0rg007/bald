#!/usr/bin/env python3
"""Runtime regressions for F1768–F1774. Usage: script /path/to/bald."""

import pathlib, subprocess, os, struct, sys, tempfile

b = str(pathlib.Path(sys.argv[1]).resolve())
workspace = tempfile.TemporaryDirectory(prefix="bald-f1768-")
p = pathlib.Path(workspace.name)
os.chdir(p)
for n in ["ld", "ld.lld"]:
    q = p / n
    if not q.exists():
        q.symlink_to(b)


def run(*a, ok=True):
    r = subprocess.run(a, text=True, capture_output=True)
    if ok and r.returncode:
        raise Exception((a, r.returncode, r.stderr))
    return r


def asm(name, text):
    pathlib.Path(name + ".s").write_text(text)
    run("as", name + ".s", "-o", name + ".o")
    return name + ".o"


o = asm("simple", ".text\n.globl _start\n_start: ret\n.data\n.quad s1\n")
pathlib.Path("dot.t").write_text("s1 = .;")
run("./ld.lld", o, "dot.t", "-o", "dot")
table = run("nm", "dot").stdout
assert (
    int(
        next(line.split()[0] for line in table.splitlines() if line.endswith(" s1")), 16
    )
    > 0x200000
)
print("1768 pass")
for expr in [".", ". + 4", "ALIGN(16)"]:
    pathlib.Path("dot.t").write_text("s1 = " + expr + ";")
    run("./ld.lld", o, "dot.t", "-o", "implicit")
    run("./ld.lld", o, "-T", "dot.t", "-o", "explicit")

    def value(image):
        return next(
            line.split()[0]
            for line in run("nm", image).stdout.splitlines()
            if line.endswith(" s1")
        )

    assert value("implicit") == value("explicit"), expr
pathlib.Path("div.t").write_text(
    "SECTIONS { . = 0x1000; .text : { *(.text) } x = 64 / ALIGN(16); y = 64 % ALIGN(16); }"
)
run("./ld", "-T", "div.t", o, "--defsym", "s1=0", "-o", "div")
symbols = {
    line.split()[-1]: int(line.split()[0], 16)
    for line in run("nm", "div").stdout.splitlines()
}
assert symbols["x"] == 0 and symbols["y"] == 64
print("1770 pass")
for section, flags in [(".plt", "aw"), (".iplt", "aw"), (".got.plt", "a")]:
    o = asm(
        "flags",
        f'.section {section},"{flags}",@progbits\n.globl synv\nsynv: .long 77\n.text\n.globl main\nmain: mov synv(%rip),%eax\nret\n.section .note.GNU-stack,"",@progbits\n',
    )
    for linker in ["ld", "ld.lld"]:
        args = ["gcc", "-B" + str(p) + "/", o, "-o", "flags"]
        if section == ".iplt":
            args += ["-static"]
        if linker == "ld.lld":
            args += ["-fuse-ld=lld"]
        run(*args)
        assert run("./flags", ok=False).returncode == 77, (section, linker)
print("1773 pass")
pathlib.Path("e.c").write_text("extern char __etext[]; char *ge(void){return __etext;}")
run("gcc", "-fPIC", "-c", "e.c")
run("./ld", "-shared", "e.o", "-o", "e.so")
assert "__etext" in run("readelf", "--dyn-syms", "e.so").stdout
print("1769 pass")
o = asm(
    "ver",
    '.text\n.globl main\nmain: sub $8,%rsp\nlea msg(%rip),%rdi\ncall puts@PLT\nxor %eax,%eax\nadd $8,%rsp\nret\n.section .rodata\nmsg: .asciz "verref"\n.section .note.GNU-stack,"",@progbits\n',
)
run("objcopy", "--redefine-sym", "puts=puts@@GLIBC_2.2.5", o, "v.o")
for linker in ["ld", "ld.lld"]:
    run(
        "gcc",
        "-B" + str(p) + "/",
        "-fuse-ld=" + ("lld" if linker == "ld.lld" else "bfd"),
        "v.o",
        "-o",
        "v",
    )
    assert run("./v").stdout == "verref\n"
# A non-default version must not answer a default-version request.
pathlib.Path("versions.c").write_text(
    'void old(void){} void current(void){} __asm__(".symver old,api@OLD"); __asm__(".symver current,api@@NEW");'
)
pathlib.Path("versions.map").write_text("OLD {}; NEW {} OLD;")
run(
    "gcc",
    "-shared",
    "-fPIC",
    "versions.c",
    "-Wl,--version-script=versions.map",
    "-o",
    "versions.so",
)
o = asm("request", ".text\n.globl _start\n_start: call api\n")
run("objcopy", "--redefine-sym", "api=api@@OLD", o, "request-old.o")
run("objcopy", "--redefine-sym", "api=api@@NEW", o, "request-new.o")
for linker in ["ld", "ld.lld"]:
    assert (
        run(
            "./" + linker, "request-old.o", "versions.so", "-o", "old", ok=False
        ).returncode
        != 0
    )
    run("./" + linker, "request-new.o", "versions.so", "-o", "new")
for linker in ["ld", "ld.lld"]:
    run("./" + linker, "request-new.o", "--as-needed", "versions.so", "-o", "needed")
    assert "versions.so" in run("readelf", "-d", "needed").stdout
many = asm(
    "many",
    ".text\n.globl _start\n_start: call api\n.data\n"
    + "".join(f".quad later{i}\n" for i in range(64)),
)
late = asm(
    "late",
    ".data\n" + "".join(f".globl later{i}\nlater{i}: .quad 0\n" for i in range(64)),
)
run("objcopy", "--redefine-sym", "api=api@@NEW", many, "many-new.o")
for linker in ["ld", "ld.lld"]:
    run("./" + linker, "many-new.o", "--as-needed", "versions.so", late, "-o", "many")
    assert "versions.so" in run("readelf", "-d", "many").stdout
print("1772 pass")
# Derive malformed alignment and REL variants from assembler-produced ELF64.
o = asm("exit", ".text\n.globl _start\n_start: mov $60,%eax\nmov $42,%edi\nsyscall\n")


def headers(data):
    off = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    return [
        (off + i * 64, list(struct.unpack_from("<IIQQQQIIQQ", data, off + i * 64)))
        for i in range(count)
    ]


for align in [3, 12]:
    data = bytearray(pathlib.Path(o).read_bytes())
    for off, h in headers(data):
        if h[2] & 4:
            struct.pack_into("<Q", data, off + 48, align)
    pathlib.Path("align.o").write_bytes(data)
    run("./ld", "align.o", "-o", "align")
    assert run("./align", ok=False).returncode == 42
    assert run("./ld.lld", "align.o", "-o", "bad", ok=False).returncode != 0
print("1774 pass")
o = asm(
    "rel",
    '.text\n.globl main\nmain: sub $8,%rsp\nlea msg(%rip),%rdi\ncall puts@PLT\nlea msg+3(%rip),%rcx\ncmp stored(%rip),%rcx\njne bad_pointer\nmov val(%rip),%eax\nadd $8,%rsp\nret\nbad_pointer: mov $99,%eax\nadd $8,%rsp\nret\n.data\nval: .long 42\nstored: .quad msg+3\n.section .rodata\nmsg: .asciz "hello"\n.section .note.GNU-stack,"",@progbits\n',
)
data = bytearray(pathlib.Path(o).read_bytes())
hs = headers(data)
for off, h in hs:
    if h[1] != 4:
        continue
    rows = []
    target = hs[h[7]][1]
    for at in range(h[4], h[4] + h[5], 24):
        addr, info, add = struct.unpack_from("<QQq", data, at)
        kind = info & 0xFFFFFFFF
        width = 8 if kind == 1 else 4
        struct.pack_into(
            "<Q" if width == 8 else "<I",
            data,
            target[4] + addr,
            add & ((1 << (8 * width)) - 1),
        )
        rows.append(struct.pack("<QQ", addr, info))
    table = b"".join(rows)
    data[h[4] : h[4] + len(table)] = table
    struct.pack_into("<I", data, off + 4, 9)
    struct.pack_into("<Q", data, off + 32, len(table))
    struct.pack_into("<Q", data, off + 56, 16)
pathlib.Path("rel.o").write_bytes(data)
run("gcc", "-B" + str(p) + "/", "-fuse-ld=lld", "rel.o", "-o", "rel")
r = run("./rel", ok=False)
assert r.returncode == 42 and r.stdout == "hello\n"
print("1771 pass")
pathlib.Path("pie.c").write_text(
    'extern char s1[]; char *p=s1; int main(void){char *q; __asm__("lea s1(%%rip),%0":"=r"(q)); return p!=q;}'
)
pathlib.Path("pie.t").write_text("s1 = . + 4;")
run(
    "gcc",
    "-B" + str(p) + "/",
    "-fuse-ld=lld",
    "-fPIE",
    "-pie",
    "pie.c",
    "pie.t",
    "-o",
    "pie",
)
run("./pie")
for expr in ["1 / 0", "1 % 0"]:
    pathlib.Path("bad.t").write_text(
        "SECTIONS { . = 0x1000; .text : { *(.text) } bad = " + expr + "; }"
    )
    assert run("./ld", "-T", "bad.t", "exit.o", "-o", "bad", ok=False).returncode != 0
print("PIE and final arithmetic diagnostics pass")
