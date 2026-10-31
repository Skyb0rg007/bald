#!/usr/bin/env python3
"""F1740-F1744: TLS cursor, segment boundaries and INFO relocation bytes."""

import os
import pathlib
import struct
import subprocess
import sys
import tempfile

B = pathlib.Path(sys.argv[1]).resolve()


def run(a):
    p = subprocess.run(
        list(map(str, a)),
        check=False,
        capture_output=True,
        env=dict(os.environ, BALD_CACHE="off"),
    )
    assert p.returncode == 0, (a, p.stderr.decode())
    return p.stdout.decode()


class Elf:
    def __init__(self, p):
        self.b = p.read_bytes()
        h = struct.unpack_from("<16sHHIQQQIHHHHHH", self.b)
        self.ss = [
            struct.unpack_from("<IIQQQQIIQQ", self.b, h[6] + i * h[11])
            for i in range(h[12])
        ]
        n = self.data(self.ss[h[13]])
        self.s = {n[x[0] :].split(b"\0")[0].decode(): x for x in self.ss}
        self.loads = [
            struct.unpack_from("<IIQQQQQQ", self.b, h[5] + i * h[9])
            for i in range(h[10])
            if struct.unpack_from("<I", self.b, h[5] + i * h[9])[0] == 1
        ]

    def data(self, s):
        return self.b[s[4] : s[4] + s[5]]


with tempfile.TemporaryDirectory() as d:
    r = pathlib.Path(d)
    g = r / "ld"
    l = r / "ld.lld"
    g.symlink_to(B)
    l.symlink_to(B)

    def link(src, script, driver=g, flags=()):
        (r / "a.s").write_text(src)
        run(["as", r / "a.s", "-o", r / "a.o"])
        (r / "a.ld").write_text(script)
        run([driver, "--no-fork", *flags, "-T", r / "a.ld", r / "a.o", "-o", r / "out"])
        return Elf(r / "out")

    base = ".globl _start\n.text\n_start: ret\n"
    for body in [". = ALIGN(64);", ". += 64;"]:
        e = link(
            base + ".bss\n.zero 3\n",
            f"SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} .tbss : {{ *(.tbss.*) {body} }} .bss : {{ *(.bss) }} }}",
        )
        assert e.s[".bss"][3] == e.s[".tbss"][3] + e.s[".tbss"][5], e.s
    print("F1740 pass")
    e = link(
        base
        + '.section .rodata,"a"\n.quad 1\n.section .tbss,"awT",@nobits\n.zero 8\n.data\n.quad 2\n.bss\n.zero 8\n',
        "SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .rodata : { *(.rodata) } .tbss : { *(.tbss) } . = ALIGN(0x1000); .data : { *(.data) } .bss : { *(.bss) } }",
        flags=["-z", "noseparate-code"],
    )
    assert len(e.loads) == 1, e.loads
    print("F1741 pass")
    e = link(
        base
        + '.section .tdata,"awT"\n.fill 2,1,1\n.section .tbss,"awT",@nobits\n.balign 2\n.zero 8\n',
        "SECTIONS { . = 0x10000; .text : { *(.text) } .tdata 0x10001 : { *(.tdata) } .tbss : { *(.tbss) } end_sym = .; aligned8 = ALIGN(8); aligned2 = ALIGN(2); }",
        l,
    )
    syms = run(["nm", r / "out"])
    assert "000000000001000c" in syms, syms
    assert "0000000000010008 A aligned8" in syms, syms
    assert "0000000000010004 A aligned2" in syms, syms
    print("F1742 pass")
    e = link(
        base + '.data\n.quad 1\n.section .d2,"aw"\n.quad 2\n',
        "SECTIONS { . = 0x10000; .text : { *(.text) } . = 0x20000; .data : { *(.data) } . = 0x30000; .d2 : AT(ADDR(.d2)) { *(.d2) } }",
        l,
    )
    assert len(e.loads) == 3, e.loads
    print("F1744 pass")
    for driver in [g, l]:
        e = link(
            base + ".data\n.balign 8\np: .quad _start\nq: .quad p\n",
            "SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } .rela (INFO) : { *(.rela .rela.*) } /DISCARD/ : { *(.dynsym) *(.dynstr) *(.dynamic) *(.hash .gnu.hash) } }",
            driver,
            ["-pie"],
        )
        print("F1743", driver.name, e.data(e.s[".rela"]).hex())
        records = list(struct.iter_unpack("<QQq", e.data(e.s[".rela"])))
        assert sorted(records) == [
            (e.s[".data"][3], 8, e.s[".text"][3]),
            (e.s[".data"][3] + 8, 8, e.s[".data"][3]),
        ], records
