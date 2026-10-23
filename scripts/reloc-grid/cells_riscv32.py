"""riscv32 (ilp32d) grid: the cells of cells_riscv64.py rewritten for RV32
(`-m elf32lriscv`). The module is cells_riscv64.py's source with the
64-bit pieces replaced (REWRITES below): 32-bit magic words, loads and
stores (`lw`/`sw`), `.word` data, no R_RISCV_64/ADD64/SUB64/TLS_DTPREL64
fields, and the field-width extremes taken at 32 bits.

No riscv32 glibc is at hand, so only the static outputs run
(qemu-riscv32); the other outputs are linked without libc and compared by
outcome (RUN:LINKED) and dynamic shape.
"""

import os

_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cells_riscv64.py")
REWRITES = [
    ('ARCH = "riscv64"', 'ARCH = "riscv32"'),
    ("MASK64 = (1 << 64) - 1", "MASK64 = (1 << 32) - 1"),
    ("return (0x5A00000000000000 | (zlib.crc32(name.encode()) << 16) | 0xBEEF) & MASK64",
     "return 0x5A0000EF | (zlib.crc32(name.encode()) & 0xFFFF) << 8"),
    ('    "64": (8, False, "abs"),\n', ""),
    ('    "ADD64+SUB64": (8, False, "pc"),\n', ""),
    ('    "TLS_DTPREL64": (8, False, "dtp"),\n', ""),
    ('    "NONE": (8, False, "none"),', '    "NONE": (4, False, "none"),'),
    ("0x1122334455667788", "0x11223344"),
    ('(4, False): "lwu a0, 0(s1)"', '(4, False): "lw a0, 0(s1)"'),
    ("bits == 64", "bits == 32"),
    ("bits < 64", "bits < 32"),
    ("(1 << 63) - 1, -(1 << 63)", "(1 << 31) - 1, -(1 << 31)"),
    ("    ld ", "    lw "),
    ("    sd ", "    sw "),
    (".dword {magic(name):#x}\\n    .zero 24", ".word {magic(name):#x}\\n    .zero 28"),
    (".dword {magic(name):#x}\\n\")", ".word {magic(name):#x}\\n    .zero 4\\n\")"),
]


def _load():
    src = open(_SRC).read()
    for old, new in REWRITES:
        if old not in src:
            raise SystemExit(f"cells_riscv32: {old!r} no longer in cells_riscv64.py")
        src = src.replace(old, new)
    ns = {"__name__": "cells_riscv32", "__file__": __file__}
    exec(compile(src, _SRC + " (riscv32)", "exec"), ns)
    return ns


globals().update({k: v for k, v in _load().items() if not k.startswith("__")})
