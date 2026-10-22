"""ppc64 (big-endian, ELFv2) grid: the cells of cells_ppc64le.py, assembled
and linked big-endian (`-m elf64ppc`).

No big-endian ELFv2 glibc is at hand (Debian's ppc64 is ELFv1), so only
the static outputs run (qemu-ppc64 -cpu power10); the other outputs are
linked without libc and compared by outcome (RUN:LINKED) and dynamic shape.
"""

import cells_ppc64le as base

ARCH = "ppc64"
GNU_ONLY = base.GNU_ONLY
LLD_ONLY = base.LLD_ONLY
NO_ORACLE = base.NO_ORACLE
OTHER_OBJECT = base.OTHER_OBJECT
LIBDEF = base.LIBDEF
DYN_TYPES = base.DYN_TYPES
cell_source = base.cell_source


def enumerate_cells():
    cells = base.enumerate_cells()
    for c in cells:
        c["arch"] = ARCH
        c["id"] = ARCH + c["id"][len(base.ARCH):]
    return cells
