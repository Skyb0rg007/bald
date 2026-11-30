"""armeb grid: the cells of cells_arm.py, assembled big-endian (BE32
objects, `as -EB`) and linked `-m armelfb_linux_eabi --be8` (every linker,
as ARMv7 big-endian Linux needs BE8 images).

No big-endian glibc is at hand, so only the static outputs run
(qemu-armeb); the other outputs are linked without libc and compared by
outcome (RUN:LINKED) and dynamic shape, and their mismatches take the
triage of their arm twin cells (triage.TWIN).
"""

import struct

import cells_arm as base
import relfix

ARCH = "armeb"
GNU_ONLY = base.GNU_ONLY
LLD_ONLY = base.LLD_ONLY
NO_ORACLE = base.NO_ORACLE
OTHER_OBJECT = base.OTHER_OBJECT
LIBDEF = base.LIBDEF
DYN_TYPES = base.DYN_TYPES
cell_source = base.cell_source
check_run_value = base.check_run_value
assembler = base.assembler


def _prel31(old, value):
    w, = struct.unpack(">I", old)
    return struct.pack(">I", (w & 0x80000000) | (value & 0x7FFFFFFF))


def post_assemble(cell, path):
    """cells_arm.post_assemble, with big-endian PREL31 fields."""
    if cell["fam"] != "field" or cell["rtype"] == "NONE":
        return
    width, _, rk = base.FIELD[cell["rtype"]]
    enc = _prel31 if rk == "pc31" else None
    sites = [("site", cell["sym"], cell["addend"], width)]
    if rk == "dtp":
        sites.append(("dtp_ref", "tl_loc", 0, width))
    relfix.patch(path, sites, enc)


def enumerate_cells():
    cells = base.enumerate_cells()
    for c in cells:
        c["arch"] = ARCH
        c["id"] = ARCH + c["id"][len(base.ARCH):]
    return cells
