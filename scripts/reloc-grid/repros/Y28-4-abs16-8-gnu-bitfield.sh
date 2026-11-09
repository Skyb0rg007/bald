#!/bin/sh
# Y28-4 (ff79dcc5d:CORRECTNESS-BACKLOG.md), found by the prototype grid.
# R_X86_64_16 with S+A = -32769: GNU ld accepts (bitfield: -0x10000..0xffff),
# bald-as-ld refuses with lld's range (-0x8000..0xffff). Same for R_X86_64_8.
ARCH=x86_64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: ret\n.data\n.reloc ., R_X86_64_16, far-32769\n.word 0\n' > d.s
printf '.globl far\nfar = 0\n' > far.s
as d.s -o d.o; as far.s -o far.o
each d.o far.o
