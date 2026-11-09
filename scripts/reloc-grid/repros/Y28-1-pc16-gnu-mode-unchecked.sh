#!/bin/sh
# Y28-1 (ff79dcc5d:CORRECTNESS-BACKLOG.md), found by the prototype grid.
# R_X86_64_PC16 far out of range: GNU ld errors "relocation truncated to fit",
# bald-as-ld writes the truncated value silently.
ARCH=x86_64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: ret\n.data\n.reloc ., R_X86_64_PC16, far\n.word 0\n' > a.s
printf '.globl far\nfar = 0x1234\n' > far.s
as a.s -o a.o; as far.s -o far.o
each a.o far.o
[ -f out.bald-ld ] && echo "bald-ld .data word: $(objdump -s -j .data out.bald-ld | tail -1)"
