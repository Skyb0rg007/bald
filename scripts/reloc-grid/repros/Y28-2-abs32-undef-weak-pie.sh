#!/bin/sh
# Y28-2 (ff79dcc5d:CORRECTNESS-BACKLOG.md), found by the prototype grid.
# R_X86_64_32 (also 32S/16/8) against an undefined weak symbol in a PIE: GNU
# ld and LLD refuse; bald links, writes 0, and still exports `w` with a
# JUMP_SLOT, so a library defining `w` at run time is seen by the .quad but
# not by the mov.
ARCH=x86_64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: movl $w, %%eax\nret\n.data\n.quad w\n.weak w\n' > b.s
as b.s -o b.o
each -pie $DYN b.o "$LIBC"
[ -f out.bald-ld ] && { readelf -rW --dyn-syms out.bald-ld | grep -w w; objdump -d out.bald-ld | grep -A1 '<_start>:' | tail -1; }
