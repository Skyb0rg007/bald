#!/bin/sh
# Y28-3 (ff79dcc5d:CORRECTNESS-BACKLOG.md), found by the prototype grid.
# R_X86_64_SIZE64 in .data against an undefined weak symbol in a PIE: GNU ld
# writes 0; bald (both modes, and LLD 23) emit a dynamic SIZE64 record naming
# the null symbol and glibc's loader segfaults. PIE sibling of Y4-1.
ARCH=x86_64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: mov $60, %%eax\nxor %%edi, %%edi\nsyscall\n.data\n.reloc ., R_X86_64_SIZE64, w\n.quad 0\n.weak w\n' > e.s
as e.s -o e.o
each -pie $DYN e.o "$LIBC"
for n in gnu lld bald-ld bald-ld.lld; do [ -f out.$n ] && { ./out.$n; echo "run $n: rc=$?"; }; done 2>&1
