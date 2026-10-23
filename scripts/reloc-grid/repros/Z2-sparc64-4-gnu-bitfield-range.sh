#!/bin/sh
# sparc64 sibling of Y28-4 (fixed on x86-64): GNU ld checks R_SPARC_8,
# R_SPARC_16 and R_SPARC_UA16 as bitfields (-2^n .. 2^n - 1), so S+A = -129
# (8-bit) or -32769 (16-bit) links; bald as ld refuses with the narrower
# signed-or-unsigned range ("is out of range").
ARCH=sparc64
. "$(dirname "$0")/common.sh"
printf '.text\n.balign 4\n.globl _start\n_start: retl\nnop\n.data\n.reloc ., R_SPARC_8, far-129\n.byte 0\n.balign 2\n.reloc ., R_SPARC_16, far-32769\n.half 0\n.reloc ., R_SPARC_UA16, far-32769\n.half 0\n.section .note.GNU-stack,"",@progbits\n' > d.s
printf '.globl far\nfar = 0\n' > far.s
$AS d.s -o d.o; $AS far.s -o far.o
each -static d.o far.o
