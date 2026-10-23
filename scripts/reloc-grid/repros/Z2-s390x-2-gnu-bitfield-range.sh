#!/bin/sh
# s390x sibling of Y28-4 (fixed on x86-64): GNU ld checks R_390_16 and
# R_390_32 as bitfields (-2^n .. 2^n - 1), so S+A = -32769 (or
# -2^31 - 1) links; bald as ld refuses it with lld's range ("is out of
# range"). GNU mode should accept what GNU ld accepts.
ARCH=s390x
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: br %%r14\n.data\n.reloc ., R_390_16, far-32769\n.short 0\n.balign 4\n.reloc ., R_390_32, far-0x80000001\n.long 0\n.section .note.GNU-stack,"",@progbits\n' > d.s
printf '.globl far\nfar = 0\n' > far.s
$AS d.s -o d.o; $AS far.s -o far.o
each -static d.o far.o
