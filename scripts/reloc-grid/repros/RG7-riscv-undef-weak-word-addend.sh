#!/bin/sh
# riscv64, position-dependent dynamic executable: `.dword w+8` in .data with
# `w` undefined weak. GNU ld and LLD write 8. bald writes a symbolic
# R_RISCV_64 record (w + 8) and leaves 0 in place; glibc's riscv loader does
# not apply a record whose symbol stays undefined, so the program reads 0.
ARCH=riscv64
. "$(dirname "$0")/common.sh"
cat > m.s <<'S'
    .globl _start
_start:
    lla a0, word
    ld a0, 0(a0)          # exit status: the word (8 expected)
    li a7, 93
    ecall
    .data
word:
    .dword w+8
    .weak w
S
$AS m.s -o m.o
each -no-pie $DYN m.o "$LIBC"
runall
readelf -rW out.bald-ld 2>/dev/null | grep -w w
