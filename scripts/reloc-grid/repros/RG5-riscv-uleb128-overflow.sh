#!/bin/sh
# riscv64: a SET_ULEB128/SUB_ULEB128 pair whose value needs more bytes than
# the assembler reserved (here 2^28 in a 4-byte field), or is negative. GNU
# ld and LLD refuse ("exceeds available space"); bald writes the truncated
# value silently.
ARCH=riscv64
. "$(dirname "$0")/common.sh"
cat > u.s <<'S'
    .globl _start
_start:
    ret
    .data
a:
    .reloc a, R_RISCV_SET_ULEB128, a+0x10000000
    .reloc a, R_RISCV_SUB_ULEB128, a
    .byte 0x80, 0x80, 0x80, 0x00
b:
    .reloc b, R_RISCV_SET_ULEB128, a
    .reloc b, R_RISCV_SUB_ULEB128, c
    .byte 0x80, 0x80, 0x80, 0x00
c:
S
$AS u.s -o u.o
each -static u.o
[ -f out.bald-ld ] && { echo "bald-ld .data (2^28 written in 4 bytes, then a-c < 0):"; riscv64-linux-gnu-objdump -s -j .data out.bald-ld | tail -1; }
