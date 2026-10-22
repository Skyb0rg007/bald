#!/bin/sh
# riscv64, GNU mode: R_RISCV_TLS_DTPREL64 (and DTPREL32) in an allocated
# section. GNU ld writes the variable's offset in the TLS block (minus
# 0x800); bald refuses it as an unsupported relocation type (it accepts the
# type only in non-allocated debug sections). LLD 23 refuses it too, so
# ld.lld mode matches LLD.
ARCH=riscv64
. "$(dirname "$0")/common.sh"
cat > t.s <<'S'
    .globl _start
_start:
    ret
    .data
    .reloc ., R_RISCV_TLS_DTPREL64, x
    .dword 0
    .section .tdata,"awT",@progbits
x:  .dword 1
S
$AS t.s -o t.o
each -static t.o
