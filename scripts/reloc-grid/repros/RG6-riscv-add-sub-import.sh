#!/bin/sh
# riscv64: R_RISCV_ADD64/SUB64 (a label difference) against a symbol a shared
# library defines. GNU ld refuses ("unresolvable R_RISCV_ADD64 relocation");
# bald (and LLD) link and compute the difference from a stand-in address, so
# the value has nothing to do with where the loader puts the symbol.
ARCH=riscv64
. "$(dirname "$0")/common.sh"
printf '.data\n.globl d\n.type d,@object\n.size d,8\nd: .dword 7\n' > lib.s
cat > m.s <<'S'
    .globl _start
_start:
    ret
    .data
x:
    .reloc x, R_RISCV_ADD64, d
    .reloc x, R_RISCV_SUB64, x
    .dword 0
S
$AS lib.s -o lib.o; $AS m.s -o m.o
$GNU -shared -soname libd.so -o libd.so lib.o
each -pie $DYN m.o libd.so "$LIBC"
[ -f out.bald-ld ] && readelf -rW out.bald-ld | grep -w d
