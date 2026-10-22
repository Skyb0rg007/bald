#!/bin/sh
# loongarch64 sibling of Y29-3 (fixed on aarch64/riscv64): absolute fields
# narrower than a pointer (R_LARCH_32, the la.abs ABS_HI20/LO12/ABS64 pieces)
# against a symbol the loader may bind are resolved at link time by bald in
# both personalities: an undefined weak symbol in a PIE (GNU ld and LLD
# refuse), a preemptible absolute symbol in a shared library (LLD refuses
# R_LARCH_32, GNU ld refuses the la.abs pieces).
ARCH=loongarch64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: ret\n.data\n.word w\n.weak w\n.section .note.GNU-stack,"",@progbits\n' > a.s
printf '.text\n.globl f\nf: la.abs $a0, abs\nret\n.data\n.word abs\n.section .note.GNU-stack,"",@progbits\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
echo "== undefined weak, -pie"; each -pie $DYN a.o "$LIBC" "$LDSO_FILE"
echo "== preemptible absolute symbol, -shared"; each -shared b.o abs.o
