#!/bin/sh
# loongarch64 sibling of Y29-7 (fixed on riscv64): in a position-dependent
# executable, a writable `.dword w+8` with `w` undefined weak becomes a
# symbolic R_LARCH_64 record (bald, both personalities), and glibc's loader
# writes 0 for the unbound symbol, dropping the addend; GNU ld and LLD write
# 8 at link time.
ARCH=loongarch64
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    .option push
    .option norelax
    la.pcrel $a0, word
    .option pop
    ld.d $a0, $a0, 0           # 8
    li.w $a7, 93
    syscall 0
    .data
word: .dword w+8
    .weak w
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -no-pie $DYN a.o "$LIBC" "$LDSO_FILE"; runall
