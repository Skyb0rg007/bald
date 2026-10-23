#!/bin/sh
# sh4 sibling of I386-4 / Z2-ppc32-2 / Z2-m68k-3: an R_SH_REL32 word
# (`.long w - .`) naming an undefined weak symbol in a PIE is refused by bald
# ("cannot bind directly to a loader-bound weak symbol in a
# position-independent output"); GNU ld 2.44 links it with a dynamic
# R_SH_REL32 and the program reads w - . (LLD has no SH.)
ARCH=sh4
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    mova 1f, r0
    mov.l 1f, r4
    add r0, r4              ! w = 0
    mov #1, r3
    trapa #0x11
    .align 2
1:  .long w - .
    .weak w
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -pie $DYN a.o "$LIBC" "$LDSO_FILE"; runall
