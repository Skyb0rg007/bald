#!/bin/sh
# ppc32 sibling of I386-4 (fixed on i386): GNU mode refuses an R_PPC_REL32
# word naming an undefined weak symbol in a PIE ("cannot bind directly to
# a loader-bound weak symbol in a position-independent output"); GNU ld
# 2.44 links it (a dynamic R_PPC_REL32 the loader fills) and the program
# reads w - . = -&word. (LLD 23 refuses, so ld.lld mode is right.)
ARCH=ppc32
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    bcl 20, 31, 1f
1:  mflr 4
    addis 4, 4, (word-1b)@ha
    addi 4, 4, (word-1b)@l
    lwz 3, 0(4)
    add 3, 3, 4             # w = 0
    li 0, 1
    sc
    .data
    .balign 4
word: .long w - .
    .weak w
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -pie $DYN a.o "$LIBC" "$LDSO_FILE"; runall
