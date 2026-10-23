#!/bin/sh
# m68k sibling of I386-4 / Z2-ppc32-2: an R_68K_PC32 word (or `lea w,%pc`)
# naming an undefined weak symbol in a PIE is refused by bald ("cannot bind
# directly to a loader-bound weak symbol in a position-independent output");
# GNU ld 2.44 links it with a dynamic R_68K_PC32 and the program reads w - .
ARCH=m68k
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    lea (word,%pc), %a0
    move.l (%a0), %d1
    add.l %a0, %d1          | w = 0
    moveq #1, %d0
    trap #0
    .data
    .balign 4
word: .long w - .
    .weak w
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -pie $DYN a.o "$LIBC" "$LDSO_FILE"; runall
