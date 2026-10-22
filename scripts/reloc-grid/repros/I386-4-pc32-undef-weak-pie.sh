#!/bin/sh
# i386: R_386_PC32 against an undefined weak symbol in a PIE (in .data, or in
# .text under -z notext). GNU ld and LLD link it (a dynamic R_386_PC32 the
# loader fills, or the link-time value) and the program reads `w - .`
# correctly; bald refuses in both personalities ("cannot bind directly to a
# loader-bound weak symbol in a position-independent output"). x86-64 has no
# dynamic PC32, so there all four refuse.
ARCH=i386
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    call 1f
1:  pop %ecx
    lea word-1b(%ecx), %ecx
    mov (%ecx), %ebx
    add %ecx, %ebx             # w (0)
    mov $1, %eax
    int $0x80
    .data
word: .long w - .
    .weak w
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -pie $DYN a.o "$LIBC"; runall
