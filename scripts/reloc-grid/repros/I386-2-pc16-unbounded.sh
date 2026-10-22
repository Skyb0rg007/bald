#!/bin/sh
# i386: R_386_PC16 whose value S + A - P is far outside 16 bits (an
# absolute symbol, or an undefined weak one, from code at 0x8048000) is
# silently wrapped by bald in both personalities. GNU ld refuses ("relocation
# truncated to fit": bitfield range -0x10000..0xffff) and LLD refuses ("out
# of range: ... not in [-65536, 65535]"). Y6-5 made i386 PC16 wrap; x86-64
# got its bound back as Y28-1, i386 did not.
ARCH=i386
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    mov $1, %eax
    xor %ebx, %ebx
    int $0x80
    .word abs_sym - .
    .word w - .
    .weak w
    .globl abs_sym
    abs_sym = 0x1234
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -static a.o
