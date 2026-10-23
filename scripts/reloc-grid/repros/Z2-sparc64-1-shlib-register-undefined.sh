#!/bin/sh
# sparc64: glibc's libc.so.6 and ld-linux.so.2 carry an undefined
# STT_REGISTER symbol `__thread_self` (%g7) in .dynsym. Linking an
# executable against them without an object that names %g7 itself (glibc's
# crt1.o does) is refused by bald, both personalities, with "undefined
# reference to `__thread_self'"; GNU ld 2.44 links and the program runs.
# A register reservation is not a symbol reference.
ARCH=sparc64
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .text
    .balign 4
    .globl _start
_start:
    mov 0, %o0
    mov 188, %g1               ! exit_group(0)
    ta 0x6d
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -no-pie $DYN a.o "$LIBC" "$LDSO_FILE"
