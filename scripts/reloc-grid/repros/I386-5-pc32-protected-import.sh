#!/bin/sh
# i386: an executable's writable R_386_PC32 word naming a shared library's
# protected variable. GNU ld and LLD write a dynamic R_386_PC32 the loader
# fills and the program reads the variable; bald (both personalities) tries a
# copy relocation and refuses ("copy relocation against non-copyable
# protected symbol"). A default-visibility variable is copied instead, which
# works.
ARCH=i386
. "$(dirname "$0")/common.sh"
printf '.data\n.globl v\n.protected v\n.type v,@object\n.size v,4\nv: .long 42\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .globl _start
_start:
    call 1f
1:  pop %ecx
    lea word-1b(%ecx), %ecx
    mov (%ecx), %eax
    add %ecx, %eax             # &v
    mov (%eax), %ebx           # 42
    mov $1, %eax
    int $0x80
    .data
word: .long v - .
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libv.so lib.o
for o in -no-pie -pie; do echo "== $o"; each $o $DYN a.o libv.so "$LIBC"; runall; done
