#!/bin/sh
# s390x, -no-pie: an R_390_PC64 word (`.quad v - .`) naming a shared
# library's variable (copy-relocated), function (canonical PLT entry) or an
# undefined weak symbol is written as 0, and no dynamic record fills it:
# bald treats every PC64 against an interposable symbol as a loader-filled
# PC64 (Y18-5), but only PIC output gets that record. The program reads v
# through the word: GNU ld and LLD print 7 (and 0 - P for the weak one),
# bald 0, or a crash for the function.
ARCH=s390x
. "$(dirname "$0")/common.sh"
printf '.data\n.globl v\n.type v,@object\n.size v,8\nv: .quad 7\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .globl _start
_start:
    larl %r1, w
    lg %r2, 0(%r1)
    agr %r2, %r1            # &v
    lg %r2, 0(%r2)          # exit status: v (7)
    svc 1
    .data
    .balign 8
w:  .quad v - .
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -soname libv.so -o libv.so lib.o
each -no-pie $DYN a.o libv.so "$LIBC" "$LDSO_FILE"; runall
