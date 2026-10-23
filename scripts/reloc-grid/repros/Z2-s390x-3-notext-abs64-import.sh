#!/bin/sh
# s390x sibling of Y29-4 / RG4 / LA-3: with -z notext, an executable's
# R_390_64 word in .text naming a shared library's symbol. GNU ld and LLD
# write a symbolic text relocation; bald (both personalities) gives the
# object a COPY and the function a canonical PLT entry instead, and so
# refuses a protected object ("copy relocation against non-copyable
# protected symbol") or function ("cannot preempt symbol").
ARCH=s390x
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .data
    .globl pd
    .protected pd
    .type pd, @object
    .size pd, 8
pd: .quad 7
    .text
    .globl pf
    .protected pf
    .type pf, @function
pf: lghi %r2, 42
    br %r14
    .section .note.GNU-stack,"",@progbits
S
cat > a.s <<'S'
    .globl _start
_start:
    lgrl %r1, w1
    lg %r2, 0(%r1)          # 7
    lgrl %r1, w2
    basr %r14, %r1          # adds nothing: exit(pf()) below
    svc 1
    .balign 8
w1: .quad pd
w2: .quad pf
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libpd.so lib.o
for out in -no-pie -pie; do echo "== $out -z notext"; each $out -z notext $DYN a.o libpd.so "$LIBC" "$LDSO_FILE"; done
