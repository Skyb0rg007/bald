#!/bin/sh
# ppc32 sibling of Y29-4 / RG4 / LA-3 (and Z2-s390x-3): with -z notext, a
# position-dependent executable's R_PPC_ADDR32 word in .text naming a shared
# library's symbol. GNU ld and LLD write a symbolic text relocation; bald
# (both personalities) gives an object a COPY and a function a canonical
# PLT entry, and so refuses a protected object ("copy relocation against
# non-copyable protected symbol") or function ("cannot preempt symbol").
ARCH=ppc32
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .data
    .globl pd
    .protected pd
    .type pd, @object
    .size pd, 4
pd: .long 7
    .section .note.GNU-stack,"",@progbits
S
cat > a.s <<'S'
    .globl _start
_start:
    bcl 20, 31, 1f
1:  mflr 4
    lwz 4, w-1b(4)
    lwz 3, 0(4)             # 7
    li 0, 1
    sc
    .balign 4
w:  .long pd
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -soname libpd.so -o libpd.so lib.o
each -no-pie -z notext $DYN a.o libpd.so "$LIBC" "$LDSO_FILE"; runall
