#!/bin/sh
# ppc64le: a conditional branch (R_PPC64_REL14) in a shared library to a
# preemptible (default-visibility) function. GNU ld and LLD route it through
# a PLT call stub, or refuse it when no nop follows to restore r2 ("call to
# `g' lacks nop, can't restore toc"); bald (both personalities) branches
# straight to the library's own definition with no PLT slot, so a g that
# another module interposes is ignored.
ARCH=ppc64le
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .abiversion 2
    .text
    .globl f
    .type f, @function
f:  mflr 0
    std 0, 16(1)
    stdu 1, -32(1)
    cmpd 3, 3
    bl 1f
    b 2f
1:  beq 0, g                   # R_PPC64_REL14 to a preemptible function
2:  addi 1, 1, 32
    ld 0, 16(1)
    mtlr 0
    blr
    .size f, .-f
    .globl g
    .type g, @function
g:  li 3, 42
    blr
    .size g, .-g
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o
each -shared lib.o
for n in gnu lld bald-ld; do [ -f out.$n ] && { echo "$n:"; readelf -rW out.$n | grep -E 'JMP_SLOT|JUMP' || echo "  (no PLT slot for g)"; }; done
