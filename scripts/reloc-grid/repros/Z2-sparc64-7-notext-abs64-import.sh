#!/bin/sh
# sparc64 sibling of Y29-4 / RG4 / LA-3 (and Z2-s390x-3, Z2-ppc32-1): with
# -z notext, a PIE's R_SPARC_64 word in .text naming a shared library's
# symbol. GNU ld 2.44 writes a symbolic text relocation; bald (both
# personalities) gives the object a COPY and the function a canonical PLT
# entry instead, so a protected library object is refused ("copy relocation
# against non-copyable protected symbol") where GNU ld's PIE runs. (In a
# position-dependent executable GNU ld copies too. LLD 23 links nothing
# dynamic on sparc64.)
ARCH=sparc64
. "$(dirname "$0")/common.sh"
printf '.data\n.globl pd\n.protected pd\n.type pd,@object\n.size pd,8\n.balign 8\npd: .xword 7\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .register %g7, __thread_self
    .text
    .balign 8
    .globl _start
_start:
    save %sp, -192, %sp
1:  rd %pc, %g5
    sethi %pc22(w+4), %g1
    or %g1, %pc10(w+8), %g1
    ldx [%g5 + %g1], %o0
    ldx [%o0], %o0             ! 7
    mov 188, %g1
    ta 0x6d
    .balign 8
w:  .xword pd
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -soname libpd.so -o libpd.so lib.o
each -pie -z notext $DYN a.o libpd.so "$LIBC" "$LDSO_FILE"; runall
