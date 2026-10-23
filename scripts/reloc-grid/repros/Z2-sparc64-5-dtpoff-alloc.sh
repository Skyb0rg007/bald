#!/bin/sh
# sparc64 sibling of RG8 / LA-1 (DTPREL words in allocated sections): a
# `.reloc ., R_SPARC_TLS_DTPOFF64, x` word (R_SPARC_TLS_DTPOFF64, or the 32-bit DTPOFF32) in .data
# or .text is refused by bald, both personalities ("R_SPARC_TLS_DTPOFF64 is
# not supported for sparc64"); GNU ld 2.44 writes the variable's offset in
# its module's TLS block, in every output kind. The program reads 8.
ARCH=sparc64
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .text
    .balign 4
    .globl _start
_start:
    sethi %hi(w), %o0
    or %o0, %lo(w), %o0
    ldx [%o0], %o0             ! DTPOFF(y) = 8
    mov 188, %g1
    ta 0x6d
    .data
    .balign 8
w:  .reloc ., R_SPARC_TLS_DTPOFF64, y
    .xword 0
    .section .tdata,"awT",@progbits
    .balign 8
x:  .xword 1
y:  .xword 2
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -static a.o; runall
