#!/bin/sh
# sparc64 sibling of Y29-1 / Y30-3 (fixed on x86-64, i386): a writable word
# naming an IFUNC with a non-zero addend (`.xword f+8`). bald writes a
# symbolic R_SPARC_64 f+8 (or, for its own IFUNC, a record with the addend
# folded into the resolver), and glibc's loader calls resolver+8 for an
# IFUNC symbol: the word holds garbage, the program crashes or exits 1.
# GNU ld 2.44 gives the imported IFUNC a canonical PLT entry and the word
# is PLT+8 (exit 42). LLD 23 refuses (no TLS-less sparc64 support either).
ARCH=sparc64
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .text
    .balign 4
    .globl f
    .type f, @gnu_indirect_function
f:  rd %pc, %g5
    sethi %pc22(impl+4), %g1
    or %g1, %pc10(impl+8), %g1
    retl
    add %g5, %g1, %o0
impl:
    retl
    mov 42, %o0
    .section .note.GNU-stack,"",@progbits
S
cat > a.s <<'S'
    .register %g7, __thread_self
    .text
    .balign 4
    .globl _start
_start:
    save %sp, -192, %sp
    sethi %hi(w), %o0
    or %o0, %lo(w), %o0
    ldx [%o0], %o0
    sub %o0, 8, %o0
    call %o0                   ! f() = 42
    nop
    mov 188, %g1               ! exit_group(42)
    ta 0x6d
    .data
    .balign 8
w:  .xword f+8
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -soname libf.so -o libf.so lib.o
echo "== -no-pie, the library's IFUNC"; each -no-pie $DYN a.o libf.so "$LIBC" "$LDSO_FILE"; runall
