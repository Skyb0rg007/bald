#!/bin/sh
# ppc64le, GNU mode: an R_PPC64_TPREL64 word that needs a loader record (in a
# shared library, or against a thread-local a shared library defines, in an
# executable). GNU ld emits a dynamic R_PPC64_TPREL64 and the program reads
# the variable; bald-as-ld refuses ("R_PPC64_TPREL64 against `t` is not
# supported for ppc64" / "cannot be resolved at link time"). Y17-8 fixed only
# the link-time case. (LLD 23 does not know TPREL64 in an input at all.)
ARCH=ppc64le
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .abiversion 2
    .section .tdata,"awT",@progbits
    .globl t
    .type t, @tls_object
    .size t, 8
t:  .quad 42
    .data
    .globl off
off: .quad t@tprel
    .section .note.GNU-stack,"",@progbits
S
$AS -mpower10 lib.s -o lib.o
echo "== -shared"; each -shared lib.o
