#!/bin/sh
# ppc64le, GNU mode: an executable's R_PPC64_DTPREL64 word against a
# thread-local a shared library defines (its offset in that library's TLS
# block, as debug info or hand-written dtv code reads it). GNU ld emits a
# dynamic R_PPC64_DTPREL64 the loader fills; bald writes a link-time value
# with no record (Y17-9 added the record for shared libraries only). LLD
# also writes a static value.
ARCH=ppc64le
. "$(dirname "$0")/common.sh"
cat > lib.s <<'S'
    .abiversion 2
    .section .tdata,"awT",@progbits
    .quad 0
    .globl t
    .type t, @tls_object
    .size t, 8
t:  .quad 42
    .section .note.GNU-stack,"",@progbits
S
cat > a.s <<'S'
    .abiversion 2
    .globl _start
_start: blr
    .data
off: .quad t@dtprel
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libt.so lib.o
each -no-pie $DYN a.o libt.so "$LIBC" "$LDSO_FILE"
for n in gnu bald-ld; do echo "$n:"; readelf -rW out.$n | grep -i dtprel || echo "  (no DTPREL64 record)"; done
