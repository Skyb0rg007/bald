#!/bin/sh
# ppc32 siblings of Y17-9 / PPC64-3: an R_PPC_DTPREL32 word naming a
# thread-local another module may define. In a shared library naming its
# own preemptible variable, and in an executable naming a library's
# variable, GNU ld 2.44 writes a dynamic R_PPC_DTPREL32 the loader fills;
# bald (both personalities) writes a link-time value with no record: the
# executable's word holds 0 - 0x8000 instead of the library variable's
# offset, and a library's word ignores interposition.
ARCH=ppc32
. "$(dirname "$0")/common.sh"
printf '.section .tdata,"awT",@progbits\n.globl t\n.type t,@object\n.size t,8\n.long 1\nt: .long 7\n.section .note.GNU-stack,"",@progbits\n' > lib.s
printf '.type t,@tls_object\n.data\n.globl tw\ntw: .reloc ., R_PPC_DTPREL32, t\n.long 0\n.section .note.GNU-stack,"",@progbits\n' > a.s
$AS lib.s -o lib.o; $AS a.s -o a.o
dyn() { env LD_LIBRARY_PATH=$BLIB $BINUTILS/usr/bin/$TRIPLE-readelf -rW "$1" | awk '/R_PPC_DTPREL32/ {print $3, $5}' | tr '\n' ' '; }
echo "== -shared, own preemptible thread-local"; each -shared a.o lib.o
for n in gnu bald-ld bald-ld.lld; do [ -f out.$n ] && echo "  $n: $(dyn out.$n)"; done
$GNU $EMUL -shared -soname libt.so -o libt.so lib.o
printf '.globl _start\n_start: li 0, 1\nsc\n.section .note.GNU-stack,"",@progbits\n' > s.s; $AS s.s -o s.o
echo "== -no-pie, a library's thread-local"; each -no-pie $DYN s.o a.o libt.so "$LIBC" "$LDSO_FILE"
for n in gnu bald-ld bald-ld.lld; do [ -f out.$n ] && echo "  $n: $(dyn out.$n)"; done
