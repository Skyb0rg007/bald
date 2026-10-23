#!/bin/sh
# ppc32 sibling of PPC64-1, GNU mode: an R_PPC_TPREL32 word that needs a
# loader record (in a shared library; or, in an executable, naming a
# thread-local a shared library defines). GNU ld 2.44 emits a dynamic
# R_PPC_TPREL32; bald-as-ld refuses ("R_PPC_TPREL32 is not supported for
# ppc32" / "cannot reach a thread-local another module defines"). Y17-8
# fixed only the link-time (static executable) case. LLD 23 refuses too.
ARCH=ppc32
. "$(dirname "$0")/common.sh"
printf '.section .tdata,"awT",@progbits\n.globl t\n.type t,@object\n.size t,4\nt: .long 7\n.section .note.GNU-stack,"",@progbits\n' > lib.s
printf '.type t,@tls_object\n.data\n.globl tw\ntw: .reloc ., R_PPC_TPREL32, t\n.long 0\n.section .note.GNU-stack,"",@progbits\n' > a.s
$AS lib.s -o lib.o; $AS a.s -o a.o
echo "== -shared, own thread-local"; each -shared a.o lib.o
$GNU $EMUL -shared -soname libt.so -o libt.so lib.o
printf '.globl _start\n_start: li 0, 1\nsc\n.section .note.GNU-stack,"",@progbits\n' > s.s; $AS s.s -o s.o
echo "== -no-pie, a library's thread-local"; each -no-pie $DYN s.o a.o libt.so "$LIBC" "$LDSO_FILE"
