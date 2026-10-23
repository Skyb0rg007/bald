#!/bin/sh
# sh4 sibling of ARM-2 / I386-6 / Z2-m68k-4: R_SH_TLS_LDO_32 against a
# thread-local another module defines. GNU ld 2.44 refuses ("unresolvable
# R_SH_TLS_LDO_32 relocation against symbol `t'"); bald links it in both
# personalities and writes a meaningless offset.
ARCH=sh4
. "$(dirname "$0")/common.sh"
printf '.section .tdata,"awT",@progbits\n.globl t\n.type t,@object\n.size t,4\nt: .long 42\n.section .note.GNU-stack,"",@progbits\n' > lib.s
printf '.type t,@tls_object\n.globl _start\n_start: rts\nnop\n.data\n.long t@DTPOFF\n.section .note.GNU-stack,"",@progbits\n' > a.s
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -soname libt.so -o libt.so lib.o
each -no-pie $DYN a.o libt.so "$LIBC" "$LDSO_FILE"
