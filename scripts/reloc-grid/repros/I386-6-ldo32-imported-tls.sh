#!/bin/sh
# i386: R_386_TLS_LDO_32 (@dtpoff) against a thread-local another module
# defines. The offset within this module's TLS block does not exist: GNU ld
# refuses ("unresolvable R_386_TLS_LDO_32 relocation"), and bald's x86-64
# refuses the same form (DTPOFF32 "against imported ... is not supported").
# bald's i386 links it in both personalities and writes a meaningless value.
ARCH=i386
. "$(dirname "$0")/common.sh"
printf '.section .tdata,"awT",@progbits\n.globl t\n.type t,@tls_object\n.size t,4\nt: .long 42\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .globl _start
_start:
    mov $1, %eax
    mov off, %ebx
    int $0x80
    .data
off: .long t@dtpoff
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libt.so lib.o
each -no-pie $DYN a.o libt.so "$LIBC"
readelf -r out.bald-ld | grep -i -E 'tls|dtp' || echo "(bald: no dynamic record for the word)"
