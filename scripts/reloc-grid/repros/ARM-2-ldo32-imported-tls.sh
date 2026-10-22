#!/bin/sh
# 32-bit ARM: R_ARM_TLS_LDO32 against a thread-local another module defines.
# GNU ld ("unresolvable R_ARM_TLS_LDO32 relocation") and LLD ("cannot be used
# against symbol ...; recompile with -fPIC") refuse; bald links it in both
# personalities and writes a meaningless offset. i386's form is I386-6.
ARCH=arm
. "$(dirname "$0")/common.sh"
printf '.eabi_attribute Tag_ABI_VFP_args, 1\n.section .tdata,"awT",%%progbits\n.globl t\n.type t,%%tls_object\n.size t,4\nt: .word 42\n.section .note.GNU-stack,"",%%progbits\n' > lib.s
cat > a.s <<'S'
    .syntax unified
    .eabi_attribute Tag_ABI_VFP_args, 1
    .arm
    .globl _start
_start:
    ldr r0, off
    mov r7, #1
    svc 0
off: .word t(tlsldo)
    .section .note.GNU-stack,"",%progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libt.so lib.o
each -no-pie $DYN a.o libt.so "$LIBC" "$LDSO_FILE"
