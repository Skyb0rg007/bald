#!/bin/sh
# 32-bit ARM: with -z notext, an executable's R_ARM_ABS32 (or TARGET1) word
# in .text naming a shared library's symbol. GNU ld and LLD write a symbolic
# dynamic R_ARM_ABS32 (a text relocation); bald (both personalities) makes a
# canonical PLT entry or a copy instead, and refuses a protected symbol
# ("cannot preempt symbol ... non-PIC code takes the address of a protected
# function"). The aarch64/riscv64 form was Y29-4 (fixed), i386's is I386-7.
ARCH=arm
. "$(dirname "$0")/common.sh"
printf '.syntax unified\n.eabi_attribute Tag_ABI_VFP_args, 1\n.arm\n.text\n.globl f\n.protected f\n.type f,%%function\nf: mov r0, #42\nbx lr\n.section .note.GNU-stack,"",%%progbits\n' > lib.s
cat > a.s <<'S'
    .syntax unified
    .eabi_attribute Tag_ABI_VFP_args, 1
    .arm
    .globl _start
_start:
    ldr r1, word
    blx r1                     @ f() = 42
    mov r7, #1
    svc 0
word: .word f                  @ in .text
    .section .note.GNU-stack,"",%progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libf.so lib.o
each -no-pie -z notext $DYN a.o libf.so "$LIBC" "$LDSO_FILE"; runall
