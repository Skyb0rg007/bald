#!/bin/sh
# 32-bit ARM: a Thumb BL (also B.W, B<cond>.W) to a local IFUNC. The call
# goes to the IFUNC's .iplt stub, which is ARM code; GNU ld and LLD turn the
# BL into BLX (or enter a Thumb stub). bald keeps BL, so the stub runs in
# Thumb state and the program crashes (SIGSEGV/SIGILL), in static, PIE and
# shared outputs alike (shown: a PIE, whose loader applies the IRELATIVE). A global IFUNC (through .plt) works.
ARCH=arm
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .syntax unified
    .eabi_attribute Tag_ABI_VFP_args, 1
    .globl _start
    .thumb
    .thumb_func
_start:
    bl f                       @ f() = 42
    movs r7, #1
    svc 0
    .arm
    .type f, %gnu_indirect_function
f:  adr r0, f_impl
    bx lr
f_impl:
    mov r0, #42
    bx lr
    .section .note.GNU-stack,"",%progbits
S
$AS a.s -o a.o
each -pie $DYN a.o "$LIBC" "$LDSO_FILE"; runall
