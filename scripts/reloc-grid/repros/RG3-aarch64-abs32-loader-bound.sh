#!/bin/sh
# aarch64: absolute fields narrower than a pointer (ABS32, ABS16, MOVW_UABS*,
# MOVW_SABS*) against a symbol the loader may bind. GNU ld and LLD refuse;
# bald (both personalities) links and writes the link-time value:
#  1. an undefined weak symbol in a PIE (0 written, yet `w` stays in .dynsym
#     for the loader), the aarch64 sibling of x86-64's Y28-2;
#  2. a preemptible (default-visibility) absolute symbol in a shared library
#     (bald binds it to its link-time value; bald's x86-64 refuses).
ARCH=aarch64
. "$(dirname "$0")/common.sh"
printf '.globl _start\n_start: movz x0, #:abs_g1:w\nmovk x0, #:abs_g0_nc:w\nret\n.data\n.word w\n.weak w\n' > a.s
printf '.text\n.globl f\nf: movz x0, #:abs_g1:abs\nmovk x0, #:abs_g0_nc:abs\nret\n.data\n.word abs\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
echo "== undefined weak, -pie"; each -pie $DYN a.o "$LIBC"
echo "== preemptible absolute symbol, -shared"; each -shared b.o abs.o
