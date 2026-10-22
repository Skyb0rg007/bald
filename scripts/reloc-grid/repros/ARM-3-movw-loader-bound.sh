#!/bin/sh
# 32-bit ARM sibling of Y29-3 (fixed on aarch64/riscv64): MOVW_ABS_NC /
# MOVT_ABS (and the Thumb forms) against a symbol the loader may bind are
# resolved at link time by bald (both personalities); GNU ld and LLD refuse:
#  1. an undefined weak symbol in a PIE (0 written, yet `w` is in .dynsym);
#  2. a preemptible absolute symbol in a shared library.
ARCH=arm
. "$(dirname "$0")/common.sh"
printf '.syntax unified\n.eabi_attribute Tag_ABI_VFP_args, 1\n.arm\n.globl _start\n_start: movw r0, #:lower16:w\nmovt r0, #:upper16:w\nmov r7, #1\nsvc 0\n.weak w\n' > a.s
printf '.syntax unified\n.eabi_attribute Tag_ABI_VFP_args, 1\n.arm\n.text\n.globl f\nf: movw r0, #:lower16:abs\nmovt r0, #:upper16:abs\nbx lr\n' > b.s
printf '.globl abs\nabs = 0x1234\n' > abs.s
$AS a.s -o a.o; $AS b.s -o b.o; $AS abs.s -o abs.o
echo "== undefined weak, -pie"; each -pie -z notext $DYN a.o "$LIBC" "$LDSO_FILE"
echo "== preemptible absolute symbol, -shared"; each -shared -z notext b.o abs.o
