#!/bin/sh
# loongarch64: with -z notext, an executable's R_LARCH_64 word in .text naming
# a shared library's symbol. GNU ld and LLD write a symbolic text relocation;
# bald (both personalities) makes a canonical PLT entry or a copy, and
# refuses a protected symbol. The aarch64/riscv64 form was Y29-4 (fixed).
# (LLD links this one too, but its output crashes under qemu here.)
ARCH=loongarch64
. "$(dirname "$0")/common.sh"
printf '.text\n.globl f\n.protected f\n.type f,@function\nf: li.w $a0, 42\nret\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .globl _start
_start:
    .option push
    .option norelax
    la.pcrel $t0, word
    .option pop
    ld.d $t0, $t0, 0
    jirl $ra, $t0, 0           # f() = 42
    li.w $a7, 93
    syscall 0
    .balign 8
word: .dword f                 # in .text
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libf.so lib.o
each -no-pie -z notext $DYN a.o libf.so "$LIBC" "$LDSO_FILE"; runall
