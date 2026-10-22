#!/bin/sh
# i386, ld.lld mode: with -z notext, an executable's read-only R_386_32 or
# R_386_PC32 word naming a shared library's symbol. LLD writes a dynamic
# text relocation (R_386_32 / R_386_PC32); bald-as-ld.lld makes a canonical
# PLT entry or a copy instead, and refuses a protected symbol ("cannot
# preempt symbol ... non-PIC code takes the address of a protected
# function", "copy relocation against non-copyable protected symbol"). The
# x86-64 form was Y28-5 and the aarch64/riscv64 form Y29-4 (both fixed).
ARCH=i386
. "$(dirname "$0")/common.sh"
printf '.text\n.globl f\n.protected f\n.type f,@function\nf: mov $42, %%eax\nret\n.section .note.GNU-stack,"",@progbits\n' > lib.s
cat > a.s <<'S'
    .globl _start
_start:
    call *word                 # f() = 42
    mov %eax, %ebx
    mov $1, %eax
    int $0x80
word: .long f                  # in .text
    .section .note.GNU-stack,"",@progbits
S
$AS lib.s -o lib.o; $AS a.s -o a.o
$GNU $EMUL -shared -o libf.so lib.o
each -no-pie -z notext $DYN a.o libf.so "$LIBC"; runall
