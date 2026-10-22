#!/bin/sh
# i386 sibling of Y29-1 (fixed on x86-64): a PIE's word naming its own IFUNC
# with a non-zero addend (.long f+8). bald (both personalities) writes
# R_386_IRELATIVE with the addend folded into the resolver address, so the
# loader calls resolver+8 (here: into f_impl) and the word holds that call's
# return value instead of stub+8. LLD writes RELATIVE to the canonical .iplt
# stub + 8 and the program exits 42; GNU ld 2.44's output crashes too.
ARCH=i386
. "$(dirname "$0")/common.sh"
cat > a.s <<'S'
    .globl _start
_start:
    call 1f
1:  pop %ebx
    addl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx   # the .iplt stub jumps via %ebx
    mov word@GOTOFF(%ebx), %eax                # f + 8
    sub $8, %eax
    call *%eax                 # f() = 42
    mov %eax, %ebx
    mov $1, %eax
    int $0x80
    .type f, @gnu_indirect_function
f:  call 2f                    # 5 bytes
2:  pop %eax                   # 1
    lea f_impl-2b(%eax), %eax  # 3
    ret                        # 1, then 2 bytes of padding
    .balign 4
f_impl:
    mov $42, %eax
    ret
    .data
word: .long f+8
    .section .note.GNU-stack,"",@progbits
S
$AS a.s -o a.o
each -pie -z notext $DYN a.o "$LIBC"; runall
readelf -r out.bald-ld | grep -i -E 'IRELATIVE|RELATIVE'
