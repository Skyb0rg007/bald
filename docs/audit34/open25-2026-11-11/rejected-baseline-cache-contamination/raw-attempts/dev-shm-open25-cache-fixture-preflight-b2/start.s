.text
.globl _start
.type _start,@function
_start:
 leaq _start(%rip), %rax
 addq $0x1000, %rax
 leaq counter(%rip), %rdx
 xorl %edi, %edi
 cmpq %rdx, %rax
 setne %dil
 movl $60, %eax
 syscall
.size _start,.-_start
.data
.balign 4
.globl counter
.type counter,@object
.size counter,4
counter: .long 7
.bss
.balign 32
.globl buffer
.type buffer,@object
.size buffer,32
buffer: .zero 32
.section .hooks,"a",@progbits
.globl hooks_start
.type hooks_start,@object
.size hooks_start,0
hooks_start:
.section .note.GNU-stack,"",@progbits
