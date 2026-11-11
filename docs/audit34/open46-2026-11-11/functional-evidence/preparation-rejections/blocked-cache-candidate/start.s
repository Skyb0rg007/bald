.text
.globl _start
_start:
 leaq buffer(%rip), %rax
 leaq counter+4(%rip), %rdx
 xorl %edi, %edi
 cmpq %rdx, %rax
 setne %dil
 movl $60, %eax
 syscall
.data
.globl counter
.type counter,@object
.size counter,4
counter: .long 7
.bss
.balign 4
.globl buffer
.type buffer,@object
.size buffer,4
buffer: .zero 4
.section .hooks,"a",@progbits
.globl marker
.type marker,@object
.size marker,0
marker:
.section .note.GNU-stack,"",@progbits
