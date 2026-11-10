
.section .rodata.str1.1,"aMS",@progbits,1
.Lhello: .asciz "hello"
.Lworld: .asciz "world\n"
.section .rodata.cst8,"aM",@progbits,8
.Lk: .quad 0x1122334455667788
.text
.globl _start
_start:
 leaq .Lworld(%rip), %rsi
 movq .Lk(%rip), %rbx
 movl $1, %eax
 movl $1, %edi
 movl $6, %edx
 syscall
 movq ptrs+8(%rip), %rsi
 movl $1, %eax
 movl $1, %edi
 movl $4, %edx
 syscall
 movl $60, %eax
 xorl %edi, %edi
 syscall
.data
.globl ptrs
ptrs: .quad .Lhello
 .quad .Lworld+2
