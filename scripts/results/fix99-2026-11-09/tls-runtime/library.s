.text
.globl read_tls
.type read_tls,@function
read_tls:
 push %rbx
 leaq ext@tlsdesc(%rip), %rax
 call *ext@tlscall(%rax)
 leaq ext@tlsdesc(%rip), %rax
 call *ext@tlscall(%rax)
 movq %fs:(%rax), %rbx
 leaq own@tlsdesc(%rip), %rax
 call *own@tlscall(%rax)
 addq %fs:(%rax), %rbx
 call bonus@PLT
 addq %rax, %rbx
 call selected@PLT
 addq %rbx, %rax
 pop %rbx
 ret
.size read_tls,.-read_tls
.hidden selected
.type selected,@gnu_indirect_function
selected:
 leaq impl(%rip),%rax
 ret
impl:
 mov $2,%eax
 ret
.section .tdata,"awT",@progbits
.balign 8
.hidden own
.type own,@tls_object
own: .quad 11
.size own,8
.section .note.GNU-stack,"",@progbits
