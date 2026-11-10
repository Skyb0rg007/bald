.text
.globl _start
_start:
movl $0x1234,keep(%rip)
movl $7,zero(%rip)
movl $9,small_bss(%rip)
leaq __bss_start(%rip),%rdi
leaq _end(%rip),%rcx
subq %rdi,%rcx
xorl %eax,%eax
rep stosb
xorl %edi,%edi
cmpl $0x1234,keep(%rip)
je 1f
orl $1,%edi
1: cmpl $0,zero(%rip)
je 2f
orl $2,%edi
2: cmpl $0,small_bss(%rip)
je 3f
orl $4,%edi
3: leaq small_data+4(%rip),%rax
leaq _edata(%rip),%rcx
cmpq %rcx,%rax
jbe 4f
orl $8,%edi
4: movl $60,%eax
syscall
.section .keep,"aw",@nobits
.p2align 2
keep:.zero 4
.section .rodata.tab,"a"
.long 1
.data
.quad 1
.section .sdata,"aw"
.p2align 2
small_data:.long 5
.section .sbss,"aw",@nobits
.p2align 2
small_bss:.zero 4
.bss
.p2align 4
zero:.zero 32
