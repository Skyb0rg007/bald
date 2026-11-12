.section .text.entry,"ax",@progbits
.globl _start
.type _start,@function
_start:
 call livefn
 mov %eax,%edi
 mov $60,%eax
 syscall
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
