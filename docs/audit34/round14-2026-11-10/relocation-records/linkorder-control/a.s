.text
.globl _start
_start: mov $60,%eax
 mov $7,%edi
 syscall
.section .exit.text,"ax",@progbits
exit_fn: ret
.section __patchable_function_entries,"ao",@progbits,.exit.text
.quad exit_fn
