.text
.globl _start
_start:
call 1f
1:pop %ebx
addl $_GLOBAL_OFFSET_TABLE_+(.-1b),%ebx
lea field@GOTOFF(%ebx),%esi
mov (%esi),%edi
add %esi,%edi
call address@PLT
cmp %eax,%edi
jne fail
call *%edi
mov %eax,%ebx
mov $1,%eax
int $0x80
fail:mov $1,%ebx
mov $1,%eax
int $0x80
.section .rodata
.globl field
field:.long func-.
