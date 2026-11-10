.text
.globl _start
_start:
 save %sp,-176,%sp
 call run
 nop
 mov %o0,%l0
 mov 1,%g1
 mov %l0,%o0
 ta 0x6d
 nop
