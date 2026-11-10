.syntax unified
.arm
.text
.globl _start
.type _start,%function
_start:
.fnstart
 mov r0, #7
 mov r7, #1
 svc #0
.cantunwind
.fnend
.section .exit.text,"ax",%progbits
.globl exit_fn
.type exit_fn,%function
exit_fn:
.fnstart
 bx lr
.cantunwind
.fnend
