.syntax unified
.arm
.text
.globl _start
_start:
adr r4,field
ldr r5,[r4]
add r5,r4,r5
bl address
cmp r0,r5
bne fail
blx r5
mov r7,#1
svc 0
fail:mov r0,#1
mov r7,#1
svc 0
.p2align 2
field:.word func-.
