.text
.globl _start
_start:
mova 2f,r0
mov.l 2f,r12
add r0,r12
mova field,r0
mov.l @r0,r8
add r0,r8
mov.l 1f,r1
call1:bsrf r1
nop
cmp/eq r8,r0
bf fail
mov.l 5f,r1
call2:bsrf r1
nop
mov r0,r4
mov #1,r3
trapa #16
nop
nop
nop
nop
nop
fail:mov #1,r4
mov #1,r3
trapa #16
nop
nop
nop
nop
nop
.align 2
field:.long func-.
1:.long address@PLT+(. - (call1+4))
2:.long _GLOBAL_OFFSET_TABLE_-.

5:.long invoke@PLT+(. - (call2+4))
