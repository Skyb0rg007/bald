.text
.globl func
.type func,@function
func:mov #42,r0
rts
nop
.globl address
.type address,@function
address:
mova 1f,r0
mov.l 1f,r1
add r1,r0
mov.l 2f,r1
mov.l @(r0,r1),r0
rts
nop
.align 2
1:.long _GLOBAL_OFFSET_TABLE_-.
2:.long func@GOT
.globl invoke
.type invoke,@function
invoke:
sts.l pr,@-r15
mov.l r12,@-r15
mova 3f,r0
mov.l 3f,r12
add r0,r12
mov r12,r0
mov.l 4f,r1
mov.l @(r0,r1),r0
jsr @r0
nop
mov.l @r15+,r12
lds.l @r15+,pr
rts
nop
.align 2
3:.long _GLOBAL_OFFSET_TABLE_-.
4:.long func@GOT
