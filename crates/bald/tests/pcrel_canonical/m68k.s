.text
.globl _start
_start:
lea field(%pc),%a2
move.l (%a2),%d0
adda.l %d0,%a2
bsr.l address@PLTPC
cmpa.l %a0,%a2
bne fail
jsr (%a2)
move.l %d0,%d1
moveq #1,%d0
trap #0
fail:moveq #1,%d1
moveq #1,%d0
trap #0
.align 2
field:.long func-.
