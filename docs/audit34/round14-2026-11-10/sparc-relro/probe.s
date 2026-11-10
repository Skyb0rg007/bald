.globl _start
.text
_start:
 sethi %hi(_GLOBAL_OFFSET_TABLE_-4), %l7
 rd %pc, %o7
 add %l7, %lo(_GLOBAL_OFFSET_TABLE_+4), %l7
 add %l7, %o7, %l7
 sethi %gdop_hix22(wtab), %o0
 xor %o0, %gdop_lox10(wtab), %o0
 ldx [%l7 + %o0], %o0, %gdop(wtab)
 mov 1, %g1
 ta 0x6d
.section .data.rel.ro,"aw"
.xword 1
.section .wtab,"aw"
.globl wtab
wtab: .xword 1, 2, 3, 4
.data
.xword 5
