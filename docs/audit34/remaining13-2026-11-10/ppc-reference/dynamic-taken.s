.set TAKE, 1
.abiversion 1
.section .opd,"aw",@progbits
.p2align 3
.globl _start
.type _start,@function
_start: .quad .Lstart, .TOC.@tocbase, 0
res: .quad .Lres, .TOC.@tocbase, 0
impl: .quad .Limpl, .TOC.@tocbase, 0
.globl f
.type f,@gnu_indirect_function
.set f, res
.section .toc,"aw",@progbits
.text
.Lres: addis 3,2,impl@toc@ha
 addi 3,3,impl@toc@l
 blr
.Limpl: li 3,42
 blr
.Lstart:
.ifdef TAKE
 addis 31,2,f@toc@ha
 addi 31,31,f@toc@l
.endif
 bl f
 nop
 li 0,1
 sc
