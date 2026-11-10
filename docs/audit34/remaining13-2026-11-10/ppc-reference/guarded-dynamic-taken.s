.set DYNAMIC, 1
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
.ifndef DYNAMIC
.Lrs: .quad __rela_iplt_start
.Lre: .quad __rela_iplt_end
.endif
.text
.Lres: addis 3,2,impl@toc@ha
 addi 3,3,impl@toc@l
 blr
.Limpl: li 3,42
 blr
.Lstart:
.ifndef DYNAMIC
 ld 30,.Lrs@toc(2)
 ld 29,.Lre@toc(2)
1: cmpld 30,29
 bge 2f
 ld 28,0(30)
 ld 27,16(30)
 lwz 26,12(30)
 ld 12,0(27)
 mtctr 12
 bctrl
 cmpwi 26,0xf7
 bne 3f
 ld 5,0(3)
 std 5,0(28)
 ld 5,8(3)
 std 5,8(28)
 ld 5,16(3)
 std 5,16(28)
 b 4f
3: std 3,0(28)
4: addi 30,30,24
 b 1b
2:
.endif
.ifdef TAKE
 addis 31,2,f@toc@ha
 addi 31,31,f@toc@l
.endif
 bl f
 nop
 li 0,1
 sc
