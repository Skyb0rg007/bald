	.text
	.file	"sparc64-protected.c"
	.p2align	2                               ! -- Begin function res
	.type	res,@function
res:                                    ! @res
! %bb.0:
	save %sp, -128, %sp
.Ltmp0:
	rd %pc, %o7
.Ltmp2:
	sethi %hi(_GLOBAL_OFFSET_TABLE_+(.Ltmp2-.Ltmp0)), %i0
.Ltmp1:
	or %i0, %lo(_GLOBAL_OFFSET_TABLE_+(.Ltmp1-.Ltmp0)), %i0
	add %i0, %o7, %i0
	sethi %hi(impl), %i1
	add %i1, %lo(impl), %i1
	ldx [%i0+%i1], %i0
	ret
	restore
.Lfunc_end0:
	.size	res, .Lfunc_end0-res
                                        ! -- End function
	.globl	lib_addr                        ! -- Begin function lib_addr
	.p2align	2
	.type	lib_addr,@function
lib_addr:                               ! @lib_addr
! %bb.0:
	save %sp, -128, %sp
.Ltmp3:
	rd %pc, %o7
.Ltmp5:
	sethi %hi(_GLOBAL_OFFSET_TABLE_+(.Ltmp5-.Ltmp3)), %i0
.Ltmp4:
	or %i0, %lo(_GLOBAL_OFFSET_TABLE_+(.Ltmp4-.Ltmp3)), %i0
	add %i0, %o7, %i0
	sethi %gdop_hix22(g), %i1
	xor %i1, %gdop_lox10(g), %i1
	ldx [%i0+%i1], %i0, %gdop(g)
	!APP
	!NO_APP
	ret
	restore
.Lfunc_end1:
	.size	lib_addr, .Lfunc_end1-lib_addr
                                        ! -- End function
	.p2align	2                               ! -- Begin function impl
	.type	impl,@function
impl:                                   ! @impl
! %bb.0:
	retl
	mov	7, %o0
.Lfunc_end2:
	.size	impl, .Lfunc_end2-impl
                                        ! -- End function
	.type	lib_word,@object                ! @lib_word
	.data
	.globl	lib_word
	.p2align	3, 0x0
lib_word:
	.xword	g
	.size	lib_word, 8

	.globl	g
	.type	g,@gnu_indirect_function
	.protected	g
.set g, res
	.ident	"Debian clang version 18.1.8 (18+b1)"
	.section	".note.GNU-stack","",@progbits
