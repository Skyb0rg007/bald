! Every SPARC relocation form, each checked at run time by relocs_main.c.
	.set	negsym, -0x12345678
	.set	abs13, 0x7ff
	.set	abs22, 0x2abcd
	.set	abs6, 45
	.set	abs5, 21

	.data
	.align	8
	.global	target
	.type	target, #object
	.size	target, 72
target:	.xword	0x1122334455667788
	.skip	64

	.text
	.align	4
	.global	f_hi_lo, f_olo10, f_h44, f_hh, f_hix, f_pc, f_pc64, f_got, f_got13
	.global	f_gdop, f_gdop_abs, f_gotdata, f_w16, f_w19, f_w22, f_w30, f_fields
f_hi_lo:
	sethi	%hi(target+8), %o0
	retl
	 or	%o0, %lo(target+8), %o0
f_olo10:
	sethi	%hi(target), %o0
	retl
	 add	%o0, %lo(target)+24, %o0
f_h44:
	sethi	%h44(target), %o0
	or	%o0, %m44(target), %o0
	sllx	%o0, 12, %o0
	retl
	 or	%o0, %l44(target), %o0
f_hh:
	sethi	%hh(target), %o0
	sethi	%lm(target), %o1
	or	%o0, %hm(target), %o0
	sllx	%o0, 32, %o0
	or	%o0, %o1, %o0
	retl
	 or	%o0, %lo(target), %o0
f_hix:
	sethi	%hix(xneg), %o0
	retl
	 xor	%o0, %lox(xneg), %o0
f_pc:
	rd	%pc, %o1
	sethi	%pc22(target+4), %o0
	or	%o0, %pc10(target+8), %o0
	retl
	 add	%o0, %o1, %o0
f_pc64:
	rd	%pc, %o2
	.reloc	., R_SPARC_PC_HH22, target+4
	sethi	0, %o0
	.reloc	., R_SPARC_PC_HM10, target+8
	or	%o0, 0, %o0
	sllx	%o0, 32, %o0
	.reloc	., R_SPARC_PC_LM22, target+16
	sethi	0, %o1
	.reloc	., R_SPARC_PC10, target+20
	or	%o1, 0, %o1
	or	%o0, %o1, %o0
	retl
	 add	%o0, %o2, %o0
f_got:
	sethi	%hi(_GLOBAL_OFFSET_TABLE_), %o1
	or	%o1, %lo(_GLOBAL_OFFSET_TABLE_), %o1
	.reloc	., R_SPARC_GOT22, target
	sethi	0, %o0
	.reloc	., R_SPARC_GOT10, target
	or	%o0, 0, %o0
	retl
	 ldx	[%o1 + %o0], %o0
f_got13:
	sethi	%hi(_GLOBAL_OFFSET_TABLE_), %o1
	or	%o1, %lo(_GLOBAL_OFFSET_TABLE_), %o1
	retl
	.reloc	., R_SPARC_GOT13, target
	 ldx	[%o1 + 0], %o0
f_gdop:
	sethi	%hi(_GLOBAL_OFFSET_TABLE_), %o1
	or	%o1, %lo(_GLOBAL_OFFSET_TABLE_), %o1
	sethi	%gdop_hix22(target+16), %o0
	xor	%o0, %gdop_lox10(target+16), %o0
	retl
	 ldx	[%o1 + %o0], %o0, %gdop(target+16)
f_gdop_abs:
	sethi	%hi(_GLOBAL_OFFSET_TABLE_), %o1
	or	%o1, %lo(_GLOBAL_OFFSET_TABLE_), %o1
	sethi	%gdop_hix22(xneg), %o0
	xor	%o0, %gdop_lox10(xneg), %o0
	retl
	 ldx	[%o1 + %o0], %o0, %gdop(xneg)
f_gotdata:
	sethi	%hi(_GLOBAL_OFFSET_TABLE_), %o1
	or	%o1, %lo(_GLOBAL_OFFSET_TABLE_), %o1
	.reloc	., R_SPARC_GOTDATA_HIX22, target+32
	sethi	0, %o0
	.reloc	., R_SPARC_GOTDATA_LOX10, target+32
	xor	%o0, 0, %o0
	retl
	 add	%o1, %o0, %o0
f_w16:
	mov	0, %o0
	brz,pn	%o0, t16
	 nop
	retl
	 mov	1, %o0
f_w19:
	ba,pt	%xcc, t19
	 nop
f_w22:
	ba	t22
	 nop
f_w30:
	mov	%o7, %g1
	call	t30
	 mov	%g1, %o7
f_fields:
	! returns abs13 + (abs22 << 10) + (1 << abs6) + (1 << abs5)
	.reloc	., R_SPARC_13, x13
	or	%g0, 0, %o0
	.reloc	., R_SPARC_22, x22
	sethi	0, %o1
	add	%o0, %o1, %o0
	mov	1, %o2
	.reloc	., R_SPARC_6, x6
	sllx	%o2, 0, %o2
	add	%o0, %o2, %o0
	mov	1, %o2
	.reloc	., R_SPARC_5, x5
	sll	%o2, 0, %o2
	retl
	 add	%o0, %o2, %o0

	.section .text.far, "ax"
	.align	4
	.global	t30
t16:	retl
	 mov	16, %o0
t19:	retl
	 mov	19, %o0
t22:	retl
	 mov	22, %o0
t30:	retl
	 mov	30, %o0

	.section .data.words, "aw"
	.global	w_ua64, w_ua32, w_ua16, w_disp32, w_disp64, w_disp16, w_disp8
	.global	w_size, w_plt64, w_pcplt32, w_8, w_near
	.align	8
w_disp64:	.xword	%r_disp64(target)
w_disp32:	.word	%r_disp32(target)
w_disp16:	.reloc	., R_SPARC_DISP16, w_near
	.half	0
w_disp8:	.reloc	., R_SPARC_DISP8, w_near
	.byte	0
w_ua64:	.uaxword target+8
w_ua32:	.uaword	x22
w_ua16:	.uahalf	x13
w_8:	.reloc	., R_SPARC_8, x8
	.byte	0
w_near:	.byte	0
	.align	8
w_size:	.reloc	., R_SPARC_SIZE32, target+1
	.word	0
w_pcplt32:	.word	0
w_plt64:	.xword	%r_plt64(t30)
