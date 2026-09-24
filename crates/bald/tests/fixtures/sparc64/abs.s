! Absolute symbols, defined apart so the fields that name them are relocated.
	.global	x13, x22, x6, x5
	.set	x13, 0x7ff
	.set	x22, 0x2abcd
	.set	x6, 45
	.set	x5, 21
	.global	xneg, x8
	.set	x8, 0x5a
	.set	xneg, -0x12345678
	.text
	.global	t31
t31:	retl
	 mov	31, %o0
