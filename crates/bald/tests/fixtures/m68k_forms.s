| Every narrow and GOT/PLT-relative m68k relocation form, checked at run
| time against a 32-bit form or an absolute address. Exits with the number
| of the first failing check, 0 when all pass.
	.set	small, 0x1234
	.section .tdata,"awT",@progbits
	.align	4
tpad:	.long	1, 2, 3
tvar:	.long	42

	.data
	.align	4
target:	.long	7
pc16:	.reloc	pc16, R_68K_PC16, target+4
	.short	0
pc8:	.reloc	pc8, R_68K_PC8, pc8+100
	.byte	0
	.byte	0
abs16:	.reloc	abs16, R_68K_16, small
	.short	0
abs8:	.reloc	abs8, R_68K_8, small & 0xff
	.byte	0
	.byte	0
	.align	4
gotpc:	.reloc	gotpc, R_68K_GOT32, _GLOBAL_OFFSET_TABLE_
	.long	0
gotpcs:	.reloc	gotpcs, R_68K_GOT32, target
	.long	0
gotpc16s: .reloc gotpc16s, R_68K_GOT16, target
	.short	0
	.align	4
goto32:	.reloc	goto32, R_68K_GOT32O, target
	.long	0
goto16:	.reloc	goto16, R_68K_GOT16O, target
	.short	0
goto8:	.reloc	goto8, R_68K_GOT8O, target
	.byte	0
	.byte	0
	.align	4
pltoff:	.reloc	pltoff, R_68K_PLT32O, func
	.long	0
pltoff16: .reloc pltoff16, R_68K_PLT16O, func
	.short	0
	.align	4
le32:	.reloc	le32, R_68K_TLS_LE32, tvar
	.long	0
le16:	.reloc	le16, R_68K_TLS_LE16, tvar
	.short	0
	.align	4
ldo32:	.reloc	ldo32, R_68K_TLS_LDO32, tvar
	.long	0
ldo16:	.reloc	ldo16, R_68K_TLS_LDO16, tvar
	.short	0
	.align	4
ie32:	.reloc	ie32, R_68K_TLS_IE32, tvar
	.long	0
ie16:	.reloc	ie16, R_68K_TLS_IE16, tvar
	.short	0
ie8:	.reloc	ie8, R_68K_TLS_IE8, tvar
	.byte	0
	.byte	0
	.align	4
gd32:	.reloc	gd32, R_68K_TLS_GD32, tvar
	.long	0
gd16:	.reloc	gd16, R_68K_TLS_GD16, tvar
	.short	0
	.align	4
ldm32:	.reloc	ldm32, R_68K_TLS_LDM32, tvar
	.long	0
ldm16:	.reloc	ldm16, R_68K_TLS_LDM16, tvar
	.short	0

	.text
	.globl	func
func:	rts

	.globl	_start
_start:
	| 1: PC16: P + disp = target+4.
	moveq	#1, %d7
	lea	pc16, %a0
	move.w	(%a0), %d0
	ext.l	%d0
	add.l	%a0, %d0
	cmp.l	#target+4, %d0
	bne	fail
	| 2: PC8.
	moveq	#2, %d7
	lea	pc8, %a0
	move.b	(%a0), %d0
	ext.w	%d0
	ext.l	%d0
	add.l	%a0, %d0
	cmp.l	#pc8+100, %d0
	bne	fail
	| 3: absolute 16 and 8.
	moveq	#3, %d7
	cmp.w	#small, abs16
	bne	fail
	cmp.b	#0x34, abs8
	bne	fail
	| 4: GOT32 against the GOT symbol is the GOT's address.
	moveq	#4, %d7
	lea	gotpc, %a0
	move.l	(%a0), %d0
	add.l	%a0, %d0
	cmp.l	#_GLOBAL_OFFSET_TABLE_, %d0
	bne	fail
	move.l	%d0, %a5
	| 5: GOT32 and GOT16 against another symbol reach its slot.
	moveq	#5, %d7
	lea	gotpcs, %a0
	move.l	(%a0), %d0
	add.l	%a0, %d0
	move.l	%d0, %a1
	cmp.l	#target, (%a1)
	bne	fail
	lea	gotpc16s, %a0
	move.w	(%a0), %d0
	ext.l	%d0
	add.l	%a0, %d0
	move.l	%d0, %a1
	cmp.l	#target, (%a1)
	bne	fail
	| 6: GOT32O/16O/8O are the same slot's offset from the GOT.
	moveq	#6, %d7
	move.l	goto32, %d0
	move.l	(%a5,%d0.l), %d1
	cmp.l	#target, %d1
	bne	fail
	move.w	goto16, %d1
	ext.l	%d1
	cmp.l	%d0, %d1
	bne	fail
	move.b	goto8, %d1
	ext.w	%d1
	ext.l	%d1
	cmp.l	%d0, %d1
	bne	fail
	| 7: PLT32O/16O: func's distance from the GOT.
	moveq	#7, %d7
	move.l	pltoff, %d0
	add.l	%a5, %d0
	cmp.l	#func, %d0
	bne	fail
	move.w	pltoff16, %d0
	ext.l	%d0
	add.l	%a5, %d0
	cmp.l	#func, %d0
	bne	fail
	| 8: the 16- and 8-bit TLS forms agree with the 32-bit ones.
	moveq	#8, %d7
	move.w	le16, %d0
	ext.l	%d0
	cmp.l	le32, %d0
	bne	fail
	move.w	ldo16, %d0
	ext.l	%d0
	cmp.l	ldo32, %d0
	bne	fail
	move.w	ie16, %d0
	ext.l	%d0
	cmp.l	ie32, %d0
	bne	fail
	move.b	ie8, %d0
	ext.w	%d0
	ext.l	%d0
	cmp.l	ie32, %d0
	bne	fail
	move.w	gd16, %d0
	ext.l	%d0
	cmp.l	gd32, %d0
	bne	fail
	move.w	ldm16, %d0
	ext.l	%d0
	cmp.l	ldm32, %d0
	bne	fail
	| 9: TP + LE offset is tvar, and the IE slot holds the same offset;
	| TP is 0x7000 past the block and DTP offsets are biased by 0x8000.
	moveq	#9, %d7
	move.l	ie32, %d0
	move.l	(%a5,%d0.l), %d1
	cmp.l	le32, %d1
	bne	fail
	move.l	le32, %d0
	add.l	#0x7000, %d0
	sub.l	ldo32, %d0
	cmp.l	#0x8000, %d0
	bne	fail
	moveq	#0, %d7
fail:
	move.l	%d7, %d1
	moveq	#1, %d0
	trap	#0
