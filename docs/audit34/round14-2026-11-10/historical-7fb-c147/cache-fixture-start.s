	.text
	.globl	_start
_start:
	movl	$0x1234, keep(%rip)
	movl	$7, zero(%rip)
	leaq	__bss_start(%rip), %rdi
	leaq	_end(%rip), %rcx
	subq	%rdi, %rcx
	xorl	%eax, %eax
	rep stosb
	xorl	%edi, %edi
	cmpl	$0x1234, keep(%rip)
	je	1f
	orl	$1, %edi
1:	cmpl	$0, zero(%rip)
	je	2f
	orl	$2, %edi
2:	movl	$60, %eax
	syscall
	.section .keep,"aw",@nobits
	.p2align 2
keep:	.zero 4
	.bss
	.p2align 2
zero:	.zero 4
