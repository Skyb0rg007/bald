! SH-4 (little-endian) freestanding harness, in assembly (no SH C compiler
! here): ccgas.py runs it through the C preprocessor and GNU as. Calls the
! cell's observe() through its PLT entry (r12 at the GOT), prints "V <hex>" and exits 0.
! With STATIC_START it first sets up static TLS (variant 1: GBR at an 8-byte
! TCB, the block right after it, rounded up to its alignment) and provides
! the __tls_get_addr that general- and local-dynamic code a static link
! keeps calls (module 1; argument in r4, result in r0). SH has no IFUNC.
    .text
    .globl _start
    .type _start, @function
_start:
    mov r15, r14
#ifdef STATIC_START
    mov.l @r14, r0
    shll2 r0
    add r14, r0
    add #8, r0              ! envp
1:  mov.l @r0+, r1
    tst r1, r1
    bf 1b                   ! r0: auxv
    mov #0, r8
    mov #0, r9
2:  mov.l @r0+, r1
    tst r1, r1
    bt 4f
    mov.l @r0+, r2
    mov #3, r3              ! AT_PHDR
    cmp/eq r1, r3
    bf 3f
    mov r2, r8
3:  mov #5, r3              ! AT_PHNUM
    cmp/eq r1, r3
    bf 2b
    bra 2b
    mov r2, r9
4:  tst r9, r9
    bt 9f
    mov.l @r8, r1
    mov #7, r3              ! PT_TLS
    cmp/eq r1, r3
    bt 5f
    add #32, r8
    bra 4b
    add #-1, r9
5:  mov.l .Ltlsbuf, r4
    mov.l .L4095, r1
    add r1, r4
    not r1, r1
    and r1, r4              ! r4: TP (the TCB)
    mov.l @(28,r8), r1      ! p_align
    mov #8, r2
    cmp/hs r2, r1
    bt 6f
    mov r2, r1
6:  mov r4, r5
    add r1, r5              ! r5: the block
    mov.l .Ltls_block, r1
    mov.l r5, @r1
    mov.l @(8,r8), r6       ! p_vaddr
    mov.l @(16,r8), r7      ! p_filesz
    mov.l @(20,r8), r2      ! p_memsz
    sub r7, r2
7:  tst r7, r7
    bt 8f
    mov.b @r6+, r1
    mov.b r1, @r5
    add #1, r5
    bra 7b
    add #-1, r7
8:  tst r2, r2
    bt 81f
    mov #0, r1
    mov.b r1, @r5
    add #1, r5
    bra 8b
    add #-1, r2
81: ldc r4, gbr
9:
#endif
    mova .Lgot, r0          ! a PIC PLT entry needs r12 = the caller's GOT
    mov.l .Lgot, r12
    add r0, r12
    mova .Lobserve, r0
    mov.l .Lobserve, r1
    add r0, r1
    jsr @r1
    nop
    mov r0, r9
    add #-24, r15
    mov r15, r4
    mov #86, r1             ! 'V'
    mov.b r1, @r4
    add #1, r4
    mov #32, r1
    mov.b r1, @r4
    add #1, r4
    mov #8, r5
    mov #48, r1
1:  mov.b r1, @r4
    dt r5
    bf/s 1b
    add #1, r4
    mov #8, r5
2:  mov r9, r2
    shlr16 r2
    shlr8 r2
    shlr2 r2
    shlr2 r2
    shll2 r9
    shll2 r9
    mov #10, r3
    cmp/hs r3, r2
    bf 3f
    add #39, r2
3:  add #48, r2
    mov.b r2, @r4
    dt r5
    bf/s 2b
    add #1, r4
    mov #10, r1
    mov.b r1, @r4
    mov #4, r3              ! write
    mov #1, r4
    mov r15, r5
    mov #19, r6
    trapa #0x13
    mov.l .Lexit, r3        ! exit_group
    mov #0, r4
    trapa #0x11
1:  bra 1b
    nop
    .align 2
.Lgot: .long _GLOBAL_OFFSET_TABLE_
.Lobserve: .long observe@PLT
.Lexit: .long 252
#ifdef STATIC_START
.Ltlsbuf: .long tlsbuf
.L4095: .long 4095
.Ltls_block: .long tls_block
#endif
    .size _start, .-_start

#ifdef STATIC_START
    .globl __tls_get_addr
    .type __tls_get_addr, @function
__tls_get_addr:
    mov.l @(4,r4), r0
    mov.l .Ltb2, r1
    mov.l @r1, r1
    rts
    add r1, r0
    .align 2
.Ltb2: .long tls_block
    .size __tls_get_addr, .-__tls_get_addr

    .data
    .balign 4
tls_block: .long 0
    .bss
    .balign 4096
tlsbuf: .zero 16384
#endif
    .section .note.GNU-stack,"",@progbits
