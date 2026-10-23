| m68k freestanding harness, in assembly (clang's m68k output does not
| assemble with GNU as): ccgas.py runs it through the C preprocessor and GNU
| as. Calls the cell's observe(), prints "V <hex>" and exits 0. observe()
| reads the thread pointer itself (get_thread_area). With STATIC_START it
| first sets up static TLS (variant 1: TP 0x7000 past the start of the block,
| through set_thread_area) and provides the __tls_get_addr that general- and
| local-dynamic code a static link keeps calls (module 1, DTP offsets biased
| by 0x8000; argument on the stack, result in %a0). m68k has no IFUNC.
    .text
    .globl _start
    .type _start, @function
_start:
    move.l %sp, %a4
#ifdef STATIC_START
    move.l (%a4), %d0
    lea (8,%a4,%d0.l*4), %a0     | envp
1:  tst.l (%a0)+
    bne.s 1b                      | %a0: auxv
    sub.l %a1, %a1
    moveq #0, %d2
2:  move.l (%a0)+, %d0
    beq.s 4f
    move.l (%a0)+, %d1
    cmp.l #3, %d0                 | AT_PHDR
    bne.s 3f
    move.l %d1, %a1
3:  cmp.l #5, %d0                 | AT_PHNUM
    bne.s 2b
    move.l %d1, %d2
    bra.s 2b
4:  tst.l %d2
    beq.s 9f
    cmp.l #7, (%a1)               | PT_TLS
    beq.s 5f
    lea (32,%a1), %a1
    subq.l #1, %d2
    bra.s 4b
5:  lea (tlsbuf,%pc), %a2
    move.l %a2, %d0
    add.l #4095, %d0
    and.l #-4096, %d0
    move.l %d0, %a2               | the block
    lea (tls_block,%pc), %a0
    move.l %a2, (%a0)
    move.l (8,%a1), %a0           | p_vaddr
    move.l (16,%a1), %d1          | p_filesz
    move.l (20,%a1), %d2          | p_memsz
    sub.l %d1, %d2
6:  tst.l %d1
    beq.s 7f
    move.b (%a0)+, (%a2)+
    subq.l #1, %d1
    bra.s 6b
7:  tst.l %d2
    beq.s 8f
    clr.b (%a2)+
    subq.l #1, %d2
    bra.s 7b
8:  lea (tls_block,%pc), %a0
    move.l (%a0), %d1
    add.l #0x7000, %d1
    move.l #334, %d0              | set_thread_area
    trap #0
9:
#endif
    bsr.l observe@PLTPC
    | "V " + 16 hex digits + "\n" on the stack
    lea (-24,%sp), %sp
    move.l %sp, %a0
    move.b #'V', (%a0)+
    move.b #' ', (%a0)+
    moveq #7, %d1
1:  move.b #'0', (%a0)+
    dbra %d1, 1b
    moveq #7, %d1
2:  rol.l #4, %d0
    move.l %d0, %d2
    and.l #15, %d2
    cmp.l #10, %d2
    blt.s 3f
    add.l #39, %d2
3:  add.l #48, %d2
    move.b %d2, (%a0)+
    dbra %d1, 2b
    move.b #10, (%a0)+
    move.l #4, %d0                | write
    moveq #1, %d1
    move.l %sp, %d2
    moveq #19, %d3
    trap #0
    move.l #247, %d0              | exit_group
    moveq #0, %d1
    trap #0
1:  bra.s 1b
    .size _start, .-_start

#ifdef STATIC_START
    .globl __tls_get_addr
    .type __tls_get_addr, @function
__tls_get_addr:
    move.l (4,%sp), %a0
    move.l (4,%a0), %d0
    add.l #0x8000, %d0
    lea (tls_block,%pc), %a0
    add.l (%a0), %d0
    move.l %d0, %a0
    rts
    .size __tls_get_addr, .-__tls_get_addr

    .data
    .balign 4
tls_block: .long 0
    .bss
    .balign 4096
tlsbuf: .zero 16384
#endif
    .section .note.GNU-stack,"",@progbits
